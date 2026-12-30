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
  let tmp = common::TempDir::new("wasi-fs-leak");
  tmp.write_file("f.txt", b"hi");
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
  let fs_policy = WasmWasiPolicy::new().with_preopened_dir(cordis_package_wasm::WasmWasiPreopenDir::read_write(tmp.path().to_string_lossy().into_owned(), "/data"));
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
}

#[tokio::test]
async fn wasi_sockets_outbound_tcp_ephemeral_bind_works_without_bind_allowlist() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let peer_port = listener.local_addr().unwrap().port();
  let peer_addr = listener.local_addr().unwrap().to_string();

  let accept_task = tokio::spawn(async move {
    let (_sock, _) = listener.accept().await.unwrap();
  });

  // WAT component testing:
  // '4': IPv4 start-bind(0.0.0.0:0) + finish-bind + start-connect(127.0.0.1:peer_port) + finish-connect -> succeeds
  // '6': IPv6 start-bind([::]:0) + finish-bind -> succeeds
  // 'x': IPv4 start-bind(0.0.0.0:54321) -> Err(AccessDenied=1)
  // 'l': IPv4 start-bind(127.0.0.1:0) -> Err(AccessDenied=1)
  // 's': IPv4 start-bind(0.0.0.0:0) + finish-bind + start-listen -> Err(AccessDenied=1)
  // 'n': IPv4 start-bind(0.0.0.0:0) -> Err(AccessDenied=1) (used when allowed_socket_addrs is empty)
  let tcp_ephemeral_wat = format!(
    r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p_self (sub resource)))
        (export "[method]pollable.block" (func (param "self" (borrow $p_self))))
      ))
      (alias export $poll "pollable" (type $pollable))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (export "input-stream" (type (sub resource)))
        (export "output-stream" (type (sub resource)))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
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
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (alias outer 1 $pollable (type $tp))
        (alias outer 1 $in_stream (type $tis))
        (alias outer 1 $out_stream (type $tos))
        (alias outer 1 $network (type $tnw))
        (alias outer 1 $net_err (type $terr))
        (alias outer 1 $ipsa (type $tipsa))
        (export "tcp-socket" (type $ts (sub resource)))
        (export "[method]tcp-socket.start-bind" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "local-address" $tipsa) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-bind" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.start-connect" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "remote-address" $tipsa) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-connect" (func (param "self" (borrow $ts)) (result (result (tuple (own $tis) (own $tos)) (error $terr)))))
        (export "[method]tcp-socket.start-listen" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.subscribe" (func (param "self" (borrow $ts)) (result (own $tp))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (alias outer 1 $af (type $taf))
        (alias outer 1 $tcp_sock (type $tcs))
        (alias outer 1 $net_err (type $tcerr))
        (export "create-tcp-socket" (func (param "address-family" $taf) (result (result (own $tcs) (error $tcerr)))))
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
      (alias export $poll "[method]pollable.block" (func $pblock_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.start-bind" (func $sb_fn))
      (alias export $tcp "[method]tcp-socket.finish-bind" (func $fb_fn))
      (alias export $tcp "[method]tcp-socket.start-connect" (func $sc_fn))
      (alias export $tcp "[method]tcp-socket.finish-connect" (func $fc_fn))
      (alias export $tcp "[method]tcp-socket.start-listen" (func $sl_fn))
      (alias export $tcp "[method]tcp-socket.subscribe" (func $sub_fn))
      (core func $f_pblock (canon lower (func $pblock_fn)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_sb (canon lower (func $sb_fn) (memory $mem)))
      (core func $f_fb (canon lower (func $fb_fn) (memory $mem)))
      (core func $f_sc (canon lower (func $sc_fn) (memory $mem)))
      (core func $f_fc (canon lower (func $fc_fn) (memory $mem)))
      (core func $f_sl (canon lower (func $sl_fn) (memory $mem)))
      (core func $f_sub (canon lower (func $sub_fn)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "s" "pblock" (func $pblock (param i32)))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "sb" (func $sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fb" (func $fb (param i32 i32)))
        (import "s" "sc" (func $sc (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fc" (func $fc (param i32 i32)))
        (import "s" "sl" (func $sl (param i32 i32)))
        (import "s" "sub" (func $sub (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $net i32) (local $sock i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          (local.set $net (call $inet))
          ;; '6' -> IPv6 ephemeral bind [::]:0
          (if (i32.eq (local.get $mode) (i32.const 54)) (then
            (call $tc (i32.const 1) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (local.set $sock (i32.load (i32.const 1028)))
            (call $sb (local.get $sock) (local.get $net) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $pblock (call $sub (local.get $sock)))
            (call $fb (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; All other modes use IPv4 TCP socket
          (call $tc (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $sock (i32.load (i32.const 1028)))
          ;; 'x' -> explicit 0.0.0.0:54321 must return AccessDenied (1)
          (if (i32.eq (local.get $mode) (i32.const 120)) (then
            (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 54321) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; 'l' -> explicit 127.0.0.1:0 must return AccessDenied (1)
          (if (i32.eq (local.get $mode) (i32.const 108)) (then
            (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; 'n' -> 0.0.0.0:0 with no outbound or bind allowlist must return AccessDenied (1)
          (if (i32.eq (local.get $mode) (i32.const 110)) (then
            (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; Bind 0.0.0.0:0 for '4' and 's'
          (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fb (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          ;; 's' -> start-listen on implicitly bound outbound socket must return AccessDenied (1)
          (if (i32.eq (local.get $mode) (i32.const 115)) (then
            (call $sl (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; '4' -> connect to 127.0.0.1:{peer_port}
          (call $sc (local.get $sock) (local.get $net) (i32.const 0) (i32.const {peer_port}) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fc (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "pblock" (func $f_pblock))
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "sb" (func $f_sb))
          (export "fb" (func $f_fb))
          (export "sc" (func $f_sc))
          (export "fc" (func $f_fc))
          (export "sl" (func $f_sl))
          (export "sub" (func $f_sub))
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
  let wasm = wat::parse_str(&tcp_ephemeral_wat).expect("parse tcp_ephemeral_wat");

  // 1. Outbound TCP policy with empty allowed_bind_addrs allows 0.0.0.0:0 and [::]:0 binds,
  //    succeeds connecting to allowlisted peer, and still rejects explicit binds and listen.
  let limits = WasmResourceLimits { wasi_allow_tcp: true, ..Default::default() };
  let policy = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_allowed_socket_addr(&peer_addr);
  assert!(policy.allowed_bind_addrs.is_empty());
  let loader = permissive_loader(limits.clone()).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("tcp-ephemeral-out").with_wasi(policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "tcp-ephemeral-out", wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  handle.call_event("4", vec![]).await.expect("outbound IPv4 TCP ephemeral bind + connect must succeed without allowed_bind_addrs");
  accept_task.await.unwrap();
  handle.call_event("6", vec![]).await.expect("outbound IPv6 TCP ephemeral bind [::]:0 must succeed without allowed_bind_addrs");
  handle.call_event("x", vec![]).await.expect("explicit non-ephemeral 0.0.0.0:54321 TCP bind must return AccessDenied");
  handle.call_event("l", vec![]).await.expect("explicit 127.0.0.1:0 TCP bind must return AccessDenied");
  handle.call_event("s", vec![]).await.expect("start-listen on outbound-only implicitly bound TCP socket must return AccessDenied");
  fiber.dispose().await.unwrap();

  // 2. When both allowed_socket_addrs and allowed_bind_addrs are empty, even 0.0.0.0:0 bind is denied.
  let empty_policy = WasmWasiPolicy::new().with_tcp(true);
  let empty_loader = permissive_loader(limits).with_wasi_policy(empty_policy.clone());
  let empty_manifest = WasmPluginManifest::new("tcp-ephemeral-empty").with_wasi(empty_policy);
  let empty_compiled = compile_bytes(&empty_loader, "tcp-ephemeral-empty", wasm, CompileOptions::default()).await.unwrap();
  let (ef, eh, _) = common::mount_compiled(&ctx, &empty_loader, empty_compiled, Inject::default(), Some(empty_manifest), WasmPluginConfig::default(), None).await;
  eh.call_event("n", vec![]).await.expect("ephemeral TCP bind without outbound or bind allowlist must return AccessDenied");
  ef.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_wildcard_tcp_and_udp_binds_and_listens_succeed_when_allowlisted() {
  // Probe a free port for explicit non-zero port wildcard bind tests.
  let probe_v4 = TcpListener::bind("0.0.0.0:0").await.unwrap();
  let explicit_v4_port = probe_v4.local_addr().unwrap().port();
  drop(probe_v4);

  let probe_v6 = TcpListener::bind("[::]:0").await.unwrap();
  let explicit_v6_port = probe_v6.local_addr().unwrap().port();
  drop(probe_v6);

  // WAT component testing wildcard TCP bind + listen:
  // '4': bind 0.0.0.0:0 -> local-address (non-zero port) -> start-listen + finish-listen -> succeeds
  // '6': bind [::]:0 -> local-address (non-zero port) -> start-listen + finish-listen -> succeeds
  // 'e': bind 0.0.0.0:{explicit_v4_port} -> start-listen + finish-listen -> succeeds
  // 'd': bind 0.0.0.0:54322 (not allowlisted) -> Err(AccessDenied=1)
  let wildcard_tcp_wat = format!(
    r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p_self (sub resource)))
        (export "[method]pollable.block" (func (param "self" (borrow $p_self))))
      ))
      (alias export $poll "pollable" (type $pollable))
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
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (alias outer 1 $pollable (type $tp))
        (alias outer 1 $network (type $tnw))
        (alias outer 1 $net_err (type $terr))
        (alias outer 1 $ipsa (type $tipsa))
        (export "tcp-socket" (type $ts (sub resource)))
        (export "[method]tcp-socket.start-bind" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "local-address" $tipsa) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-bind" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.start-listen" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-listen" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.local-address" (func (param "self" (borrow $ts)) (result (result $tipsa (error $terr)))))
        (export "[method]tcp-socket.subscribe" (func (param "self" (borrow $ts)) (result (own $tp))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (alias outer 1 $af (type $taf))
        (alias outer 1 $tcp_sock (type $tcs))
        (alias outer 1 $net_err (type $tcerr))
        (export "create-tcp-socket" (func (param "address-family" $taf) (result (result (own $tcs) (error $tcerr)))))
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
      (alias export $poll "[method]pollable.block" (func $pblock_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.start-bind" (func $sb_fn))
      (alias export $tcp "[method]tcp-socket.finish-bind" (func $fb_fn))
      (alias export $tcp "[method]tcp-socket.start-listen" (func $sl_fn))
      (alias export $tcp "[method]tcp-socket.finish-listen" (func $fl_fn))
      (alias export $tcp "[method]tcp-socket.local-address" (func $la_fn))
      (alias export $tcp "[method]tcp-socket.subscribe" (func $sub_fn))
      (core func $f_pblock (canon lower (func $pblock_fn)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_sb (canon lower (func $sb_fn) (memory $mem)))
      (core func $f_fb (canon lower (func $fb_fn) (memory $mem)))
      (core func $f_sl (canon lower (func $sl_fn) (memory $mem)))
      (core func $f_fl (canon lower (func $fl_fn) (memory $mem)))
      (core func $f_la (canon lower (func $la_fn) (memory $mem)))
      (core func $f_sub (canon lower (func $sub_fn)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "s" "pblock" (func $pblock (param i32)))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "sb" (func $sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fb" (func $fb (param i32 i32)))
        (import "s" "sl" (func $sl (param i32 i32)))
        (import "s" "fl" (func $fl (param i32 i32)))
        (import "s" "la" (func $la (param i32 i32)))
        (import "s" "sub" (func $sub (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $net i32) (local $sock i32) (local $port i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          (local.set $net (call $inet))
          ;; '6' -> IPv6 wildcard [::]:0 bind + listen
          (if (i32.eq (local.get $mode) (i32.const 54)) (then
            (call $tc (i32.const 1) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (local.set $sock (i32.load (i32.const 1028)))
            (call $sb (local.get $sock) (local.get $net) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $pblock (call $sub (local.get $sock)))
            (call $fb (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $la (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (if (i32.eq (i32.load16_u (i32.const 1032)) (i32.const 0)) (then (unreachable)))
            (call $sl (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $pblock (call $sub (local.get $sock)))
            (call $fl (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; IPv4 socket for '4', 'e', 'd'
          (call $tc (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $sock (i32.load (i32.const 1028)))
          ;; 'd' -> unallowlisted 0.0.0.0:54322 must return AccessDenied (1)
          (if (i32.eq (local.get $mode) (i32.const 100)) (then
            (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 54322) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
            (if (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; 'e' -> explicit non-zero port 0.0.0.0:{explicit_v4_port} bind + listen
          (if (i32.eq (local.get $mode) (i32.const 101)) (then
            (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const {explicit_v4_port}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $pblock (call $sub (local.get $sock)))
            (call $fb (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $sl (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (call $pblock (call $sub (local.get $sock)))
            (call $fl (local.get $sock) (i32.const 1024))
            (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
            (return (i32.const 0))
          ))
          ;; '4' -> ephemeral 0.0.0.0:0 bind + non-zero local-address + listen
          (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fb (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $la (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $port (i32.load16_u (i32.const 1032)))
          (if (i32.eq (local.get $port) (i32.const 0)) (then (unreachable)))
          (call $sl (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fl (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "pblock" (func $f_pblock))
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "sb" (func $f_sb))
          (export "fb" (func $f_fb))
          (export "sl" (func $f_sl))
          (export "fl" (func $f_fl))
          (export "la" (func $f_la))
          (export "sub" (func $f_sub))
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
  let tcp_wasm = wat::parse_str(&wildcard_tcp_wat).expect("parse wildcard_tcp_wat");
  let ctx = Context::new();

  // 1. Ephemeral wildcard TCP bind and listen on 0.0.0.0:0 and [::]:0 (even with allow_loopback=false).
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, ..Default::default() };
  let ephemeral_bind_policy = WasmWasiPolicy::new().with_tcp(true).with_allowed_bind_addrs(["0.0.0.0:0", "[::]:0"]);
  let loader = permissive_loader(limits.clone()).with_wasi_policy(ephemeral_bind_policy.clone());
  let manifest = WasmPluginManifest::new("tcp-wild-eph").with_wasi(ephemeral_bind_policy);
  let compiled = compile_bytes(&loader, "tcp-wild-eph", tcp_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  handle.call_event("4", vec![]).await.expect("wildcard 0.0.0.0:0 TCP bind + listen must succeed");
  handle.call_event("6", vec![]).await.expect("wildcard [::]:0 TCP bind + listen must succeed");
  fiber.dispose().await.unwrap();

  // 2. Explicit non-zero port wildcard TCP bind succeeds when allowlisted, and unlisted wildcard port is denied.
  let explicit_v4_str = format!("0.0.0.0:{explicit_v4_port}");
  let explicit_bind_policy = WasmWasiPolicy::new().with_tcp(true).with_allowed_bind_addr(&explicit_v4_str);
  let loader2 = permissive_loader(limits.clone()).with_wasi_policy(explicit_bind_policy.clone());
  let manifest2 = WasmPluginManifest::new("tcp-wild-exp").with_wasi(explicit_bind_policy);
  let compiled2 = compile_bytes(&loader2, "tcp-wild-exp", tcp_wasm, CompileOptions::default()).await.unwrap();
  let (f2, h2, _) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), Some(manifest2), WasmPluginConfig::default(), None).await;

  h2.call_event("e", vec![]).await.expect("explicit allowlisted 0.0.0.0:<port> TCP bind + listen must succeed");
  h2.call_event("d", vec![]).await.expect("unallowlisted 0.0.0.0:54322 TCP bind must return AccessDenied");
  f2.dispose().await.unwrap();

  // 3. Wildcard UDP binds on 0.0.0.0 and :: (ephemeral port 0 allowed; explicit non-zero port denied by *:0 rule).
  let explicit_udp_v4 = format!("0.0.0.0:{explicit_v4_port}");
  let explicit_udp_v6 = format!("[::]:{explicit_v6_port}");
  let udp_policy = WasmWasiPolicy::new().with_udp(true).with_allowed_bind_addrs(["0.0.0.0:0", "[::]:0"]);
  let udp_loader = permissive_loader(limits.clone()).with_wasi_policy(udp_policy.clone()).with_allowed_provides(["udp_wild"]);
  let udp_manifest = WasmPluginManifest::new("udp-wild").with_allowed_provides(["udp_wild"]).with_wasi(udp_policy);
  let udp_compiled = compile_bytes(&udp_loader, "udp-wild", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (uf, uh, _) = common::mount_compiled(&ctx, &udp_loader, udp_compiled, Inject::default(), Some(udp_manifest), e2e_cfg("udp_wild"), None).await;

  for bind_addr in ["0.0.0.0:0", "[::]:0"] {
    let bound = uh.call_service("udp_wild", "udp_bind", encode_postcard(&bind_addr.to_owned()).unwrap()).await.unwrap_or_else(|e| panic!("allowlisted wildcard UDP bind {bind_addr} failed: {e}"));
    assert!(!bound.is_empty());
  }
  for denied_addr in [explicit_udp_v4.as_str(), explicit_udp_v6.as_str()] {
    let err = uh.call_service("udp_wild", "udp_bind", encode_postcard(&denied_addr.to_owned()).unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("udp bind failed"), "expected fixed-port UDP bind {denied_addr} to be denied under *:0 rule, got: {err}");
  }
  uf.dispose().await.unwrap();

  // 4. Explicit non-zero UDP wildcard bind denied when only a different port is allowlisted.
  let udp_strict_policy = WasmWasiPolicy::new().with_udp(true).with_allowed_bind_addr(&explicit_udp_v4);
  let udp_strict_loader = permissive_loader(limits).with_wasi_policy(udp_strict_policy.clone()).with_allowed_provides(["udp_strict"]);
  let udp_strict_manifest = WasmPluginManifest::new("udp-strict").with_allowed_provides(["udp_strict"]).with_wasi(udp_strict_policy);
  let udp_strict_compiled = compile_bytes(&udp_strict_loader, "udp-strict", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (usf, ush, _) = common::mount_compiled(&ctx, &udp_strict_loader, udp_strict_compiled, Inject::default(), Some(udp_strict_manifest), e2e_cfg("udp_strict"), None).await;

  let ok_exp = ush.call_service("udp_strict", "udp_bind", encode_postcard(&explicit_udp_v4).unwrap()).await.expect("explicit allowlisted UDP wildcard bind must succeed");
  assert!(!ok_exp.is_empty());
  let denied_exp = ush.call_service("udp_strict", "udp_bind", encode_postcard(&"0.0.0.0:54322".to_owned()).unwrap()).await.unwrap_err();
  assert!(denied_exp.to_string().contains("udp bind failed"), "expected unallowlisted wildcard UDP bind denial, got: {denied_exp}");
  usf.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_outbound_rejects_unspecified_ips_even_when_allowlisted() {
  // WAT component testing outbound TcpConnect, connected UdpStream (UdpSend+UdpReceive),
  // and unconnected UdpSend to 0.0.0.0:8080 and [::]:8080 -> all must return AccessDenied (1).
  let outbound_unspec_wat = r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p_self (sub resource)))
        (export "[method]pollable.block" (func (param "self" (borrow $p_self))))
      ))
      (alias export $poll "pollable" (type $pollable))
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
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (alias outer 1 $network (type $tnw))
        (alias outer 1 $net_err (type $terr))
        (alias outer 1 $ipsa (type $tipsa))
        (export "tcp-socket" (type $ts (sub resource)))
        (export "[method]tcp-socket.start-connect" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "remote-address" $tipsa) (result (result (error $terr)))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (alias outer 1 $af (type $taf))
        (alias outer 1 $tcp_sock (type $tcs))
        (alias outer 1 $net_err (type $tcerr))
        (export "create-tcp-socket" (func (param "address-family" $taf) (result (result (own $tcs) (error $tcerr)))))
      ))
      (import "wasi:sockets/udp@0.2.0" (instance $udp
        (alias outer 1 $pollable (type $up))
        (alias outer 1 $network (type $unw))
        (alias outer 1 $net_err (type $uerr))
        (alias outer 1 $ipsa (type $uipsa))
        (type $out_dg_rec_def (record (field "data" (list u8)) (field "remote-address" (option $uipsa))))
        (export "outgoing-datagram" (type $out_dg_rec (eq $out_dg_rec_def)))
        (export "udp-socket" (type $us (sub resource)))
        (export "incoming-datagram-stream" (type $in_dg (sub resource)))
        (export "outgoing-datagram-stream" (type $out_dg (sub resource)))
        (export "[method]udp-socket.start-bind" (func (param "self" (borrow $us)) (param "network" (borrow $unw)) (param "local-address" $uipsa) (result (result (error $uerr)))))
        (export "[method]udp-socket.finish-bind" (func (param "self" (borrow $us)) (result (result (error $uerr)))))
        (export "[method]udp-socket.stream" (func (param "self" (borrow $us)) (param "remote-address" (option $uipsa)) (result (result (tuple (own $in_dg) (own $out_dg)) (error $uerr)))))
        (export "[method]udp-socket.subscribe" (func (param "self" (borrow $us)) (result (own $up))))
        (export "[method]outgoing-datagram-stream.check-send" (func (param "self" (borrow $out_dg)) (result (result u64 (error $uerr)))))
        (export "[method]outgoing-datagram-stream.send" (func (param "self" (borrow $out_dg)) (param "datagrams" (list $out_dg_rec)) (result (result u64 (error $uerr)))))
      ))
      (alias export $udp "udp-socket" (type $udp_sock))
      (import "wasi:sockets/udp-create-socket@0.2.0" (instance $uc
        (alias outer 1 $af (type $uaf))
        (alias outer 1 $udp_sock (type $ucs))
        (alias outer 1 $net_err (type $ucerr))
        (export "create-udp-socket" (func (param "address-family" $uaf) (result (result (own $ucs) (error $ucerr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 16384))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $poll "[method]pollable.block" (func $pblock_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.start-connect" (func $tsc_fn))
      (alias export $uc "create-udp-socket" (func $uc_fn))
      (alias export $udp "[method]udp-socket.start-bind" (func $usb_fn))
      (alias export $udp "[method]udp-socket.finish-bind" (func $ufb_fn))
      (alias export $udp "[method]udp-socket.stream" (func $ust_fn))
      (alias export $udp "[method]udp-socket.subscribe" (func $usub_fn))
      (alias export $udp "[method]outgoing-datagram-stream.check-send" (func $ucs_fn))
      (alias export $udp "[method]outgoing-datagram-stream.send" (func $usend_fn))
      (core func $f_pblock (canon lower (func $pblock_fn)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_tsc (canon lower (func $tsc_fn) (memory $mem)))
      (core func $f_uc (canon lower (func $uc_fn) (memory $mem)))
      (core func $f_usb (canon lower (func $usb_fn) (memory $mem)))
      (core func $f_ufb (canon lower (func $ufb_fn) (memory $mem)))
      (core func $f_ust (canon lower (func $ust_fn) (memory $mem)))
      (core func $f_usub (canon lower (func $usub_fn)))
      (core func $f_ucs (canon lower (func $ucs_fn) (memory $mem)))
      (core func $f_usend (canon lower (func $usend_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 1))
        (import "s" "pblock" (func $pblock (param i32)))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "tsc" (func $tsc (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "uc" (func $uc (param i32 i32)))
        (import "s" "usb" (func $usb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "ufb" (func $ufb (param i32 i32)))
        (import "s" "ust" (func $ust (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "usub" (func $usub (param i32) (result i32)))
        (import "s" "ucs" (func $ucs (param i32 i32)))
        (import "s" "usend" (func $usend (param i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $net i32) (local $t4 i32) (local $t6 i32) (local $u4 i32) (local $u6 i32) (local $out i32)
          (local.set $net (call $inet))

          ;; 1. TcpConnect to 0.0.0.0:8080 -> must return Err (AccessDenied=1 or InvalidArgument=3)
          (call $tc (i32.const 0) (i32.const 1024))
          (local.set $t4 (i32.load (i32.const 1028)))
          (call $tsc (local.get $t4) (local.get $net) (i32.const 0) (i32.const 8080) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 3))) (then (unreachable)))

          ;; 2. TcpConnect to [::]:8080 -> must return Err (AccessDenied=1 or InvalidArgument=3)
          (call $tc (i32.const 1) (i32.const 1024))
          (local.set $t6 (i32.load (i32.const 1028)))
          (call $tsc (local.get $t6) (local.get $net) (i32.const 1) (i32.const 8080) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 1025)) (i32.const 3))) (then (unreachable)))

          ;; 3. UDP IPv4 connected stream(Some(0.0.0.0:8080)) (checks UdpSend + UdpReceive) -> must return Err (AccessDenied=1 or InvalidArgument=3)
          (call $uc (i32.const 0) (i32.const 1024))
          (local.set $u4 (i32.load (i32.const 1028)))
          (call $usb (local.get $u4) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $usub (local.get $u4)))
          (call $ufb (local.get $u4) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $ust (local.get $u4) (i32.const 1) (i32.const 0) (i32.const 8080) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 3))) (then (unreachable)))

          ;; 4. UDP IPv4 unconnected stream(None) + send(remote=Some(0.0.0.0:8080)) (checks UdpSend) -> must return Err (AccessDenied=1 or InvalidArgument=3)
          (call $ust (local.get $u4) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $out (i32.load (i32.const 1032)))
          (call $ucs (local.get $out) (i32.const 1024))
          ;; outgoing-datagram at 4096: [ptr:u32, len:u32, opt_tag:u8=1, pad(3), ipsa_tag:u8=0, pad(3), port:u16=8080, ipv4=(0,0,0,0)]
          (i32.store (i32.const 4096) (i32.const 8192))
          (i32.store (i32.const 4100) (i32.const 4))
          (i32.store8 (i32.const 4104) (i32.const 1))
          (i32.store8 (i32.const 4108) (i32.const 0))
          (i32.store16 (i32.const 4112) (i32.const 8080))
          (i32.store (i32.const 4114) (i32.const 0))
          (call $usend (local.get $out) (i32.const 4096) (i32.const 1) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 1032)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 1032)) (i32.const 3))) (then (unreachable)))

          ;; 5. UDP IPv6 connected stream(Some([::]:8080)) (checks UdpSend + UdpReceive) -> must return Err (AccessDenied=1 or InvalidArgument=3)
          (call $uc (i32.const 1) (i32.const 1024))
          (local.set $u6 (i32.load (i32.const 1028)))
          (call $usb (local.get $u6) (local.get $net) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $usub (local.get $u6)))
          (call $ufb (local.get $u6) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $ust (local.get $u6) (i32.const 1) (i32.const 1) (i32.const 8080) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 3))) (then (unreachable)))

          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "pblock" (func $f_pblock))
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "tsc" (func $f_tsc))
          (export "uc" (func $f_uc))
          (export "usb" (func $f_usb))
          (export "ufb" (func $f_ufb))
          (export "ust" (func $f_ust))
          (export "usub" (func $f_usub))
          (export "ucs" (func $f_ucs))
          (export "usend" (func $f_usend))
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
  let wasm = wat::parse_str(outbound_unspec_wat).expect("parse outbound_unspec_wat");
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, ..Default::default() };
  let policy = WasmWasiPolicy::new().with_tcp(true).with_udp(true).with_allow_loopback(true).with_block_private_ips(false).with_allowed_socket_addrs(["0.0.0.0:8080", "[::]:8080"]);
  let loader = permissive_loader(limits).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("unspec-outbound").with_wasi(policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "unspec-outbound", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  handle.call_event("go", vec![]).await.expect("outbound TcpConnect/UdpSend/UdpReceive to 0.0.0.0 and :: must all return AccessDenied");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_dns_denies_mixed_case_internal_hostnames_even_when_allowlisted() {
  let ctx = Context::new();
  let limits = WasmResourceLimits { wasi_allow_ip_name_lookup: true, ..Default::default() };

  // 1. Even when explicitly allowlisted, mixed-case internal/localhost domains must be denied
  //    (both with default features and under minimal `--no-default-features --features host`).
  let policy = WasmWasiPolicy::new()
    .with_ip_name_lookup(true)
    .with_allow_loopback(false)
    .with_block_private_ips(true)
    .with_allowed_dns_hosts(["app.Localhost", "printer.LOCAL", "api.Internal", "Metadata.Google.Internal", "localhost", "café.LOCAL"]);
  let loader = permissive_loader(limits.clone()).with_wasi_policy(policy.clone()).with_allowed_provides(["dns_mixed"]);
  let manifest = WasmPluginManifest::new("dns-mixed").with_allowed_provides(["dns_mixed"]).with_wasi(policy);
  let compiled = compile_bytes(&loader, "dns-mixed", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), e2e_cfg("dns_mixed"), None).await;

  for blocked in ["app.Localhost:80", "app.LOCALHOST.:80", "printer.LOCAL:80", "api.Internal:80", "Metadata.Google.Internal:80", "LOCALHOST:80", "café.LOCAL:80"] {
    let err = handle.call_service("dns_mixed", "dns_lookup", encode_postcard(&blocked.to_owned()).unwrap()).await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("dns lookup failed") && msg.contains("PermissionDenied"), "expected PermissionDenied for mixed-case blocked host {blocked}, got: {msg}");
  }
  fiber.dispose().await.unwrap();

  // 2. Allowlisted uppercase/trailing-dot localhost still normalizes and resolves when allow_loopback=true.
  let loopback_policy = WasmWasiPolicy::new().with_ip_name_lookup(true).with_allow_loopback(true).with_allowed_dns_host("localhost");
  let loader2 = permissive_loader(limits).with_wasi_policy(loopback_policy.clone()).with_allowed_provides(["dns_ok"]);
  let manifest2 = WasmPluginManifest::new("dns-ok").with_allowed_provides(["dns_ok"]).with_wasi(loopback_policy);
  let compiled2 = compile_bytes(&loader2, "dns-ok", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (f2, h2, _) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), Some(manifest2), e2e_cfg("dns_ok"), None).await;

  for allowed in ["LOCALHOST:80", "LocalHost.:80"] {
    let res =
      h2.call_service("dns_ok", "dns_lookup", encode_postcard(&allowed.to_owned()).unwrap()).await.unwrap_or_else(|e| panic!("expected {allowed} to resolve when allow_loopback=true, got: {e}"));
    assert!(!res.is_empty());
  }
  f2.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_transient_descriptor_reclamation_preserves_preopens_and_high_count_untrack() {
  let ctx = Context::new();
  let dir = common::TempDir::new("wasi-desc-reclaim");
  std::fs::write(dir.path().join("hello.txt"), b"hello").expect("write hello.txt");

  let desc_wat = r#"
    (component
      (import "wasi:filesystem/types@0.2.0" (instance $fs
        (type $oflags_def (flags "create" "directory" "exclusive" "truncate"))
        (export "open-flags" (type $open-flags (eq $oflags_def)))
        (type $dflags_def (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
        (export "descriptor-flags" (type $desc-flags (eq $dflags_def)))
        (type $pflags_def (flags "symlink-follow"))
        (export "path-flags" (type $path-flags (eq $pflags_def)))
        (type $err_def (enum
          "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist"
          "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io"
          "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device"
          "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory"
          "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow"
          "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
        (export "error-code" (type $err-code (eq $err_def)))
        (export "descriptor" (type $descriptor (sub resource)))
        (export "[method]descriptor.open-at" (func
          (param "self" (borrow $descriptor))
          (param "path-flags" $path-flags)
          (param "path" string)
          (param "open-flags" $open-flags)
          (param "flags" $desc-flags)
          (result (result (own $descriptor) (error $err-code)))))
      ))
      (alias export $fs "descriptor" (type $desc))
      (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
        (alias outer 1 $desc (type $pd))
        (export "get-directories" (func (result (list (tuple (own $pd) string)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 1)
        (data (i32.const 1024) "hello.txt")
        (global $bump (mut i32) (i32.const 4096))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $preopens "get-directories" (func $get_dirs_fn))
      (alias export $fs "[method]descriptor.open-at" (func $open_at_fn))
      (core func $f_get_dirs (canon lower (func $get_dirs_fn) (memory $mem) (realloc $realloc)))
      (core func $f_open_at (canon lower (func $open_at_fn) (memory $mem)))
      (core func $f_desc_drop (canon resource.drop $desc))
      (core module $m
        (import "w" "memory" (memory 1))
        (import "w" "get-dirs" (func $get_dirs (param i32)))
        (import "w" "open-at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "w" "desc-drop" (func $desc_drop (param i32)))
        (global $preopen (mut i32) (i32.const -1))
        (func (export "apply") (param i32 i32) (result i32)
          (local $ptr i32)
          (call $get_dirs (i32.const 2048))
          ;; list<(own<descriptor>, string)>: (ptr, len) at 2048; first element's descriptor handle at *ptr
          (local.set $ptr (i32.load (i32.const 2048)))
          (global.set $preopen (i32.load (local.get $ptr)))
          (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param $topic_ptr i32) (param $topic_len i32) (param i32 i32) (result i32)
          (local $i i32)
          ;; If topic starts with 'c' ("churn"), open and drop 64 times in one call.
          (if (i32.eq (i32.load8_u (local.get $topic_ptr)) (i32.const 99))
            (then
              (loop $churn
                (call $open_at (global.get $preopen) (i32.const 0) (i32.const 1024) (i32.const 9) (i32.const 0) (i32.const 1) (i32.const 2560))
                (if (i32.ne (i32.load8_u (i32.const 2560)) (i32.const 0))
                  (then (unreachable)))
                (call $desc_drop (i32.load (i32.const 2564)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br_if $churn (i32.lt_u (local.get $i) (i32.const 64)))
              )
            )
            (else
              ;; Otherwise ("leak"): open-at and intentionally leak the returned descriptor handle.
              (call $open_at (global.get $preopen) (i32.const 0) (i32.const 1024) (i32.const 9) (i32.const 0) (i32.const 1) (i32.const 2560))
              (if (i32.ne (i32.load8_u (i32.const 2560)) (i32.const 0))
                (then (unreachable)))
            )
          )
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "w" (instance
          (export "memory" (memory $mem))
          (export "get-dirs" (func $f_get_dirs))
          (export "open-at" (func $f_open_at))
          (export "desc-drop" (func $f_desc_drop))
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
  let wasm = wat::parse_str(desc_wat).expect("parse desc_wat");
  let policy = WasmWasiPolicy::new().with_preopened_dir(cordis_package_wasm::WasmWasiPreopenDir::read_only(dir.path().to_string_lossy().into_owned(), "/work"));
  let limits = WasmResourceLimits { max_wasi_resources: 16, max_concurrent_instances: Some(1), ..Default::default() };
  let loader = permissive_loader(limits).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("desc-reclaim").with_wasi(policy);
  let compiled = compile_bytes(&loader, "desc-reclaim", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;

  // 24 leaked open-at descriptors > max_wasi_resources (16): per-call reset must reclaim leaked
  // open-at descriptors while keeping the cached preopened directory handle valid across all calls.
  for i in 0..24 {
    handle.call_event("leak", vec![]).await.unwrap_or_else(|e| panic!("leaked open-at call {i} failed: {e}"));
  }
  // 64 create+drop cycles within one invocation must succeed with max_wasi_resources=16.
  handle.call_event("churn", vec![]).await.expect("high-count open-at + drop churn must succeed");
  fiber.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_udp_receive_clamps_max_results_and_dns_skip_charges_host_calls() {
  // 1. UDP incoming-datagram-stream.receive with max_results = u64::MAX must clamp to MAX_UDP_DATAGRAMS (16).
  let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let recv_addr = receiver.local_addr().unwrap();
  drop(receiver);
  let udp_recv_wat = format!(
    r#"(component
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
        (type $in_dg_rec_def (record (field "data" (list u8)) (field "remote-address" $uipsa)))
        (export "incoming-datagram" (type $in_dg_rec (eq $in_dg_rec_def)))
        (export "udp-socket" (type $udp_sock (sub resource)))
        (export "incoming-datagram-stream" (type $in_dg (sub resource)))
        (export "outgoing-datagram-stream" (type $out_dg (sub resource)))
        (export "[method]udp-socket.start-bind" (func (param "self" (borrow $udp_sock)) (param "network" (borrow $unw)) (param "local-address" $uipsa) (result (result (error $uerr)))))
        (export "[method]udp-socket.finish-bind" (func (param "self" (borrow $udp_sock)) (result (result (error $uerr)))))
        (export "[method]udp-socket.stream" (func (param "self" (borrow $udp_sock)) (param "remote-address" (option $uipsa)) (result (result (tuple (own $in_dg) (own $out_dg)) (error $uerr)))))
        (export "[method]incoming-datagram-stream.receive" (func (param "self" (borrow $in_dg)) (param "max-results" u64) (result (result (list $in_dg_rec) (error $uerr)))))
      ))
      (alias export $udp "udp-socket" (type $udp_sock))
      (import "wasi:sockets/udp-create-socket@0.2.0" (instance $uc
        (alias outer 1 $af (type $uaf))
        (alias outer 1 $udp_sock (type $us))
        (alias outer 1 $net_err (type $ucerr))
        (export "create-udp-socket" (func (param "address-family" $uaf) (result (result (own $us) (error $ucerr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 4)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local $mask i32)
          (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
          (local.set $p (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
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
      (alias export $udp "[method]incoming-datagram-stream.receive" (func $recv_fn))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_uc (canon lower (func $uc_fn) (memory $mem)))
      (core func $f_sb (canon lower (func $sb_fn) (memory $mem)))
      (core func $f_fb (canon lower (func $fb_fn) (memory $mem)))
      (core func $f_st (canon lower (func $st_fn) (memory $mem)))
      (core func $f_recv (canon lower (func $recv_fn) (memory $mem) (realloc $realloc)))
      (core module $m
        (import "env" "memory" (memory 4))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "uc" (func $uc (param i32 i32)))
        (import "s" "sb" (func $sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fb" (func $fb (param i32 i32)))
        (import "s" "st" (func $st (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "recv" (func $recv (param i32 i64 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $net i32) (local $u i32) (local $in i32) (local $cnt i32)
          (local.set $net (call $inet))
          (call $uc (i32.const 0) (i32.const 1024))
          (local.set $u (i32.load (i32.const 1028)))
          (call $sb (local.get $u) (local.get $net) (i32.const 0) (i32.const {port}) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (call $fb (local.get $u) (i32.const 1024))
          (call $st (local.get $u) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
          (local.set $in (i32.load (i32.const 1028)))
          ;; Request u64::MAX datagrams: host must clamp max_results to 16 without OOM/trap.
          (call $recv (local.get $in) (i64.const -1) (i32.const 1100))
          (if (i32.ne (i32.load8_u (i32.const 1100)) (i32.const 0)) (then (unreachable)))
          (local.set $cnt (i32.load (i32.const 1108)))
          (i32.store (i32.const 2048) (local.get $cnt))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 4))
          (i32.const 256))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "inet" (func $f_inet))
          (export "uc" (func $f_uc))
          (export "sb" (func $f_sb))
          (export "fb" (func $f_fb))
          (export "st" (func $f_st))
          (export "recv" (func $f_recv))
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
    )"#,
    port = recv_addr.port(),
  );
  let wasm = wat::parse_str(&udp_recv_wat).expect("parse udp_recv_wat");
  let policy = WasmWasiPolicy::new().with_udp(true).with_allow_loopback(true).with_allowed_bind_addr(recv_addr.to_string());
  let limits = WasmResourceLimits { wasi_allow_udp: true, ..Default::default() };
  let loader = permissive_loader(limits).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("udp-recv-clamp").with_wasi(policy);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "udp-recv-clamp", wasm, CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), WasmPluginConfig::default(), None).await;
  let _ = sender.send_to(b"hi", recv_addr).await;
  let raw = handle.call_service("probe", "recv", vec![]).await.expect("clamped receive must succeed");
  let cnt = u32::from_le_bytes(raw.try_into().expect("4-byte count"));
  assert!(cnt <= 16, "incoming-datagram-stream.receive must clamp to <= 16, got {cnt}");
  fiber.dispose().await.unwrap();

  // 2. DNS resolve-next-address charges host calls per skipped disallowed IP.
  // Pick a local hostname from /etc/hosts (e.g. "ip6-localhost") that is not blocked by name
  // when allow_loopback=false but resolves to a disallowed loopback/private IP.
  let dns_probe_host = if tokio::net::lookup_host("ip6-localhost:0").await.is_ok_and(|mut it| it.next().is_some()) {
    Some("ip6-localhost")
  } else if tokio::net::lookup_host("ip6-loopback:0").await.is_ok_and(|mut it| it.next().is_some()) {
    Some("ip6-loopback")
  } else {
    None
  };
  if let Some(probe_host) = dns_probe_host {
    let dns_skip_wat = format!(
      r#"(component
    (import "wasi:io/poll@0.2.0" (instance $poll
      (export "pollable" (type (sub resource)))
      (export "[method]pollable.block" (func (param "self" (borrow 0))))
    ))
    (alias export $poll "pollable" (type $pollable))
    (import "wasi:sockets/network@0.2.0" (instance $net
      (export "network" (type (sub resource)))
      (type $net_err_def (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
      (export "error-code" (type (eq $net_err_def)))
      (type $ip_def (variant (case "ipv4" (tuple u8 u8 u8 u8)) (case "ipv6" (tuple u16 u16 u16 u16 u16 u16 u16 u16))))
      (export "ip-address" (type (eq $ip_def)))
    ))
    (alias export $net "network" (type $network))
    (alias export $net "error-code" (type $net_err))
    (alias export $net "ip-address" (type $ip))
    (import "wasi:sockets/instance-network@0.2.0" (instance $inet
      (alias outer 1 $network (type $nw))
      (export "instance-network" (func (result (own $nw))))
    ))
    (import "wasi:sockets/ip-name-lookup@0.2.0" (instance $dns
      (alias outer 1 $network (type $dnw))
      (alias outer 1 $net_err (type $derr))
      (alias outer 1 $ip (type $dip))
      (alias outer 1 $pollable (type $dpoll))
      (export "resolve-address-stream" (type $ras (sub resource)))
      (export "resolve-addresses" (func (param "network" (borrow $dnw)) (param "name" string) (result (result (own $ras) (error $derr)))))
      (export "[method]resolve-address-stream.resolve-next-address" (func (param "self" (borrow $ras)) (result (result (option $dip) (error $derr)))))
      (export "[method]resolve-address-stream.subscribe" (func (param "self" (borrow $ras)) (result (own $dpoll))))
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
    (alias export $dns "resolve-addresses" (func $res_fn))
    (alias export $dns "[method]resolve-address-stream.resolve-next-address" (func $next_fn))
    (alias export $dns "[method]resolve-address-stream.subscribe" (func $sub_fn))
    (alias export $poll "[method]pollable.block" (func $blk_fn))
    (core func $f_inet (canon lower (func $inet_fn)))
    (core func $f_res (canon lower (func $res_fn) (memory $mem)))
    (core func $f_next (canon lower (func $next_fn) (memory $mem)))
    (core func $f_sub (canon lower (func $sub_fn)))
    (core func $f_blk (canon lower (func $blk_fn)))
    (core module $m
      (import "env" "memory" (memory 2))
      (import "d" "inet" (func $inet (result i32)))
      (import "d" "res" (func $res (param i32 i32 i32 i32)))
      (import "d" "next" (func $next (param i32 i32)))
      (import "d" "sub" (func $sub (param i32) (result i32)))
      (import "d" "blk" (func $blk (param i32)))
      (data (i32.const 512) "{host}")
      (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
      (func (export "dispose"))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (local $net i32) (local $ras i32) (local $p i32)
        (local.set $net (call $inet))
        (call $res (local.get $net) (i32.const 512) (i32.const {host_len}) (i32.const 1024))
        (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
        (local.set $ras (i32.load (i32.const 1028)))
        (local.set $p (call $sub (local.get $ras)))
        (call $blk (local.get $p))
        ;; resolve-next-address skips disallowed loopback IP, charging host calls per skip.
        (call $next (local.get $ras) (i32.const 1100))
        (i32.const 0))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
    )
    (core instance $i (instantiate $m
      (with "env" (instance (export "memory" (memory $mem))))
      (with "d" (instance
        (export "inet" (func $f_inet))
        (export "res" (func $f_res))
        (export "next" (func $f_next))
        (export "sub" (func $f_sub))
        (export "blk" (func $f_blk))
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
  )"#,
      host = probe_host,
      host_len = probe_host.len(),
    );
    let dns_wasm = wat::parse_str(&dns_skip_wat).expect("parse dns_skip_wat");
    let dns_policy = WasmWasiPolicy::new().with_ip_name_lookup(true).with_allow_loopback(false).with_allowed_dns_host(probe_host);
    // 4 setup host calls (inet, resolve-addresses, subscribe, block) + 1st resolve-next-address (skips ::1) = 5.
    // With max_host_calls = 5, the 2nd loop iteration in resolve-next-address must trap with host call limit exceeded!
    let dns_limits = WasmResourceLimits { wasi_allow_ip_name_lookup: true, max_host_calls: Some(5), ..Default::default() };
    let dns_loader = permissive_loader(dns_limits).with_wasi_policy(dns_policy.clone());
    let dns_manifest = WasmPluginManifest::new("dns-skip-meter").with_wasi(dns_policy);
    let dns_compiled = compile_bytes(&dns_loader, "dns-skip-meter", dns_wasm, CompileOptions::default()).await.unwrap();
    let (df, dh, _) = common::mount_compiled(&ctx, &dns_loader, dns_compiled, Inject::default(), Some(dns_manifest), WasmPluginConfig::default(), None).await;
    let dns_err = dh.call_event("go", vec![]).await.expect_err("DNS skip loop must charge host calls per skipped IP").to_string();
    assert!(dns_err.contains("host call limit"), "expected host call limit trap during DNS skip, got: {dns_err}");
    df.dispose().await.unwrap();
  }
}

#[test]
fn wasi_socket_and_dns_cidr_port_range_wildcard_validation_and_clamping() {
  // 1. Valid CIDR, port range, wildcard port, and wildcard DNS rules pass validation.
  let valid = WasmWasiPolicy::new()
    .with_tcp(true)
    .with_udp(true)
    .with_ip_name_lookup(true)
    .with_allowed_socket_addrs(["127.0.0.0/8:8000-9000", "10.0.0.0/8:*", "[::1]/128:8080-8090", "[fd00::]/16:*", "192.168.1.5:443"])
    .with_allowed_dns_hosts(["*.example.com", "*.localhost", "api.example.org"]);
  valid.validate().unwrap();

  // 2. Invalid CIDR prefixes, inverted/zero port ranges, and malformed wildcard DNS rules are rejected.
  for bad_sock in ["127.0.0.0/33:80", "[::1]/129:80", "127.0.0.1:9000-8000", "127.0.0.1:80-0", "127.0.0.1:80-70000", "127.0.0.0/8", "[::1]/128", "127.0.0.1:**", "127.0.0.1:80-*", "127.0.0.0/abc:80"] {
    let p = WasmWasiPolicy::new().with_allowed_socket_addr(bad_sock);
    assert!(matches!(p.validate(), Err(WasmHostError::InvalidManifest(_))), "expected invalid manifest for socket rule {bad_sock:?}");
  }
  for bad_dns in ["*", "*.", "*.*.example.com", "sub.*.example.com", "foo*.example.com", "*.example..com", "*.bad:80.com", "*.bad host.com"] {
    let p = WasmWasiPolicy::new().with_allowed_dns_host(bad_dns);
    assert!(matches!(p.validate(), Err(WasmHostError::InvalidManifest(_))), "expected invalid manifest for DNS rule {bad_dns:?}");
  }

  // 3. Capability ceiling clamping intersects CIDRs, port ranges, wildcard ports, and wildcard DNS without ever escalating.
  let ceiling =
    WasmWasiPolicy::new().with_tcp(true).with_ip_name_lookup(true).with_allowed_socket_addrs(["10.0.0.0/8:8000-9000", "[fd00::]/16:*"]).with_allowed_dns_hosts(["*.example.com", "exact.test"]);
  let requested = WasmWasiPolicy::new()
    .with_tcp(true)
    .with_ip_name_lookup(true)
    .with_allowed_socket_addrs([
      "10.1.0.0/16:8500-9500", // intersects to 10.1.0.0/16:8500-9000
      "10.2.3.4:*",            // intersects to 10.2.3.4:8000-9000
      "192.168.0.0/16:*",      // disjoint -> dropped
      "[fd00:1::]/32:443",     // inside [fd00::]/16:* -> kept
    ])
    .with_allowed_dns_hosts([
      "api.example.com",   // covered by *.example.com -> kept
      "*.sub.example.com", // narrower wildcard covered by *.example.com -> kept
      "example.com",       // apex NOT covered by *.example.com -> dropped
      "*.exact.test",      // broader than exact.test -> dropped
      "exact.test",        // exact match -> kept
    ]);
  let clamped = requested.clamp_to(&ceiling, WasmWasiClampLimits { allow_tcp: true, allow_udp: true, allow_ip_name_lookup: true, max_socket_addrs: 16, ..Default::default() });
  assert!(clamped.allowed_socket_addrs.contains("10.1.0.0/16:8500-9000"), "got: {:?}", clamped.allowed_socket_addrs);
  assert!(clamped.allowed_socket_addrs.contains("10.2.3.4:8000-9000"), "got: {:?}", clamped.allowed_socket_addrs);
  assert!(clamped.allowed_socket_addrs.contains("[fd00:1::/32]:443"), "got: {:?}", clamped.allowed_socket_addrs);
  assert!(!clamped.allowed_socket_addrs.iter().any(|s| s.starts_with("192.168.")));

  assert!(clamped.allowed_dns_hosts.contains("api.example.com"), "got: {:?}", clamped.allowed_dns_hosts);
  assert!(clamped.allowed_dns_hosts.contains("*.sub.example.com"), "got: {:?}", clamped.allowed_dns_hosts);
  assert!(clamped.allowed_dns_hosts.contains("exact.test"), "got: {:?}", clamped.allowed_dns_hosts);
  assert!(!clamped.allowed_dns_hosts.contains("example.com"), "apex must not match *.example.com");
  assert!(!clamped.allowed_dns_hosts.contains("*.exact.test"), "wildcard must not escalate exact host");

  // 4. Canonical digest is deterministic regardless of insertion order, and clamp_to canonicalizes equivalent spellings.
  let m1 = WasmPluginManifest::new("cidr-plugin")
    .with_wasi(WasmWasiPolicy::new().with_tcp(true).with_allowed_socket_addrs(["10.0.0.0/8:8000", "127.0.0.1:*"]).with_allowed_dns_hosts(["*.example.com", "api.example.org"]));
  let m2 = WasmPluginManifest::new("cidr-plugin")
    .with_wasi(WasmWasiPolicy::new().with_tcp(true).with_allowed_socket_addrs(["127.0.0.1:*", "10.0.0.0/8:8000"]).with_allowed_dns_hosts(["api.example.org", "*.example.com"]));
  assert_eq!(manifest_canonical_digest(&m1), manifest_canonical_digest(&m2));

  let norm_ceil = WasmWasiPolicy::new().with_tcp(true).with_ip_name_lookup(true).with_allowed_socket_addr("10.0.0.0/8:8000").with_allowed_dns_host("*.example.com");
  let unnorm_req = WasmWasiPolicy::new().with_tcp(true).with_ip_name_lookup(true).with_allowed_socket_addr("10.1.2.3/8:8000-8000").with_allowed_dns_host("*.EXAMPLE.COM.");
  let norm_clamped = unnorm_req.clamp_to(&norm_ceil, WasmWasiClampLimits { allow_tcp: true, allow_ip_name_lookup: true, max_socket_addrs: 8, ..Default::default() });
  assert!(norm_clamped.allowed_socket_addrs.contains("10.0.0.0/8:8000"));
  assert!(norm_clamped.allowed_dns_hosts.contains("*.example.com"));
}

#[tokio::test]
async fn wasi_sockets_runtime_enforces_cidr_port_range_wildcard_port_and_wildcard_dns() {
  use tokio::net::UdpSocket;

  let ctx = Context::new();
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_udp: true, wasi_allow_ip_name_lookup: true, ..Default::default() };

  // 1. TCP connect allowed by CIDR + port range and denied for a port outside that range.
  let allowed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let allowed_port = allowed_listener.local_addr().unwrap().port();
  let allowed_addr = allowed_listener.local_addr().unwrap().to_string();

  // Bind a second listener guaranteed to have a distinct port; build a 1-port range [allowed_port..=allowed_port] on 127.0.0.0/8.
  let denied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let denied_addr = denied_listener.local_addr().unwrap().to_string();
  let range_rule = format!("127.0.0.0/8:{allowed_port}-{allowed_port}");

  let echo_task = tokio::spawn(async move {
    let (mut sock, _) = allowed_listener.accept().await.unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.unwrap();
    let mut reply = b"cidr:".to_vec();
    reply.extend_from_slice(&buf);
    sock.write_all(&reply).await.unwrap();
  });

  let policy = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_allowed_socket_addr(&range_rule);
  let loader = permissive_loader(limits.clone()).with_allowed_provides(["sock_cidr"]).with_wasi_policy(policy.clone());
  let manifest = WasmPluginManifest::new("sock-cidr").with_allowed_provides(["sock_cidr"]).with_wasi(policy);
  let compiled = compile_bytes(&loader, "sock-cidr", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (fiber, handle, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), Some(manifest), e2e_cfg("sock_cidr"), None).await;

  let reply = handle.call_service("sock_cidr", "tcp_roundtrip", encode_postcard(&(allowed_addr, b"hi".to_vec())).unwrap()).await.expect("CIDR+port-range TCP connect must succeed");
  assert_eq!(reply, b"cidr:hi");
  echo_task.await.unwrap();

  let out_of_range = handle.call_service("sock_cidr", "tcp_roundtrip", encode_postcard(&(denied_addr, b"no".to_vec())).unwrap()).await.unwrap_err();
  assert!(out_of_range.to_string().contains("tcp connect failed"), "port outside CIDR port range must be denied, got: {out_of_range}");
  fiber.dispose().await.unwrap();

  // 2. UDP outbound allowed by CIDR + wildcard port (127.0.0.0/8:*).
  let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let udp_peer_addr = udp_peer.local_addr().unwrap().to_string();
  let udp_task = tokio::spawn(async move {
    let mut buf = [0u8; 64];
    let (n, from) = udp_peer.recv_from(&mut buf).await.unwrap();
    let mut reply = b"wc:".to_vec();
    reply.extend_from_slice(&buf[..n]);
    udp_peer.send_to(&reply, from).await.unwrap();
  });

  let udp_policy = WasmWasiPolicy::new().with_udp(true).with_allow_loopback(true).with_allowed_socket_addr("127.0.0.0/8:*");
  let udp_loader = permissive_loader(limits.clone()).with_allowed_provides(["sock_wc_udp"]).with_wasi_policy(udp_policy.clone());
  let udp_manifest = WasmPluginManifest::new("sock-wc-udp").with_allowed_provides(["sock_wc_udp"]).with_wasi(udp_policy);
  let udp_compiled = compile_bytes(&udp_loader, "sock-wc-udp", common::e2e_guest_wasm_bytes().to_vec(), CompileOptions::default()).await.unwrap();
  let (uf, uh, _) = common::mount_compiled(&ctx, &udp_loader, udp_compiled, Inject::default(), Some(udp_manifest), e2e_cfg("sock_wc_udp"), None).await;
  let udp_reply = uh.call_service("sock_wc_udp", "udp_roundtrip", encode_postcard(&(udp_peer_addr, b"ping".to_vec())).unwrap()).await.expect("CIDR wildcard-port UDP must succeed");
  assert_eq!(udp_reply, b"wc:ping");
  udp_task.await.unwrap();
  uf.dispose().await.unwrap();

  // 3. Wildcard DNS policy (*.example.test): subdomain passes policy check (returns Ok stream), while apex (example.test) and unrelated host return AccessDenied (=1).
  let dns_wat = r#"
    (component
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
        (export "resolve-address-stream" (type $ras (sub resource)))
        (export "resolve-addresses" (func (param "network" (borrow $dnw)) (param "name" string) (result (result (own $ras) (error $derr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 65536))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
        (data (i32.const 512) "api.example.test")
        (data (i32.const 544) "a.b.example.test")
        (data (i32.const 576) "example.test")
        (data (i32.const 608) "evil.other.test")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $dns "resolve-addresses" (func $res_fn))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_res (canon lower (func $res_fn) (memory $mem)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "d" "inet" (func $inet (result i32)))
        (import "d" "res" (func $res (param i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $net i32)
          (local.set $net (call $inet))
          ;; api.example.test -> allowed (Ok tag = 0)
          (call $res (local.get $net) (i32.const 512) (i32.const 16) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          ;; a.b.example.test -> allowed (Ok tag = 0)
          (call $res (local.get $net) (i32.const 544) (i32.const 16) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          ;; example.test (apex) -> denied (Err tag = 1, code = 1 access-denied)
          (call $res (local.get $net) (i32.const 576) (i32.const 12) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 1)) (then (unreachable)))
          ;; evil.other.test -> denied (Err tag = 1, code = 1 access-denied)
          (call $res (local.get $net) (i32.const 608) (i32.const 15) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (i32.const 1028)) (i32.const 1)) (then (unreachable)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "d" (instance (export "inet" (func $f_inet)) (export "res" (func $f_res))))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest (export "apply" (func $apply)) (export "dispose" (func $dispose)) (export "on-event" (func $on_event)) (export "on-call" (func $on_call)))
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let dns_wasm = wat::parse_str(dns_wat).expect("parse wildcard dns WAT");
  let dns_policy = WasmWasiPolicy::new().with_ip_name_lookup(true).with_allowed_dns_host("*.example.test");
  let dns_loader = permissive_loader(limits).with_wasi_policy(dns_policy.clone());
  let dns_manifest = WasmPluginManifest::new("dns-wildcard").with_wasi(dns_policy);
  let dns_compiled = compile_bytes(&dns_loader, "dns-wildcard", dns_wasm, CompileOptions::default()).await.unwrap();
  let (df, dh, _) = common::mount_compiled(&ctx, &dns_loader, dns_compiled, Inject::default(), Some(dns_manifest), WasmPluginConfig::default(), None).await;
  dh.call_event("go", vec![]).await.expect("wildcard DNS policy must allow subdomains and deny apex/other");
  df.dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_sockets_tcp_accept_enforces_bind_and_peer_ip_policy() {
  use cordis_package_wasm::WasmRpcService;
  use std::sync::{Arc, Mutex};
  use tokio::net::TcpStream;

  // Real WASI 0.2 component that:
  // - topic 'l': binds 127.0.0.1:0, listens, notifies host of bound port via cordis host RPC,
  //   waits for a connection, calls tcp-socket.accept, reads 4 bytes ("ping"), writes 4 bytes ("pong").
  // - topic 'w': binds 0.0.0.0:0, listens, notifies host of bound port via cordis host RPC,
  //   waits for a loopback connection, calls tcp-socket.accept and asserts Err(AccessDenied = 1).
  let tcp_accept_wat = r#"
    (component
      (import "cordis:plugin/host@1.0.0" (instance $host
        (export "call" (func (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
      ))
      (import "wasi:io/error@0.2.0" (instance $ioerr
        (export "error" (type (sub resource)))
      ))
      (alias export $ioerr "error" (type $io_error))
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p (sub resource)))
        (export "[method]pollable.block" (func (param "self" (borrow $p))))
      ))
      (alias export $poll "pollable" (type $pollable))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (alias outer 1 $io_error (type $se_err))
        (type $serr_def (variant (case "last-operation-failed" (own $se_err)) (case "closed")))
        (export "stream-error" (type $serr (eq $serr_def)))
        (export "input-stream" (type $in (sub resource)))
        (export "output-stream" (type $out (sub resource)))
        (export "[method]input-stream.blocking-read" (func (param "self" (borrow $in)) (param "len" u64) (result (result (list u8) (error $serr)))))
        (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $out)) (param "contents" (list u8)) (result (result (error $serr)))))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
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
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (alias outer 1 $pollable (type $tp))
        (alias outer 1 $in_stream (type $tin))
        (alias outer 1 $out_stream (type $tout))
        (alias outer 1 $network (type $tnw))
        (alias outer 1 $net_err (type $terr))
        (alias outer 1 $ipsa (type $tipsa))
        (export "tcp-socket" (type $ts (sub resource)))
        (export "[method]tcp-socket.start-bind" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "local-address" $tipsa) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-bind" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.start-listen" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-listen" (func (param "self" (borrow $ts)) (result (result (error $terr)))))
        (export "[method]tcp-socket.accept" (func (param "self" (borrow $ts)) (result (result (tuple (own $ts) (own $tin) (own $tout)) (error $terr)))))
        (export "[method]tcp-socket.local-address" (func (param "self" (borrow $ts)) (result (result $tipsa (error $terr)))))
        (export "[method]tcp-socket.subscribe" (func (param "self" (borrow $ts)) (result (own $tp))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (alias outer 1 $af (type $taf))
        (alias outer 1 $tcp_sock (type $tcs))
        (alias outer 1 $net_err (type $tcerr))
        (export "create-tcp-socket" (func (param "address-family" $taf) (result (result (own $tcs) (error $tcerr)))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 8192))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
        (data (i32.const 512) "tcp_notify")
        (data (i32.const 544) "ready")
        (data (i32.const 576) "pong")
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $host "call" (func $hc_fn))
      (alias export $poll "[method]pollable.block" (func $pblock_fn))
      (alias export $streams "[method]input-stream.blocking-read" (func $read_fn))
      (alias export $streams "[method]output-stream.blocking-write-and-flush" (func $write_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.start-bind" (func $sb_fn))
      (alias export $tcp "[method]tcp-socket.finish-bind" (func $fb_fn))
      (alias export $tcp "[method]tcp-socket.start-listen" (func $sl_fn))
      (alias export $tcp "[method]tcp-socket.finish-listen" (func $fl_fn))
      (alias export $tcp "[method]tcp-socket.accept" (func $acc_fn))
      (alias export $tcp "[method]tcp-socket.local-address" (func $la_fn))
      (alias export $tcp "[method]tcp-socket.subscribe" (func $sub_fn))
      (core func $f_hc (canon lower (func $hc_fn) (memory $mem) (realloc $realloc)))
      (core func $f_pblock (canon lower (func $pblock_fn)))
      (core func $f_read (canon lower (func $read_fn) (memory $mem) (realloc $realloc)))
      (core func $f_write (canon lower (func $write_fn) (memory $mem) (realloc $realloc)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_sb (canon lower (func $sb_fn) (memory $mem)))
      (core func $f_fb (canon lower (func $fb_fn) (memory $mem)))
      (core func $f_sl (canon lower (func $sl_fn) (memory $mem)))
      (core func $f_fl (canon lower (func $fl_fn) (memory $mem)))
      (core func $f_acc (canon lower (func $acc_fn) (memory $mem)))
      (core func $f_la (canon lower (func $la_fn) (memory $mem)))
      (core func $f_sub (canon lower (func $sub_fn)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "h" "hc" (func $hc (param i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "pblock" (func $pblock (param i32)))
        (import "s" "read" (func $read (param i32 i64 i32)))
        (import "s" "write" (func $write (param i32 i32 i32 i32)))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "sb" (func $sb (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "fb" (func $fb (param i32 i32)))
        (import "s" "sl" (func $sl (param i32 i32)))
        (import "s" "fl" (func $fl (param i32 i32)))
        (import "s" "acc" (func $acc (param i32 i32)))
        (import "s" "la" (func $la (param i32 i32)))
        (import "s" "sub" (func $sub (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.const 0))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32)
          (local $mode i32) (local $net i32) (local $sock i32) (local $port i32)
          (local $in_s i32) (local $out_s i32) (local $buf_ptr i32) (local $buf_len i32)
          (local.set $mode (i32.load8_u (local.get 0)))
          (local.set $net (call $inet))
          ;; Create IPv4 TCP socket
          (call $tc (i32.const 0) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $sock (i32.load (i32.const 1028)))
          ;; Bind: 'l' (108) -> 127.0.0.1:0, 'w' (119) -> 0.0.0.0:0
          (if (i32.eq (local.get $mode) (i32.const 108))
            (then
              (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 127) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            )
            (else
              (call $sb (local.get $sock) (local.get $net) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024))
            )
          )
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fb (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          ;; Listen
          (call $sl (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (call $pblock (call $sub (local.get $sock)))
          (call $fl (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          ;; Query local-address to obtain OS-assigned port (offset 1032 in result<ip-socket-address, error-code>)
          (call $la (local.get $sock) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $port (i32.load16_u (i32.const 1032)))
          (if (i32.eq (local.get $port) (i32.const 0)) (then (unreachable)))
          ;; Notify host via RPC with 2-byte little-endian port
          (i32.store16 (i32.const 2048) (local.get $port))
          (call $hc (i32.const 512) (i32.const 10) (i32.const 544) (i32.const 5) (i32.const 2048) (i32.const 2) (i32.const 2064))
          (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (unreachable)))
          ;; Mode 'w' (119): host already connected (or was reset) before ready RPC returned;
          ;; call accept directly (non-blocking) and assert it does NOT succeed (tag == 1: WouldBlock or AccessDenied).
          (if (i32.eq (local.get $mode) (i32.const 119))
            (then
              (call $acc (local.get $sock) (i32.const 1024))
              (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 1)) (then (unreachable)))
              (return (i32.const 0))
            )
          )
          ;; Mode 'l' (108): Poll + accept loop (retrying on WouldBlock = 8)
          (block $done
            (loop $wait
              (call $pblock (call $sub (local.get $sock)))
              (call $acc (local.get $sock) (i32.const 1024))
              (if (i32.eq (i32.load8_u (i32.const 1024)) (i32.const 0))
                (then (br $done))
              )
              ;; Err: if WouldBlock (8), retry; otherwise exit loop
              (if (i32.eq (i32.load8_u (i32.const 1028)) (i32.const 8))
                (then (br $wait))
              )
              (br $done)
            )
          )
          ;; Mode 'l' (108): expect Ok((client_sock, in_stream, out_stream)) at 1028, 1032, 1036
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $in_s (i32.load (i32.const 1032)))
          (local.set $out_s (i32.load (i32.const 1036)))
          ;; Read "ping" (4 bytes)
          (call $read (local.get $in_s) (i64.const 4) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (local.set $buf_ptr (i32.load (i32.const 1028)))
          (local.set $buf_len (i32.load (i32.const 1032)))
          (if (i32.ne (local.get $buf_len) (i32.const 4)) (then (unreachable)))
          (if (i32.ne (i32.load8_u (local.get $buf_ptr)) (i32.const 112)) (then (unreachable))) ;; 'p'
          ;; Write "pong" (4 bytes)
          (call $write (local.get $out_s) (i32.const 576) (i32.const 4) (i32.const 1024))
          (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0)) (then (unreachable)))
          (i32.const 0))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.const 0))
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "h" (instance (export "hc" (func $f_hc))))
        (with "s" (instance
          (export "pblock" (func $f_pblock))
          (export "read" (func $f_read))
          (export "write" (func $f_write))
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "sb" (func $f_sb))
          (export "fb" (func $f_fb))
          (export "sl" (func $f_sl))
          (export "fl" (func $f_fl))
          (export "acc" (func $f_acc))
          (export "la" (func $f_la))
          (export "sub" (func $f_sub))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest (export "apply" (func $apply)) (export "dispose" (func $dispose)) (export "on-event" (func $on_event)) (export "on-call" (func $on_call)))
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let accept_wasm = wat::parse_str(tcp_accept_wat).expect("parse tcp_accept_wat");

  // Case 1: Concrete 127.0.0.1:0 bind + listen + accept with allow_loopback = true exchanges payload bytes.
  let ctx1 = Context::new();
  let (port_tx1, port_rx1) = tokio::sync::oneshot::channel::<u16>();
  let tx1_cell = Arc::new(Mutex::new(Some(port_tx1)));
  let notify_svc1 = WasmRpcService::new("tcp_notify", move |_method: &str, payload: Vec<u8>| {
    let tx_cell = Arc::clone(&tx1_cell);
    Box::pin(async move {
      let port = u16::from_le_bytes([payload[0], payload[1]]);
      if let Some(tx) = tx_cell.lock().unwrap().take() {
        let _ = tx.send(port);
      }
      Ok(Vec::new())
    })
  });
  let _p1 = ctx1.provide_named("tcp_notify", Arc::new(notify_svc1)).unwrap();

  let limits = WasmResourceLimits { wasi_allow_tcp: true, ..Default::default() };
  let policy1 = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_allowed_bind_addr("127.0.0.1:0");
  let loader1 = permissive_loader(limits.clone()).with_wasi_policy(policy1.clone()).with_allowed_inject(["tcp_notify"]);
  let manifest1 = WasmPluginManifest::new("tcp-accept-ok").with_wasi(policy1).with_inject(["tcp_notify"]);
  let compiled1 = compile_bytes(&loader1, "tcp-accept-ok", accept_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (f1, h1, _) = common::mount_compiled(&ctx1, &loader1, compiled1, Inject::from_names(["tcp_notify"]), Some(manifest1), WasmPluginConfig::default(), None).await;

  let client_task1 = tokio::spawn(async move {
    let port = port_rx1.await.expect("guest must report bound port");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("host connect to guest listener must succeed");
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.expect("host must read pong reply from accepted guest socket");
    assert_eq!(&reply, b"pong");
  });
  h1.call_event("l", Vec::new()).await.expect("concrete loopback TCP bind+listen+accept must succeed and echo bytes");
  client_task1.await.unwrap();
  f1.dispose().await.unwrap();
  ctx1.fiber().dispose().await.unwrap();

  // Case 2: Wildcard 0.0.0.0:0 bind + listen with allow_loopback = false rejects loopback peer on TcpAccept.
  let ctx2 = Context::new();
  let client_stream2: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
  let cs2_for_rpc = Arc::clone(&client_stream2);
  let notify_svc2 = WasmRpcService::new("tcp_notify", move |_method: &str, payload: Vec<u8>| {
    let cs = Arc::clone(&cs2_for_rpc);
    Box::pin(async move {
      let port = u16::from_le_bytes([payload[0], payload[1]]);
      // Connect while guest is paused inside `ready` RPC so the loopback peer is queued in the listener backlog
      // (or already reset by wasmtime-wasi) before the guest invokes `tcp-socket.accept`.
      if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
        *cs.lock().unwrap() = Some(stream);
      }
      Ok(Vec::new())
    })
  });
  let _p2 = ctx2.provide_named("tcp_notify", Arc::new(notify_svc2)).unwrap();

  let policy2 = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(false).with_allowed_bind_addr("0.0.0.0:0");
  let loader2 = permissive_loader(limits).with_wasi_policy(policy2.clone()).with_allowed_inject(["tcp_notify"]);
  let manifest2 = WasmPluginManifest::new("tcp-accept-deny").with_wasi(policy2).with_inject(["tcp_notify"]);
  let compiled2 = compile_bytes(&loader2, "tcp-accept-deny", accept_wasm, CompileOptions::default()).await.unwrap();
  let (f2, h2, _) = common::mount_compiled(&ctx2, &loader2, compiled2, Inject::from_names(["tcp_notify"]), Some(manifest2), WasmPluginConfig::default(), None).await;

  h2.call_event("w", Vec::new()).await.expect("wildcard listener with allow_loopback=false must deny loopback peer on TcpAccept");
  let maybe_stream = client_stream2.lock().unwrap().take();
  if let Some(mut stream) = maybe_stream {
    let mut buf = [0u8; 4];
    let res = stream.read(&mut buf).await;
    assert!(matches!(res, Ok(0) | Err(_)), "rejected loopback peer must be closed/reset, got: {res:?}");
  }
  f2.dispose().await.unwrap();
  ctx2.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn wasi_socket_and_dns_ssrf_policy_blocks_transition_reserved_and_gates_private_classes() {
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  // Self-contained WAT component that probes:
  //   - method "tcp": payload = [a,b,c,d,p0,p1] (IPv4) or [s0..s7 (16 LE bytes), p0, p1] (IPv6)
  //                   calls create-tcp-socket + start-connect, returns [tag, err_code]
  //   - method "dns": payload = UTF-8 IP/host string
  //                   calls resolve-addresses + poll + resolve-next-address,
  //                   returns [0, has_ip] on Ok, [1, err_code] on resolve-addresses Err, [2, err_code] on resolve-next-address Err.
  let probe_wat = r#"
    (component
      (import "wasi:io/poll@0.2.0" (instance $poll
        (export "pollable" (type $p (sub resource)))
        (export "[method]pollable.block" (func (param "self" (borrow $p))))
      ))
      (alias export $poll "pollable" (type $pollable))
      (import "wasi:sockets/network@0.2.0" (instance $net
        (export "network" (type $n (sub resource)))
        (type $ec_def (enum "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable" "temporary-resolver-failure" "permanent-resolver-failure"))
        (export "error-code" (type $ec (eq $ec_def)))
        (type $af_def (enum "ipv4" "ipv6"))
        (export "ip-address-family" (type (eq $af_def)))
        (type $v4_def (tuple u8 u8 u8 u8))
        (type $v6_def (tuple u16 u16 u16 u16 u16 u16 u16 u16))
        (type $ip_def (variant (case "ipv4" $v4_def) (case "ipv6" $v6_def)))
        (export "ip-address" (type (eq $ip_def)))
        (type $v4sa_def (record (field "port" u16) (field "address" $v4_def)))
        (export "ipv4-socket-address" (type $v4sa (eq $v4sa_def)))
        (type $v6sa_def (record (field "port" u16) (field "flow-info" u32) (field "address" $v6_def) (field "scope-id" u32)))
        (export "ipv6-socket-address" (type $v6sa (eq $v6sa_def)))
        (type $ipsa_def (variant (case "ipv4" $v4sa) (case "ipv6" $v6sa)))
        (export "ip-socket-address" (type (eq $ipsa_def)))
      ))
      (alias export $net "network" (type $network))
      (alias export $net "error-code" (type $net_err))
      (alias export $net "ip-address-family" (type $af))
      (alias export $net "ip-address" (type $ip_addr))
      (alias export $net "ip-socket-address" (type $ipsa))
      (import "wasi:sockets/instance-network@0.2.0" (instance $inet
        (alias outer 1 $network (type $nw))
        (export "instance-network" (func (result (own $nw))))
      ))
      (import "wasi:io/streams@0.2.0" (instance $streams
        (export "input-stream" (type $is (sub resource)))
        (export "output-stream" (type $os (sub resource)))
      ))
      (alias export $streams "input-stream" (type $in_stream))
      (alias export $streams "output-stream" (type $out_stream))
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (alias outer 1 $pollable (type $tp))
        (alias outer 1 $in_stream (type $tis))
        (alias outer 1 $out_stream (type $tos))
        (alias outer 1 $network (type $tnw))
        (alias outer 1 $net_err (type $terr))
        (alias outer 1 $ipsa (type $tipsa))
        (export "tcp-socket" (type $ts (sub resource)))
        (export "[method]tcp-socket.start-connect" (func (param "self" (borrow $ts)) (param "network" (borrow $tnw)) (param "remote-address" $tipsa) (result (result (error $terr)))))
        (export "[method]tcp-socket.finish-connect" (func (param "self" (borrow $ts)) (result (result (tuple (own $tis) (own $tos)) (error $terr)))))
        (export "[method]tcp-socket.subscribe" (func (param "self" (borrow $ts)) (result (own $tp))))
      ))
      (alias export $tcp "tcp-socket" (type $tcp_sock))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tc
        (alias outer 1 $af (type $taf))
        (alias outer 1 $tcp_sock (type $tcs))
        (alias outer 1 $net_err (type $tcerr))
        (export "create-tcp-socket" (func (param "address-family" $taf) (result (result (own $tcs) (error $tcerr)))))
      ))
      (import "wasi:sockets/ip-name-lookup@0.2.0" (instance $dns
        (alias outer 1 $network (type $dnw))
        (alias outer 1 $net_err (type $derr))
        (alias outer 1 $ip_addr (type $dip))
        (alias outer 1 $pollable (type $dp))
        (export "resolve-address-stream" (type $ras (sub resource)))
        (export "resolve-addresses" (func (param "network" (borrow $dnw)) (param "name" string) (result (result (own $ras) (error $derr)))))
        (export "[method]resolve-address-stream.resolve-next-address" (func (param "self" (borrow $ras)) (result (result (option $dip) (error $derr)))))
        (export "[method]resolve-address-stream.subscribe" (func (param "self" (borrow $ras)) (result (own $dp))))
      ))
      (core module $mem_mod
        (memory (export "memory") 2)
        (global $bump (mut i32) (i32.const 8192))
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32) (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p))
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "cabi_realloc" (core func $realloc))
      (alias export $poll "[method]pollable.block" (func $pblock_fn))
      (alias export $inet "instance-network" (func $inet_fn))
      (alias export $tc "create-tcp-socket" (func $tc_fn))
      (alias export $tcp "[method]tcp-socket.start-connect" (func $tsc_fn))
      (alias export $tcp "[method]tcp-socket.finish-connect" (func $tfc_fn))
      (alias export $tcp "[method]tcp-socket.subscribe" (func $tsub_fn))
      (alias export $dns "resolve-addresses" (func $res_fn))
      (alias export $dns "[method]resolve-address-stream.resolve-next-address" (func $next_fn))
      (alias export $dns "[method]resolve-address-stream.subscribe" (func $sub_fn))
      (core func $f_pblock (canon lower (func $pblock_fn)))
      (core func $f_inet (canon lower (func $inet_fn)))
      (core func $f_tc (canon lower (func $tc_fn) (memory $mem)))
      (core func $f_tsc (canon lower (func $tsc_fn) (memory $mem)))
      (core func $f_tfc (canon lower (func $tfc_fn) (memory $mem)))
      (core func $f_tsub (canon lower (func $tsub_fn)))
      (core func $f_res (canon lower (func $res_fn) (memory $mem)))
      (core func $f_next (canon lower (func $next_fn) (memory $mem)))
      (core func $f_sub (canon lower (func $sub_fn)))
      (core module $m
        (import "env" "memory" (memory 2))
        (import "s" "pblock" (func $pblock (param i32)))
        (import "s" "inet" (func $inet (result i32)))
        (import "s" "tc" (func $tc (param i32 i32)))
        (import "s" "tsc" (func $tsc (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "s" "tfc" (func $tfc (param i32 i32)))
        (import "s" "tsub" (func $tsub (param i32) (result i32)))
        (import "s" "res" (func $res (param i32 i32 i32 i32)))
        (import "s" "next" (func $next (param i32 i32)))
        (import "s" "sub" (func $sub (param i32) (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "dispose"))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
        (func (export "on-call") (param i32 i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $net i32) (local $sock i32) (local $ras i32)
          (local.set $net (call $inet))
          ;; Method "dns" starts with 'd' (100), "tcp" starts with 't' (116)
          (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 100))
            (then
              (call $res (local.get $net) (local.get $pp) (local.get $pl) (i32.const 1024))
              (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0))
                (then
                  (i32.store8 (i32.const 2048) (i32.const 1))
                  (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 1028)))
                )
                (else
                  (local.set $ras (i32.load (i32.const 1028)))
                  (call $pblock (call $sub (local.get $ras)))
                  (call $next (local.get $ras) (i32.const 1056))
                  (if (i32.ne (i32.load8_u (i32.const 1056)) (i32.const 0))
                    (then
                      (i32.store8 (i32.const 2048) (i32.const 2))
                      (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 1058)))
                    )
                    (else
                      (i32.store8 (i32.const 2048) (i32.const 0))
                      (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 1058)))
                    )
                  )
                )
              )
            )
            (else
              (if (i32.eq (local.get $pl) (i32.const 6))
                (then
                  (call $tc (i32.const 0) (i32.const 1024))
                  (local.set $sock (i32.load (i32.const 1028)))
                  (call $tsc (local.get $sock) (local.get $net) (i32.const 0)
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 4)))
                    (i32.load8_u (local.get $pp))
                    (i32.load8_u (i32.add (local.get $pp) (i32.const 1)))
                    (i32.load8_u (i32.add (local.get $pp) (i32.const 2)))
                    (i32.load8_u (i32.add (local.get $pp) (i32.const 3)))
                    (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)
                    (i32.const 1024))
                )
                (else
                  (call $tc (i32.const 1) (i32.const 1024))
                  (local.set $sock (i32.load (i32.const 1028)))
                  (call $tsc (local.get $sock) (local.get $net) (i32.const 1)
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 16)))
                    (i32.const 0)
                    (i32.load16_u (local.get $pp))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 2)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 4)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 6)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 8)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 10)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 12)))
                    (i32.load16_u (i32.add (local.get $pp) (i32.const 14)))
                    (i32.const 0)
                    (i32.const 1024))
                )
              )
              (if (i32.ne (i32.load8_u (i32.const 1024)) (i32.const 0))
                (then
                  (i32.store8 (i32.const 2048) (i32.const 1))
                  (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 1025)))
                )
                (else
                  (call $pblock (call $tsub (local.get $sock)))
                  (call $tfc (local.get $sock) (i32.const 1056))
                  (if (i32.ne (i32.load8_u (i32.const 1056)) (i32.const 0))
                    (then
                      (i32.store8 (i32.const 2048) (i32.const 2))
                      (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 1060)))
                    )
                    (else
                      (i32.store8 (i32.const 2048) (i32.const 0))
                      (i32.store8 (i32.const 2049) (i32.const 0))
                    )
                  )
                )
              )
            )
          )
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 2))
          (i32.const 256)
        )
      )
      (core instance $i (instantiate $m
        (with "env" (instance (export "memory" (memory $mem))))
        (with "s" (instance
          (export "pblock" (func $f_pblock))
          (export "inet" (func $f_inet))
          (export "tc" (func $f_tc))
          (export "tsc" (func $f_tsc))
          (export "tfc" (func $f_tfc))
          (export "tsub" (func $f_tsub))
          (export "res" (func $f_res))
          (export "next" (func $f_next))
          (export "sub" (func $f_sub))
        ))
      ))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $i "apply") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $i "dispose")))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $i "on-call") (memory $mem) (realloc $realloc)))
      (instance $guest (export "apply" (func $apply)) (export "dispose" (func $dispose)) (export "on-event" (func $on_event)) (export "on-call" (func $on_call)))
      (export "cordis:plugin/guest@1.0.0" (instance $guest))
    )
  "#;
  let probe_wasm = wat::parse_str(probe_wat).expect("parse ssrf probe_wat");

  let encode_ip = |ip: IpAddr, port: u16| -> Vec<u8> {
    match ip {
      IpAddr::V4(v4) => {
        let [a, b, c, d] = v4.octets();
        let [p0, p1] = port.to_le_bytes();
        vec![a, b, c, d, p0, p1]
      }
      IpAddr::V6(v6) => {
        let mut out = Vec::with_capacity(18);
        for seg in v6.segments() {
          out.extend_from_slice(&seg.to_le_bytes());
        }
        out.extend_from_slice(&port.to_le_bytes());
        out
      }
    }
  };

  let ctx = Context::new();
  let limits = WasmResourceLimits { wasi_allow_tcp: true, wasi_allow_ip_name_lookup: true, max_wasi_socket_addrs: 64, ..Default::default() };

  // 1. All 8 SSRF counterexamples plus additional transition/reserved/private ranges are blocked
  //    when allow_loopback = false and block_private_ips = true (even when allowlisted).
  let tcp_policy_blocked: [&str; 17] = [
    "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "2002:7f00:0001::", "2001:0::ffff:80ff:fffe", "fec0::1", "240.0.0.1", "::ffff:0:127.0.0.1", "100::1", "64:ff9b:1::1", "2001:db8::1", "192.0.0.1",
    "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "255.0.0.1", "fe80::1",
  ];
  let ipv4_compat_counterexamples: [&str; 2] = ["::127.0.0.1", "::169.254.169.254"];
  let tcp_policy_ips: Vec<IpAddr> = tcp_policy_blocked.iter().map(|s| s.parse::<IpAddr>().unwrap()).collect();
  let compat_ips: Vec<IpAddr> = ipv4_compat_counterexamples.iter().map(|s| s.parse::<IpAddr>().unwrap()).collect();
  let allowed_addrs: Vec<String> = tcp_policy_ips
    .iter()
    .chain(compat_ips.iter())
    .map(|ip| match ip {
      IpAddr::V4(v4) => format!("{v4}:80"),
      IpAddr::V6(v6) => format!("[{v6}]:80"),
    })
    .collect();
  let dns_ipv4_targets = ["169.254.169.254", "224.0.0.1", "255.255.255.255", "240.0.0.1"];
  let strict_policy = WasmWasiPolicy::new()
    .with_tcp(true)
    .with_ip_name_lookup(true)
    .with_allow_loopback(false)
    .with_block_private_ips(true)
    .with_allowed_socket_addrs(allowed_addrs)
    .with_allowed_dns_hosts(dns_ipv4_targets);
  let loader1 = permissive_loader(limits.clone()).with_wasi_policy(strict_policy.clone());
  let manifest1 = WasmPluginManifest::new("ssrf-strict").with_wasi(strict_policy);
  let compiled1 = compile_bytes(&loader1, "ssrf-strict", probe_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (f1, h1, _) = common::mount_compiled(&ctx, &loader1, compiled1, Inject::default(), Some(manifest1), WasmPluginConfig::default(), None).await;

  for ip in &tcp_policy_ips {
    let res = h1.call_service("probe", "tcp", encode_ip(*ip, 80)).await.unwrap();
    assert_eq!(res, vec![2, 1], "expected finish-connect AccessDenied (2, 1) for blocked IP {ip}, got: {res:?}");
  }
  for (raw, ip) in ipv4_compat_counterexamples.iter().zip(compat_ips.iter()) {
    let tcp_res = h1.call_service("probe", "tcp", encode_ip(*ip, 80)).await.unwrap();
    assert!(matches!(tcp_res.as_slice(), [1, 1] | [2, 1] | [1, 3]), "expected IPv4-compatible {raw} to be rejected on TCP connect, got: {tcp_res:?}");
    let dns_res = h1.call_service("probe", "dns", raw.as_bytes().to_vec()).await.unwrap();
    assert_eq!(dns_res, vec![1, 1], "expected DNS AccessDenied (1, 1) for {raw}, got: {dns_res:?}");
  }
  for host in dns_ipv4_targets {
    let res = h1.call_service("probe", "dns", host.as_bytes().to_vec()).await.unwrap();
    assert_eq!(res, vec![1, 1], "expected DNS AccessDenied (1, 1) for {host} with block_private_ips=true, got: {res:?}");
  }
  f1.dispose().await.unwrap();

  // 2. With allow_loopback = true and block_private_ips = true:
  //    native 127.0.0.1 connects, while transition-embedded loopback (NAT64/6to4/Teredo) remains blocked.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let loop_port = listener.local_addr().unwrap().port();
  let embedded_loopbacks: [IpAddr; 3] = ["64:ff9b::127.0.0.1".parse().unwrap(), "2002:7f00:0001::".parse().unwrap(), "2001:0::ffff:80ff:fffe".parse().unwrap()];
  let mut loopback_addrs = vec![format!("127.0.0.1:{loop_port}")];
  loopback_addrs.extend(embedded_loopbacks.iter().map(|ip| format!("[{ip}]:{loop_port}")));
  let loopback_policy = WasmWasiPolicy::new().with_tcp(true).with_allow_loopback(true).with_block_private_ips(true).with_allowed_socket_addrs(loopback_addrs);
  let loader2 = permissive_loader(limits.clone()).with_wasi_policy(loopback_policy.clone());
  let manifest2 = WasmPluginManifest::new("ssrf-loopback").with_wasi(loopback_policy);
  let compiled2 = compile_bytes(&loader2, "ssrf-loopback", probe_wasm.clone(), CompileOptions::default()).await.unwrap();
  let (f2, h2, _) = common::mount_compiled(&ctx, &loader2, compiled2, Inject::default(), Some(manifest2), WasmPluginConfig::default(), None).await;

  let native_res = h2.call_service("probe", "tcp", encode_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), loop_port)).await.unwrap();
  assert_eq!(native_res, vec![0, 0], "native 127.0.0.1 must succeed when allow_loopback=true, got: {native_res:?}");
  for ip in embedded_loopbacks {
    let res = h2.call_service("probe", "tcp", encode_ip(ip, loop_port)).await.unwrap();
    assert_eq!(res, vec![2, 1], "embedded loopback {ip} must stay blocked when block_private_ips=true, got: {res:?}");
  }
  f2.dispose().await.unwrap();
  drop(listener);

  // 3. With block_private_ips = false and allow_loopback = false:
  //    - Link-local (169.254.169.254, fe80::1), multicast (224.0.0.1), and broadcast (255.255.255.255) are allowed.
  //    - Unspecified (0.0.0.0, ::) and loopback (127.0.0.1) remain blocked.
  let permissive_policy = WasmWasiPolicy::new()
    .with_tcp(true)
    .with_ip_name_lookup(true)
    .with_allow_loopback(false)
    .with_block_private_ips(false)
    .with_allowed_socket_addrs(["[fe80::1]:80", "0.0.0.0:80", "[::]:80", "127.0.0.1:80"])
    .with_allowed_dns_hosts(["169.254.169.254", "224.0.0.1", "255.255.255.255", "0.0.0.0", "127.0.0.1"]);
  let loader3 = permissive_loader(limits).with_wasi_policy(permissive_policy.clone());
  let manifest3 = WasmPluginManifest::new("ssrf-non-private").with_wasi(permissive_policy);
  let compiled3 = compile_bytes(&loader3, "ssrf-non-private", probe_wasm, CompileOptions::default()).await.unwrap();
  let (f3, h3, _) = common::mount_compiled(&ctx, &loader3, compiled3, Inject::default(), Some(manifest3), WasmPluginConfig::default(), None).await;

  for host in ["169.254.169.254", "224.0.0.1", "255.255.255.255"] {
    let res = h3.call_service("probe", "dns", host.as_bytes().to_vec()).await.unwrap();
    assert_eq!(res, vec![0, 1], "expected DNS resolution to allow {host} when block_private_ips=false, got: {res:?}");
  }
  let fe80_res = h3.call_service("probe", "tcp", encode_ip("fe80::1".parse().unwrap(), 80)).await.unwrap();
  assert!(fe80_res != vec![1, 1] && fe80_res != vec![2, 1], "expected fe80::1 not to be blocked by policy when block_private_ips=false, got: {fe80_res:?}");
  for host in ["0.0.0.0", "127.0.0.1"] {
    let res = h3.call_service("probe", "dns", host.as_bytes().to_vec()).await.unwrap();
    assert_eq!(res, vec![1, 1], "expected {host} to remain blocked when allow_loopback=false, got: {res:?}");
  }
  for ip in [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)] {
    let res = h3.call_service("probe", "tcp", encode_ip(ip, 80)).await.unwrap();
    assert!(matches!(res.as_slice(), [1, 1] | [2, 1] | [1, 3]), "expected unspecified {ip} to remain blocked, got: {res:?}");
  }
  let v4_loop_res = h3.call_service("probe", "tcp", encode_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)).await.unwrap();
  assert_eq!(v4_loop_res, vec![2, 1], "expected 127.0.0.1 to remain blocked when allow_loopback=false, got: {v4_loop_res:?}");
  f3.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}
