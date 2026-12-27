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
