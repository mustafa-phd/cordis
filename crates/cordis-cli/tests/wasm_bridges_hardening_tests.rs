#![forbid(unsafe_code)]
#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::collections::HashSet;
use std::sync::Arc;

use cordis_cli::wasm_bridges::{KvStore, kv_rpc_service};
use cordis_package_wasm::{KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};

#[tokio::test]
async fn kv_list_keys_and_prefix_enforce_caller_max_payload_bytes() {
  let store = KvStore::new();
  store.set("cache".into(), "alpha:1".into(), b"v1".to_vec(), None); // 7 bytes
  store.set("cache".into(), "alpha:2".into(), b"v2".to_vec(), None); // 7 bytes (alpha total = 14)
  store.set("cache".into(), "beta:1".into(), b"v3".to_vec(), None); // 6 bytes (all total = 20)

  // Direct KvStore::list_keys_bounded checks.
  assert_eq!(store.list_keys_bounded("cache", None, 20).expect("exact 20-byte budget succeeds"), vec!["alpha:1", "alpha:2", "beta:1"]);
  let err = store.list_keys_bounded("cache", None, 19).expect_err("19-byte budget must reject 20 bytes of keys");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert_eq!(store.list_keys_bounded("cache", Some("beta:"), 6).expect("prefix within 6-byte budget succeeds"), vec!["beta:1"]);

  // RPC service enforces caller.max_payload_bytes() on both list_keys and list_keys_prefix.
  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());

  let tight_limits = WasmResourceLimits { max_payload_bytes: 10, ..WasmResourceLimits::default() };
  let tight_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &tight_limits).with_allowed_kv_stores(Arc::clone(&allowed_kv));

  // Full list_keys (20 bytes) exceeds 10-byte limit.
  let list_req = encode_postcard(&KvListKeysRequest { store: "cache".into() }).unwrap();
  let list_err = rpc.call_with_context(&tight_caller, "list_keys", list_req.clone()).await.expect_err("list_keys must fail over budget");
  assert!(list_err.contains("exceeds maximum allowed"), "got: {list_err}");

  // Prefix "alpha:" (14 bytes) exceeds 10-byte limit.
  let alpha_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "alpha:".into() }).unwrap();
  let alpha_err = rpc.call_with_context(&tight_caller, "list_keys_prefix", alpha_req).await.expect_err("list_keys_prefix must fail over budget");
  assert!(alpha_err.contains("exceeds maximum allowed"), "got: {alpha_err}");

  // Prefix "beta:" (6 bytes) fits within 10-byte limit.
  let beta_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "beta:".into() }).unwrap();
  let beta_raw = rpc.call_with_context(&tight_caller, "list_keys_prefix", beta_req).await.expect("beta prefix fits within 10-byte budget");
  let beta_resp: KvListKeysResponse = decode_postcard(&beta_raw).unwrap();
  assert_eq!(beta_resp.keys, vec!["beta:1"]);

  // Generous 64-byte limit allows full list_keys.
  let generous_limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let generous_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &generous_limits).with_allowed_kv_stores(allowed_kv);
  let all_raw = rpc.call_with_context(&generous_caller, "list_keys", list_req).await.expect("full list_keys fits within 64-byte budget");
  let all_resp: KvListKeysResponse = decode_postcard(&all_raw).unwrap();
  assert_eq!(all_resp.keys, vec!["alpha:1", "alpha:2", "beta:1"]);
}

#[cfg(feature = "http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_clamps_zero_timeout_and_enforces_wall_clock_timeout() {
  use std::time::{Duration, Instant};

  use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_core::Context;
  use cordis_http::{Http, HttpConfig};
  use cordis_package_wasm::{HttpRpcRequest, HttpRpcResponse};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  // 1. Stalled TCP server that accepts a connection and never sends a response.
  let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stalled listener");
  let stall_addr = stall_listener.local_addr().unwrap();
  let stall_task = tokio::spawn(async move {
    while let Ok((mut sock, _)) = stall_listener.accept().await {
      tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
      });
    }
  });

  // 2. Fast HTTP/1.1 server that immediately responds 200 OK.
  let ok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fast listener");
  let ok_addr = ok_listener.local_addr().unwrap();
  let ok_task = tokio::spawn(async move {
    if let Ok((mut sock, _)) = ok_listener.accept().await {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      let _ = sock.shutdown().await;
    }
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http client"));
  let policy = WasmHttpPolicy {
    block_private_ips: false,
    allow_loopback: true,
    max_redirects: 0,
    default_timeout_ms: 0, // must clamp to >= 1ms
    max_timeout_ms: 500,
  };
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let caller = WasmRpcCallerContext::host();

  // Request with timeout_ms: Some(0) must clamp to 1ms and time out against stalled server (not hang forever).
  let req_zero = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(0) };
  let t0 = Instant::now();
  let err_zero = rpc.call_with_context(&caller, "request", encode_postcard(&req_zero).unwrap()).await.expect_err("stalled server with timeout_ms=0 must time out");
  assert!(err_zero.contains("timed out"), "expected timeout error, got: {err_zero}");
  assert!(t0.elapsed() < Duration::from_secs(2), "timeout_ms=0 should clamp to 1ms, not hang; elapsed={:?}", t0.elapsed());

  // Request with timeout_ms: Some(80) must also enforce wall-clock timeout.
  let req_80 = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall80"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(80) };
  let t1 = Instant::now();
  let err_80 = rpc.call_with_context(&caller, "request", encode_postcard(&req_80).unwrap()).await.expect_err("stalled server with timeout_ms=80 must time out");
  assert!(err_80.contains("timed out after 80ms"), "expected 80ms timeout error, got: {err_80}");
  assert!(t1.elapsed() < Duration::from_secs(2), "80ms timeout took too long: {:?}", t1.elapsed());

  // Fast server succeeds within timeout.
  let req_ok = HttpRpcRequest { method: "GET".into(), url: format!("http://{ok_addr}/ok"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(500) };
  let raw_ok = rpc.call_with_context(&caller, "request", encode_postcard(&req_ok).unwrap()).await.expect("fast server must succeed");
  let resp_ok: HttpRpcResponse = decode_postcard(&raw_ok).unwrap();
  assert_eq!(resp_ok.status, 200);
  assert_eq!(resp_ok.body, b"ok");

  stall_task.abort();
  ok_task.abort();
}

#[cfg(feature = "ssr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_plugin_wires_render_head_async_hook_to_ssr_bridge() {
  use std::collections::BTreeMap;
  use std::sync::atomic::{AtomicU64, Ordering};

  use cordis_cli::config::WorkerConfig;
  use cordis_cli::worker::{NativeRuntime, build_logger};

  static CTR: AtomicU64 = AtomicU64::new(0);
  let dir = std::env::temp_dir().join(format!("cordis-cli-ssr-wiring-{}-{}", std::process::id(), CTR.fetch_add(1, Ordering::Relaxed)));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();

  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "- id: ssr\n  name: \"@cordisjs/ssr\"\n").unwrap();

  let mut cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg.env.no_env = true;

  let svc = build_logger(&cfg).expect("build_logger");
  let penv = BTreeMap::new();
  let rt = NativeRuntime::boot_with_env(&cfg, &svc.logger("cordis"), Some(&penv)).await.expect("boot runtime with @cordisjs/ssr");

  let render_head = rt.ctx().service_named::<cordis_ssr::RenderHead>("std:ssr").expect("@cordisjs/ssr must provide std:ssr RenderHead");
  let bridge = rt.ctx().service_named::<cordis_cli::wasm_bridges::SsrBridge>("std:ssr-bridge").expect("@cordisjs/ssr must provide std:ssr-bridge SsrBridge");
  assert_eq!(bridge.head_hook_count(), 0);

  // RenderHead should have the async SsrBridge collector hook registered (no panic, returns empty when no WASM head hooks registered).
  let page = cordis_ssr::PageInfo::new("/docs", "Docs");
  let collected = render_head.collect_async(&page).await;
  assert!(collected.is_empty());

  rt.shutdown(None).await;
  let _ = std::fs::remove_dir_all(&dir);
}
