#![cfg(feature = "http")]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::spawn_test_http_server;
use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
#[cfg(feature = "server")]
use cordis_core::Inject;
use cordis_core::{Component, Context, EffectOutput, FiberOptions, FiberSnapshot};
use cordis_http::{Http, HttpConfig};
use cordis_package_sdk::services::http::HttpRequest as HttpRpcRequest;
use cordis_package_sdk::services::http::HttpStreamCloseRequest;
use cordis_package_sdk::services::http::HttpStreamCloseResponse;
use cordis_package_sdk::services::http::HttpStreamFinishRequest;
use cordis_package_sdk::services::http::HttpStreamOpenRequest;
use cordis_package_sdk::services::http::HttpStreamOpenResponse;
use cordis_package_sdk::services::http::HttpStreamReadRequest;
use cordis_package_sdk::services::http::HttpStreamReadResponse;
use cordis_package_sdk::services::http::HttpStreamRequestOpenRequest;
use cordis_package_sdk::services::http::HttpStreamRequestOpenResponse;
use cordis_package_sdk::services::http::HttpStreamWriteRequest;
use cordis_package_sdk::services::http::HttpStreamWriteResponse;
use cordis_package_wasm::{OutboundHostMatcher, WasmResourceLimits, WasmRpcCallerContext, decode_postcard, encode_postcard};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn plugin_caller(owner_id: u64, addr: std::net::SocketAddr, limits: &WasmResourceLimits) -> WasmRpcCallerContext {
  let host_rule = format!("http://{addr}");
  let matcher = Arc::new(OutboundHostMatcher::compile([host_rule.as_str()]).expect("compile outbound host matcher"));
  WasmRpcCallerContext::for_plugin(owner_id, Arc::new(HashSet::new()), limits).with_allowed_outbound_hosts(matcher)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_clamps_timeout_against_policy_resource_limits_and_redirects() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  // Stalled server: accepts connections and hangs.
  let stall_hits = Arc::new(AtomicUsize::new(0));
  let stall_hits_c = Arc::clone(&stall_hits);
  let (stall_addr, stall_task) = spawn_test_http_server(move |mut sock| {
    let hits = Arc::clone(&stall_hits_c);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      hits.fetch_add(1, Ordering::SeqCst);
      std::future::pending::<()>().await;
    }
  })
  .await;

  // Redirect server: immediately 302 redirects to stalled server.
  let (redir_addr, redir_task) = spawn_test_http_server(move |mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://{stall_addr}/slow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));

  // 1. Policy max_timeout_ms clamps guest timeout_ms (10_000 -> 120ms) and builder methods work.
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(90).with_max_timeout_ms(120);
  let rpc = http_client_rpc_service_with_policy(Arc::clone(&http), policy);
  let limits_wide = WasmResourceLimits { max_outbound_http_timeout_ms: 5_000, ..WasmResourceLimits::default() };
  let caller_wide = plugin_caller(1, stall_addr, &limits_wide);

  let t0 = Instant::now();
  let req_over_policy = HttpRpcRequest::get(format!("http://{stall_addr}/stall")).timeout_ms(10_000);
  let err = rpc.call_with_context(&caller_wide, "request", encode_postcard(&req_over_policy).unwrap()).await.expect_err("must clamp to policy.max_timeout_ms");
  assert!(err.contains("timed out after 120ms"), "expected 120ms timeout, got: {err}");
  assert!(t0.elapsed() < Duration::from_secs(2));

  // 2. None timeout_ms uses policy.default_timeout_ms (90ms).
  let t1 = Instant::now();
  let req_default = HttpRpcRequest::get(format!("http://{stall_addr}/default"));
  let err_def = rpc.call_with_context(&caller_wide, "request", encode_postcard(&req_default).unwrap()).await.expect_err("None timeout must use default_timeout_ms");
  assert!(err_def.contains("timed out after 90ms"), "expected 90ms default timeout, got: {err_def}");
  assert!(t1.elapsed() < Duration::from_secs(2));

  // 3. WasmResourceLimits::max_outbound_http_timeout_ms clamps tighter than policy.max_timeout_ms (5000 -> 80ms).
  let policy_wide = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(2_000).with_max_timeout_ms(5_000);
  let rpc_wide = http_client_rpc_service_with_policy(Arc::clone(&http), policy_wide);
  let limits_tight = WasmResourceLimits { max_outbound_http_timeout_ms: 80, ..WasmResourceLimits::default() };
  let both_matcher = Arc::new(OutboundHostMatcher::compile([format!("http://{stall_addr}").as_str(), format!("http://{redir_addr}").as_str()]).unwrap());
  let caller_tight = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits_tight).with_allowed_outbound_hosts(both_matcher);

  let t2 = Instant::now();
  let req_over_limit = HttpRpcRequest::get(format!("http://{stall_addr}/limit")).timeout_ms(10_000);
  let err_lim = rpc_wide.call_with_context(&caller_tight, "request", encode_postcard(&req_over_limit).unwrap()).await.expect_err("must clamp to max_outbound_http_timeout_ms");
  assert!(err_lim.contains("timed out after 80ms"), "expected 80ms limit timeout, got: {err_lim}");
  assert!(t2.elapsed() < Duration::from_secs(2));

  // 4. Single overall deadline enforced across redirect hops.
  let hits_before_redir = stall_hits.load(Ordering::SeqCst);
  let t3 = Instant::now();
  let req_redir = HttpRpcRequest::get(format!("http://{redir_addr}/start")).timeout_ms(10_000);
  let err_redir = rpc_wide.call_with_context(&caller_tight, "request", encode_postcard(&req_redir).unwrap()).await.expect_err("redirect chain must abort within single overall deadline");
  assert!(err_redir.contains("timed out after 80ms"), "expected 80ms overall redirect timeout, got: {err_redir}");
  assert!(stall_hits.load(Ordering::SeqCst) > hits_before_redir, "redirect hop must reach stalled target before timing out");
  assert!(t3.elapsed() < Duration::from_secs(2));

  stall_task.abort();
  redir_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_streams_over_1mib_download_in_bounded_chunks() {
  const TOTAL_BYTES: usize = 1_572_864; // 1.5 MiB
  const MAX_PAYLOAD: usize = 64 * 1024; // 64 KiB

  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
  let server_body = Arc::new(expected.clone());

  let (addr, server_task) = spawn_test_http_server(move |mut sock| {
    let body = Arc::clone(&server_body);
    async move {
      let mut req_buf = [0u8; 1024];
      let _ = sock.read(&mut req_buf).await;
      let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
      let _ = sock.write_all(header.as_bytes()).await;
      for chunk in body.chunks(128 * 1024) {
        if sock.write_all(chunk).await.is_err() {
          return;
        }
      }
      let _ = sock.shutdown().await;
    }
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let caller = plugin_caller(10, addr, &limits);

  // Buffered request fails because 1.5 MiB > 64 KiB max_payload_bytes.
  let buf_req = HttpRpcRequest::get(format!("http://{addr}/large"));
  let buf_err = rpc.call_with_context(&caller, "request", encode_postcard(&buf_req).unwrap()).await.expect_err("buffered request must reject >max_payload_bytes");
  assert!(buf_err.contains("exceeds maximum allowed"), "unexpected buffered error: {buf_err}");

  // Streaming open + bounded chunk reads transfer full 1.5 MiB without hitting PayloadTooLarge.
  let open_req = HttpStreamOpenRequest::get(format!("http://{addr}/large")).timeout_ms(10_000);
  let open_raw = rpc.call_with_context(&caller, "stream_open", encode_postcard(&open_req).unwrap()).await.expect("stream_open must succeed");
  let open_resp: HttpStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  assert_eq!(open_resp.status, 200);

  let mut received = Vec::with_capacity(TOTAL_BYTES);
  let mut chunk_count = 0usize;
  loop {
    let read_req = HttpStreamReadRequest { stream_id: open_resp.stream_id, max_bytes: Some(MAX_PAYLOAD as u32) };
    let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&read_req).unwrap()).await.expect("stream_read must succeed");
    assert!(raw.len() <= MAX_PAYLOAD, "encoded stream_read response ({} bytes) must fit within max_payload_bytes ({MAX_PAYLOAD})", raw.len());
    let resp: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
    if resp.eof {
      assert!(resp.chunk.is_empty());
      break;
    }
    assert!(!resp.chunk.is_empty());
    received.extend_from_slice(&resp.chunk);
    chunk_count += 1;
  }

  assert!(chunk_count >= 24, "expected bounded multi-chunk transfer, got {chunk_count} chunks");
  assert_eq!(received.len(), TOTAL_BYTES);
  assert_eq!(received, expected);

  // Stream was auto-closed on EOF.
  let close_raw = rpc.call_with_context(&caller, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: open_resp.stream_id }).unwrap()).await.unwrap();
  let close_resp: HttpStreamCloseResponse = decode_postcard(&close_raw).unwrap();
  assert!(!close_resp.closed);

  server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_streams_over_1mib_upload_and_reads_response() {
  const TOTAL_BYTES: usize = 1_310_720; // 1.25 MiB
  const MAX_PAYLOAD: usize = 64 * 1024; // 64 KiB
  const CHUNK_SIZE: usize = 60 * 1024;

  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upload server");
  let addr = listener.local_addr().unwrap();

  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept upload");
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let header_end = loop {
      let n = sock.read(&mut buf).await.expect("read header");
      assert!(n > 0);
      raw.extend_from_slice(&buf[..n]);
      if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
    };
    let headers_str = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let is_chunked = headers_str.contains("transfer-encoding: chunked");
    let mut body_bytes = Vec::new();
    if is_chunked {
      let mut rest = raw[header_end..].to_vec();
      loop {
        while !rest.windows(2).any(|w| w == b"\r\n") {
          let n = sock.read(&mut buf).await.expect("read chunk len");
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        let crlf = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let len_str = std::str::from_utf8(&rest[..crlf]).unwrap().trim();
        let chunk_len = usize::from_str_radix(len_str, 16).unwrap();
        rest.drain(..crlf + 2);
        if chunk_len == 0 {
          break;
        }
        while rest.len() < chunk_len + 2 {
          let n = sock.read(&mut buf).await.expect("read chunk data");
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        body_bytes.extend_from_slice(&rest[..chunk_len]);
        rest.drain(..chunk_len + 2);
      }
    } else {
      body_bytes.extend_from_slice(&raw[header_end..]);
      while body_bytes.len() < TOTAL_BYTES {
        let n = sock.read(&mut buf).await.expect("read body");
        if n == 0 {
          break;
        }
        body_bytes.extend_from_slice(&buf[..n]);
      }
    }
    let reply = format!("{}", body_bytes.len());
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
    body_bytes
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let caller = plugin_caller(11, addr, &limits);

  let open_req =
    HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr}/upload"), headers: vec![("content-type".into(), "application/octet-stream".into())], timeout_ms: Some(10_000) };
  let open_raw = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("stream_request_open");
  let open_resp: HttpStreamRequestOpenResponse = decode_postcard(&open_raw).unwrap();

  for chunk in expected.chunks(CHUNK_SIZE) {
    let write_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: chunk.to_vec() };
    let write_raw = rpc.call_with_context(&caller, "stream_write", encode_postcard(&write_req).unwrap()).await.expect("stream_write");
    let write_resp: HttpStreamWriteResponse = decode_postcard(&write_raw).unwrap();
    assert_eq!(write_resp.written, chunk.len() as u32);
  }

  let fin_raw = rpc.call_with_context(&caller, "stream_finish", encode_postcard(&HttpStreamFinishRequest { stream_id: open_resp.stream_id }).unwrap()).await.expect("stream_finish");
  let fin_resp: HttpStreamOpenResponse = decode_postcard(&fin_raw).unwrap();
  assert_eq!(fin_resp.status, 200);

  let mut resp_body = Vec::new();
  loop {
    let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: fin_resp.stream_id, max_bytes: None }).unwrap()).await.unwrap();
    let r: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
    if r.eof {
      break;
    }
    resp_body.extend_from_slice(&r.chunk);
  }
  assert_eq!(String::from_utf8(resp_body).unwrap(), TOTAL_BYTES.to_string());

  let server_received = server_task.await.expect("server join");
  assert_eq!(server_received, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_enforces_stream_quota_owner_isolation_and_fiber_disposal() {
  // Server sends 200 headers immediately, then keeps body open for 30s.
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
    std::future::pending::<()>().await;
  })
  .await;

  let root_ctx = Context::new();
  let http = Arc::new(Http::register(&root_ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);

  let limits = WasmResourceLimits { max_open_http_streams: 2, ..WasmResourceLimits::default() };
  let plugin_a = plugin_caller(100, addr, &limits);
  let plugin_b = plugin_caller(200, addr, &limits);

  let open_req = encode_postcard(&HttpStreamOpenRequest::get(format!("http://{addr}/sse")).timeout_ms(10_000)).unwrap();
  let s1: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 1")).unwrap();
  let s2: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 2")).unwrap();

  // 3rd stream exceeds max_open_http_streams = 2.
  let quota_err = rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect_err("3rd stream must fail quota");
  assert!(quota_err.contains("open HTTP stream limit exceeded"), "unexpected quota error: {quota_err}");

  // Owner isolation: plugin B cannot read or close plugin A's stream.
  let cross_read =
    rpc.call_with_context(&plugin_b, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: s1.stream_id, max_bytes: None }).unwrap()).await.expect_err("cross-plugin read must fail");
  assert!(cross_read.contains("does not belong to caller"), "unexpected cross-plugin error: {cross_read}");

  let cross_close: HttpStreamCloseResponse =
    decode_postcard(&rpc.call_with_context(&plugin_b, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s1.stream_id }).unwrap()).await.unwrap()).unwrap();
  assert!(!cross_close.closed);

  // Closing s1 frees quota for plugin A.
  let close1: HttpStreamCloseResponse =
    decode_postcard(&rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s1.stream_id }).unwrap()).await.unwrap()).unwrap();
  assert!(close1.closed);

  let s3: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 3 after close")).unwrap();
  // Clean up s2 and s3.
  let _ = rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s2.stream_id }).unwrap()).await.unwrap();
  let _ = rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s3.stream_id }).unwrap()).await.unwrap();

  // Fiber disposal cleanup: open 2 streams bound to a child fiber, then dispose the fiber.
  let captured_ctx: Arc<std::sync::Mutex<Option<Context>>> = Arc::new(std::sync::Mutex::new(None));
  let cap_clone = Arc::clone(&captured_ctx);
  let child_comp = Component::new(move |ctx| {
    *cap_clone.lock().unwrap() = Some(ctx);
    Ok(EffectOutput::None)
  });
  let fiber = root_ctx.components().use_component_with(child_comp, Arc::new(()), FiberOptions::default()).expect("mount child fiber");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let fiber_ctx = captured_ctx.lock().unwrap().clone().expect("captured fiber ctx");

  let scoped_caller = plugin_caller(300, addr, &limits).with_context(fiber_ctx);
  let f1: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.expect("fiber open 1")).unwrap();
  let _f2: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.expect("fiber open 2")).unwrap();
  assert!(rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.is_err());

  // Disposing the fiber cancels and removes all open streams for owner 300.
  fiber.dispose().await.expect("dispose fiber");

  let post_dispose_read = rpc
    .call_with_context(&plugin_caller(300, addr, &limits), "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: f1.stream_id, max_bytes: None }).unwrap())
    .await
    .expect_err("stream must be removed after fiber dispose");
  assert!(post_dispose_read.contains("not found or already closed"), "got: {post_dispose_read}");

  // Quota for owner 300 is freed after fiber disposal.
  let f3: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_caller(300, addr, &limits), "stream_open", open_req).await.expect("quota freed after dispose")).unwrap();
  let _ = rpc.call_with_context(&plugin_caller(300, addr, &limits), "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: f3.stream_id }).unwrap()).await.unwrap();

  server_task.abort();
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_bridge_streams_over_1mib_inbound_response_from_wasm_plugin() {
  use cordis_cli::wasm_bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_sdk::SERVICE_SERVER;
  use cordis_package_sdk::services::server::HttpStreamChunkResponse;
  use cordis_package_sdk::services::server::HttpStreamRouteCloseResponse;
  use cordis_package_sdk::services::server::HttpStreamRouteResponse;
  use cordis_package_sdk::services::server::RegisterRouteRequest;
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmTrustPolicy};
  use cordis_server::{Server, ServerConfig};

  const CHUNK_LEN: usize = 32 * 1024; // 32 KiB per chunk (fits well inside 64 KiB max_payload_bytes)
  const EXTRA_CHUNKS: u32 = 48; // 1 initial + 48 pulled = 49 * 32 KiB = 1,605,632 bytes (> 1.5 MiB)
  const TOTAL_EXPECTED_BYTES: usize = CHUNK_LEN * (1 + EXTRA_CHUNKS as usize);
  const MAX_PAYLOAD: usize = 64 * 1024;

  use crate::common::wasm_helpers::escape_wat_bytes as wat_bytes;

  let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stream-large".into(), event_name: "large".into() }).unwrap();
  let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
    status: 200,
    status_text: String::new(),
    headers: vec![("content-type".into(), "application/octet-stream".into())],
    stream_id: 7,
    initial_chunk: vec![0xAA; CHUNK_LEN],
    eof: false,
  })
  .unwrap();
  let mid_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xBB; CHUNK_LEN], eof: false }).unwrap();
  let last_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xCC; CHUNK_LEN], eof: true }).unwrap();
  let close_resp_bytes = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();

  let reg_off = 1024usize;
  let open_off = 4096usize;
  let mid_off = open_off + open_resp_bytes.len() + 64;
  let last_off = mid_off + mid_chunk_bytes.len() + 64;
  let close_off = last_off + last_chunk_bytes.len() + 64;
  let heap_start = (close_off + close_resp_bytes.len() + 1024) & !15;
  let init_pages = (heap_start + 65536).div_ceil(65536);

  let wat = format!(
    r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func $call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") {init_pages})
    (global $bump (mut i32) (i32.const {heap_start}))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $host_call_lower (canon lower (func $host_call) (memory $mem) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "host" "call" (func $call (param i32 i32 i32 i32 i32 i32 i32)))
    (global $remaining (mut i32) (i32.const {EXTRA_CHUNKS}))

    ;; Strings at offset 512..600
    (data (i32.const 512) "server")
    (data (i32.const 520) "register_streaming_route")
    (data (i32.const {reg_off}) "{reg_hex}")
    (data (i32.const {open_off}) "{open_hex}")
    (data (i32.const {mid_off}) "{mid_hex}")
    (data (i32.const {last_off}) "{last_hex}")
    (data (i32.const {close_off}) "{close_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      ;; host.call("server", "register_streaming_route", reg_payload) -> ret at 128
      (call $call
        (i32.const 512) (i32.const 6)
        (i32.const 520) (i32.const 24)
        (i32.const {reg_off}) (i32.const {reg_len})
        (i32.const 128))
      ;; return Ok(())
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    ;; on-call(service_ptr, service_len, method_ptr, method_len, payload_ptr, payload_len)
    ;; method == "large" (len 5) -> open_resp_bytes
    ;; method == "stream_chunk" (len 12) -> mid_chunk_bytes or last_chunk_bytes
    ;; method == "stream_close" (len 12, starts with 's', byte[7] == 'l') -> close_resp_bytes
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0)) ;; Ok discriminant
      (if (i32.eq (local.get 3) (i32.const 5))
        (then
          (global.set $remaining (i32.const {EXTRA_CHUNKS}))
          (i32.store (i32.const 260) (i32.const {open_off}))
          (i32.store (i32.const 264) (i32.const {open_len}))
          (return (i32.const 256))
        )
      )
      ;; Distinguish "stream_close" (byte[7] == 'c' = 99) vs "stream_chunk" (byte[7] == 'c' too; byte[8] == 'l' = 108 vs 'h' = 104)
      (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108))
        (then
          (i32.store (i32.const 260) (i32.const {close_off}))
          (i32.store (i32.const 264) (i32.const {close_len}))
          (return (i32.const 256))
        )
      )
      ;; stream_chunk
      (if (i32.gt_u (global.get $remaining) (i32.const 1))
        (then
          (global.set $remaining (i32.sub (global.get $remaining) (i32.const 1)))
          (i32.store (i32.const 260) (i32.const {mid_off}))
          (i32.store (i32.const 264) (i32.const {mid_len}))
        )
        (else
          (global.set $remaining (i32.const 0))
          (i32.store (i32.const 260) (i32.const {last_off}))
          (i32.store (i32.const 264) (i32.const {last_len}))
        )
      )
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
    (with "host" (instance (export "call" (func $host_call_lower))))
  ))
  (func $apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
  (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose
    (canon lift (core func $impl_inst "dispose") (memory $mem) (realloc $realloc)))
  (instance $g
    (export "apply" (func $apply))
    (export "on-event" (func $on_event))
    (export "on-call" (func $on_call))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $g))
)
"#,
    reg_hex = wat_bytes(&reg_payload),
    reg_len = reg_payload.len(),
    open_hex = wat_bytes(&open_resp_bytes),
    open_len = open_resp_bytes.len(),
    mid_hex = wat_bytes(&mid_chunk_bytes),
    mid_len = mid_chunk_bytes.len(),
    last_hex = wat_bytes(&last_chunk_bytes),
    last_len = last_chunk_bytes.len(),
    close_hex = wat_bytes(&close_resp_bytes),
    close_len = close_resp_bytes.len(),
  );
  let wasm = wat::parse_str(&wat).expect("valid streaming route WAT");

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() }).await.expect("start cordis-server");
  let base_url = server.public_url();
  let registry = ServerRouteRegistry::new();
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach http bridge");
  let _svc_guard = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).expect("provide server rpc");

  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).expect("create loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("streaming-route-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("compile wasm");
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_SERVER]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
  let fiber = ctx.components().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount plugin");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let http = Http::register(&ctx, HttpConfig::default()).expect("register Http");
  let resp = http.get(format!("{base_url}/stream-large")).allow_loopback(true).block_private_ips(false).send().await.expect("GET /stream-large");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get("content-type"), Some("application/octet-stream"));
  let body = resp.bytes().await.expect("read streamed response body");
  assert_eq!(body.len(), TOTAL_EXPECTED_BYTES);
  assert!(body[..CHUNK_LEN].iter().all(|&b| b == 0xAA));
  assert!(body[CHUNK_LEN..TOTAL_EXPECTED_BYTES - CHUNK_LEN].iter().all(|&b| b == 0xBB));
  assert!(body[TOTAL_EXPECTED_BYTES - CHUNK_LEN..].iter().all(|&b| b == 0xCC));

  fiber.dispose().await.expect("dispose plugin");
  registry.detach_http_bridge();
  let _ = server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_bridge_repeated_stream_open_close_cycles_and_fiber_disposal() {
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    let _ = sock.shutdown().await;
  })
  .await;

  let root_ctx = Context::new();
  let http = Arc::new(Http::register(&root_ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(5_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_open_http_streams: 2, ..WasmResourceLimits::default() };

  let fiber_ctx = Context::new();
  let caller = plugin_caller(401, addr, &limits).with_context(fiber_ctx.clone());
  let open_req = encode_postcard(&HttpStreamOpenRequest::get(format!("http://{addr}/ok")).timeout_ms(5_000)).unwrap();

  // Repeatedly open and close streams (both via EOF read and explicit stream_close) on a single fiber.
  for i in 0..40usize {
    let opened: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&caller, "stream_open", open_req.clone()).await.expect("stream_open")).unwrap();
    if i % 2 == 0 {
      loop {
        let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: opened.stream_id, max_bytes: Some(1024) }).unwrap()).await.expect("stream_read");
        let r: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
        if r.eof {
          break;
        }
      }
    } else {
      let closed: HttpStreamCloseResponse =
        decode_postcard(&rpc.call_with_context(&caller, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: opened.stream_id }).unwrap()).await.expect("stream_close")).unwrap();
      assert!(closed.closed);
    }
  }

  // Open one final active stream and dispose the fiber; active stream must be cleaned up cleanly.
  let active: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&caller, "stream_open", open_req).await.expect("final stream_open")).unwrap();
  fiber_ctx.fiber().dispose().await.expect("dispose fiber cleanly");

  let err = rpc
    .call_with_context(&plugin_caller(401, addr, &limits), "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: active.stream_id, max_bytes: None }).unwrap())
    .await
    .expect_err("active stream must be removed on fiber disposal");
  assert!(err.contains("not found or already closed"), "got: {err}");

  server_task.abort();
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_bridge_unregister_detaches_disposer_and_reattach_prunes_stale_routes() {
  use cordis_cli::wasm_bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_sdk::services::server::RegisterRouteRequest;
  use cordis_package_sdk::services::server::RegisterRouteResponse;
  use cordis_package_sdk::services::server::UnregisterRouteRequest;
  use cordis_package_sdk::services::server::UnregisterRouteResponse;
  use cordis_server::{Server, ServerConfig};

  let registry = ServerRouteRegistry::new();
  let rpc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 2, ..WasmResourceLimits::default() };

  let root = Context::new();
  // 1. Repeated register/unregister cycles on a single fiber restore quota and detach disposers cleanly.
  let long_f = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("child fiber");
  long_f.settle().await;
  let long_fiber = long_f.ctx();
  let caller = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits).with_context(long_fiber.clone());
  for i in 0..50usize {
    let path = format!("/ephem-{i}");
    let method = if i % 2 == 0 { "register_route" } else { "register_streaming_route" };
    let reg: RegisterRouteResponse =
      decode_postcard(&rpc.call_with_context(&caller, method, encode_postcard(&RegisterRouteRequest { method: "GET".into(), path, event_name: "ev".into() }).unwrap()).await.expect("register"))
        .unwrap();
    let unreg: UnregisterRouteResponse =
      decode_postcard(&rpc.call_with_context(&caller, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: reg.route_id }).unwrap()).await.expect("unregister")).unwrap();
    assert!(unreg.removed);
  }
  assert_eq!(registry.route_count(), 0);
  long_fiber.fiber().dispose().await.expect("dispose long_fiber");

  // 2. Registering on an already-disposed fiber fails cleanly without leaking into registry or quota.
  let dead_caller = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits).with_context(long_fiber);
  assert!(
    rpc.call_with_context(&dead_caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/dead".into(), event_name: "ev".into() }).unwrap()).await.is_err()
  );
  assert_eq!(registry.route_count(), 0);

  // 3. Disposing fiber A before attach_http_bridge must not abort mounting healthy fiber B's route.
  let server = Server::start(&root, ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() }).await.expect("start server");
  let fa = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("fiber_a");
  let fb = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("fiber_b");
  fa.settle().await;
  fb.settle().await;
  let fiber_a = fa.ctx();
  let fiber_b = fb.ctx();
  let caller_a = WasmRpcCallerContext::for_plugin(20, Arc::new(HashSet::new()), &limits).with_context(fiber_a.clone());
  let caller_b = WasmRpcCallerContext::for_plugin(21, Arc::new(HashSet::new()), &limits).with_context(fiber_b.clone());

  let reg_a: RegisterRouteResponse = decode_postcard(
    &rpc
      .call_with_context(&caller_a, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stale-a".into(), event_name: "ev_a".into() }).unwrap())
      .await
      .expect("reg a"),
  )
  .unwrap();
  rpc
    .call_with_context(&caller_b, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/healthy-b".into(), event_name: "ev_b".into() }).unwrap())
    .await
    .expect("reg b");
  assert_eq!(registry.route_count(), 2);

  fiber_a.fiber().dispose().await.expect("dispose fiber_a");
  assert_eq!(registry.route_count(), 1);

  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach_http_bridge must succeed with healthy route");
  assert_eq!(registry.route_count(), 1);
  let unreg_a: UnregisterRouteResponse =
    decode_postcard(&rpc.call_with_context(&WasmRpcCallerContext::host(), "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: reg_a.route_id }).unwrap()).await.expect("unreg a"))
      .unwrap();
  assert!(!unreg_a.removed, "stale route A must already be removed");

  fiber_b.fiber().dispose().await.expect("dispose fiber_b");
  assert_eq!(registry.route_count(), 0);
  registry.detach_http_bridge();
  let _ = server.close().await;
}

#[cfg(feature = "server")]
#[tokio::test]
async fn server_bridge_calls_stream_close_on_host_abort_but_not_guest_eof() {
  use cordis_cli::wasm_bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_sdk::SERVICE_SERVER;
  use cordis_package_sdk::services::server::HttpStreamChunkResponse;
  use cordis_package_sdk::services::server::HttpStreamRouteCloseResponse;
  use cordis_package_sdk::services::server::HttpStreamRouteResponse;
  use cordis_package_sdk::services::server::RegisterRouteRequest;
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmRpcService, WasmTrustPolicy};
  use cordis_server::{Server, ServerConfig};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::sync::Notify;

  use crate::common::wasm_helpers::escape_wat_bytes as wat_bytes;

  async fn run_mode(mode: &str) -> usize {
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/s".into(), event_name: "open".into() }).unwrap();
    let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
      status: 200,
      status_text: String::new(),
      headers: vec![("content-type".into(), "application/octet-stream".into())],
      stream_id: 9,
      initial_chunk: b"hi".to_vec(),
      eof: false,
    })
    .unwrap();
    let chunk_resp_bytes = match mode {
      "empty_exhaust" => encode_postcard(&HttpStreamChunkResponse { chunk: Vec::new(), eof: false }).unwrap(),
      "guest_eof" => encode_postcard(&HttpStreamChunkResponse { chunk: b"done".to_vec(), eof: true }).unwrap(),
      _ => Vec::new(),
    };
    let close_resp_bytes = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();
    let chunk_is_err = i32::from(mode == "rpc_err");

    let reg_off = 1024usize;
    let open_off = 2048usize;
    let chunk_off = open_off + open_resp_bytes.len() + 64;
    let close_off = chunk_off + chunk_resp_bytes.len() + 64;
    let err_off = close_off + close_resp_bytes.len() + 64;
    let heap_start = (err_off + 64) & !15;
    let init_pages = (heap_start + 65536).div_ceil(65536);

    let wat = format!(
      r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func $call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") {init_pages})
    (global $bump (mut i32) (i32.const {heap_start}))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $host_call_lower (canon lower (func $host_call) (memory $mem) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "host" "call" (func $call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 512) "server")
    (data (i32.const 520) "register_streaming_route")
    (data (i32.const 560) "probe")
    (data (i32.const 570) "closed")
    (data (i32.const {reg_off}) "{reg_hex}")
    (data (i32.const {open_off}) "{open_hex}")
    (data (i32.const {chunk_off}) "{chunk_hex}")
    (data (i32.const {close_off}) "{close_hex}")
    (data (i32.const {err_off}) "boom")

    (func (export "apply") (param i32 i32) (result i32)
      (call $call (i32.const 512) (i32.const 6) (i32.const 520) (i32.const 24) (i32.const {reg_off}) (i32.const {reg_len}) (i32.const 128))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (if (i32.eq (local.get 3) (i32.const 4))
        (then
          (i32.store8 (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const {open_off}))
          (i32.store (i32.const 264) (i32.const {open_len}))
          (return (i32.const 256))
        )
      )
      ;; stream_close has 'l' (108) at method[8]
      (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108))
        (then
          (call $call (i32.const 560) (i32.const 5) (i32.const 570) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 128))
          (i32.store8 (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const {close_off}))
          (i32.store (i32.const 264) (i32.const {close_len}))
          (return (i32.const 256))
        )
      )
      ;; stream_chunk
      (if (i32.eq (i32.const {chunk_is_err}) (i32.const 1))
        (then
          (i32.store8 (i32.const 256) (i32.const 1))
          (i32.store (i32.const 260) (i32.const {err_off}))
          (i32.store (i32.const 264) (i32.const 4))
          (return (i32.const 256))
        )
      )
      (i32.store8 (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {chunk_off}))
      (i32.store (i32.const 264) (i32.const {chunk_len}))
      (i32.const 256)
    )
    (func (export "dispose"))
  )

  (core instance $impl (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
    (with "host" (instance (export "call" (func $host_call_lower))))
  ))
  (func $apply_l (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl "apply") (memory $mem) (realloc $realloc)))
  (func $on_event_l (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call_l (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose_l (canon lift (core func $impl "dispose")))
  (instance $guest
    (export "apply" (func $apply_l))
    (export "on-event" (func $on_event_l))
    (export "on-call" (func $on_call_l))
    (export "dispose" (func $dispose_l))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest))
)
"#,
      init_pages = init_pages,
      heap_start = heap_start,
      reg_off = reg_off,
      open_off = open_off,
      chunk_off = chunk_off,
      close_off = close_off,
      err_off = err_off,
      reg_hex = wat_bytes(&reg_payload),
      reg_len = reg_payload.len(),
      open_hex = wat_bytes(&open_resp_bytes),
      open_len = open_resp_bytes.len(),
      chunk_hex = wat_bytes(&chunk_resp_bytes),
      chunk_len = chunk_resp_bytes.len(),
      close_hex = wat_bytes(&close_resp_bytes),
      close_len = close_resp_bytes.len(),
      chunk_is_err = chunk_is_err,
    );

    let wasm_bytes = wat::parse_str(&wat).expect("parse streaming abort WAT");
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() }).await.expect("start server");
    let port = server.port();

    let close_count = Arc::new(AtomicUsize::new(0));
    let closed_notify = Arc::new(Notify::new());
    let cc = Arc::clone(&close_count);
    let cn = Arc::clone(&closed_notify);
    let probe = Arc::new(WasmRpcService::new_sync("probe", move |_, _| {
      cc.fetch_add(1, Ordering::SeqCst);
      cn.notify_one();
      Ok(Vec::new())
    }));
    ctx.provide_named("probe", probe).unwrap();

    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject([SERVICE_SERVER, "probe"]);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("streaming-abort-test").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let component = loader
      .into_component(compiled, cordis_package_wasm::ComponentOptions { inject: cordis_core::Inject::from([SERVICE_SERVER, "probe"]), ..cordis_package_wasm::ComponentOptions::default() })
      .unwrap();
    let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::default()), cordis_core::FiberOptions::default()).unwrap();
    fiber.settle().await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(format!("GET /s HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;

    if mode != "guest_eof" {
      let _ = tokio::time::timeout(Duration::from_secs(2), closed_notify.notified()).await;
    } else {
      for _ in 0..8 {
        tokio::task::yield_now().await;
      }
      assert!(tokio::time::timeout(Duration::from_millis(30), closed_notify.notified()).await.is_err(), "clean guest EOF must not notify stream_close");
    }

    let count = close_count.load(Ordering::SeqCst);
    let _ = fiber.dispose().await;
    registry.detach_http_bridge();
    let _ = server.close().await;
    count
  }

  assert_eq!(run_mode("empty_exhaust").await, 1, "empty-chunk exhaustion must trigger stream_close on drop");
  assert_eq!(run_mode("rpc_err").await, 1, "RPC error during stream_chunk must trigger stream_close on drop");
  assert_eq!(run_mode("guest_eof").await, 0, "clean guest EOF must not trigger redundant stream_close");
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_server_routes_preserve_multi_value_headers_for_buffered_and_streaming() {
  use cordis_cli::wasm_bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
  use cordis_package_sdk::SERVICE_SERVER;
  use cordis_package_sdk::services::server::HttpResponseEnvelope;
  use cordis_package_sdk::services::server::HttpStreamRouteResponse;
  use cordis_package_sdk::services::server::RegisterRouteRequest;
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginLoader, WasmTrustPolicy};
  use cordis_server::{Server, ServerConfig};

  fn wat_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("\\{x:02x}")).collect()
  }

  async fn run_multi_header(streaming: bool) -> String {
    let reg_method = if streaming { "register_streaming_route" } else { "register_route" };
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/cookies".into(), event_name: "on_req".into() }).unwrap();
    let headers = vec![
      ("set-cookie".to_owned(), "a=1; Path=/".to_owned()),
      ("set-cookie".to_owned(), "b=2; HttpOnly".to_owned()),
      ("x-custom".to_owned(), "v1".to_owned()),
      ("x-custom".to_owned(), "v2".to_owned()),
    ];
    let resp_bytes = if streaming {
      encode_postcard(&HttpStreamRouteResponse { status: 201, status_text: "Custom Created".into(), headers, stream_id: 1, initial_chunk: b"ok".to_vec(), eof: true }).unwrap()
    } else {
      encode_postcard(&HttpResponseEnvelope { status: 201, status_text: "Custom Created".into(), headers, body: b"ok".to_vec() }).unwrap()
    };

    let reg_off = 1024usize;
    let resp_off = (reg_off + reg_payload.len() + 64) & !15;
    let heap_start = (resp_off + resp_bytes.len() + 64) & !15;
    let init_pages = (heap_start + 65536).div_ceil(65536);

    let wat = format!(
      r#"
(component
  (import "cordis:plugin/host@1.0.0" (instance $host
    (export "call" (func $call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))
  (core module $mem_mod
    (memory (export "memory") {init_pages})
    (global $bump (mut i32) (i32.const {heap_start}))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
  (alias export $host "call" (func $host_call))
  (core func $host_call_lower (canon lower (func $host_call) (memory $mem) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (import "host" "call" (func $call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 512) "server")
    (data (i32.const 520) "{reg_method}")
    (data (i32.const {reg_off}) "{reg_hex}")
    (data (i32.const {resp_off}) "{resp_hex}")

    (func (export "apply") (param i32 i32) (result i32)
      (call $call (i32.const 512) (i32.const 6) (i32.const 520) (i32.const {reg_method_len}) (i32.const {reg_off}) (i32.const {reg_len}) (i32.const 128))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store8 (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {resp_off}))
      (i32.store (i32.const 264) (i32.const {resp_len}))
      (i32.const 256)
    )
    (func (export "dispose"))
  )

  (core instance $impl (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
    (with "host" (instance (export "call" (func $host_call_lower))))
  ))
  (func $apply_l (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl "apply") (memory $mem) (realloc $realloc)))
  (func $on_event_l (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl "on-event") (memory $mem) (realloc $realloc)))
  (func $on_call_l (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl "on-call") (memory $mem) (realloc $realloc)))
  (func $dispose_l (canon lift (core func $impl "dispose")))
  (instance $guest
    (export "apply" (func $apply_l))
    (export "on-event" (func $on_event_l))
    (export "on-call" (func $on_call_l))
    (export "dispose" (func $dispose_l))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest))
)
"#,
      init_pages = init_pages,
      heap_start = heap_start,
      reg_method = reg_method,
      reg_method_len = reg_method.len(),
      reg_off = reg_off,
      reg_hex = wat_bytes(&reg_payload),
      reg_len = reg_payload.len(),
      resp_off = resp_off,
      resp_hex = wat_bytes(&resp_bytes),
      resp_len = resp_bytes.len(),
    );

    let wasm_bytes = wat::parse_str(&wat).expect("parse multi-header WAT");
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() }).await.expect("start server");
    let port = server.port();

    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_allowed_inject([SERVICE_SERVER]);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("multi-header-test").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let component =
      loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: cordis_core::Inject::from([SERVICE_SERVER]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(component, Arc::new(WasmPluginConfig::default()), cordis_core::FiberOptions::default()).unwrap();
    fiber.settle().await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(format!("GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;

    let inproc = server.inject(cordis_server::Request::new("GET", "/cookies", cordis_server::Headers::new(), None, cordis_server::BodyLimit::default())).await;
    assert_eq!(inproc.status, 201);
    assert_eq!(inproc.status_text.as_deref(), Some("Custom Created"));

    let _ = fiber.dispose().await;
    registry.detach_http_bridge();
    let _ = server.close().await;
    String::from_utf8(raw).unwrap()
  }

  for (label, streaming) in [("buffered", false), ("streaming", true)] {
    let raw = run_multi_header(streaming).await;
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    let status_line = head.lines().next().unwrap_or("");
    assert!(status_line.contains("201"), "{label}: expected 201 status in status line, got: {status_line:?}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("set-cookie: a=1; path=/"), "{label}: missing first set-cookie in:\n{head}");
    assert!(lower.contains("set-cookie: b=2; httponly"), "{label}: missing second set-cookie in:\n{head}");
    assert!(lower.contains("x-custom: v1") && lower.contains("x-custom: v2"), "{label}: missing multi-value x-custom in:\n{head}");
  }
}
