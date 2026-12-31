//! Real compiled WASI 0.2.0 `wasi:http/proxy@0.2.0` component conformance tests.
use crate::common::{
  self, OK_UNIT_WAT, TempDir, WasiHttpWatSpec, collect_stream_body, compile_bytes, compile_wasi_http_component, default_loader, mount_loaded, opts_envelope, outbound_loader, permissive_loader,
  read_http_headers, sign_bytes, spawn_holding_tcp_server, spawn_static_http_server, spawn_tcp_server, spawn_tcp_server_concurrent, trusted_loader, wasi_empty_streaming_get, wasi_get_request,
  wasi_streaming_request,
};
use cordis_core::Context;
#[cfg(any(feature = "bridge-http", feature = "bridge-server"))]
use cordis_http::{Http, HttpConfig};
use cordis_integrity::MlDsa65Keypair;
#[cfg(feature = "bridge-server")]
use cordis_package_wasm::bridges::WasmHttpBridge;
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, WasiHttpIncomingRequestData, WasmComponentWorld, WasmHostError, WasmLogSink, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmTrapKind, WasmWasiPolicy,
};
#[cfg(feature = "bridge-server")]
use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Barrier, Notify, oneshot, watch};
async fn spawn_barrier_parallel_server() -> (String, tokio::task::JoinHandle<()>) {
  let barrier = Arc::new(Barrier::new(2));
  spawn_tcp_server_concurrent(2, move |_, mut sock| {
    let b = Arc::clone(&barrier);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      b.wait().await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nparallel").await;
    }
  })
  .await
}
async fn spawn_holding_server(max_conns: usize) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
  spawn_holding_tcp_server(Some(max_conns), |_, mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    Some(sock)
  })
  .await
}
async fn spawn_body_counter_server(prefix: &'static str) -> (String, tokio::task::JoinHandle<()>) {
  spawn_tcp_server(1, move |_, mut sock| async move {
    let (raw, header_end) = read_http_headers(&mut sock).await;
    let head = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let mut body = raw[header_end..].to_vec();
    let mut buf = [0u8; 4096];
    let decoded_len = if head.contains("transfer-encoding: chunked") {
      while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
        let n = sock.read(&mut buf).await.expect("read chunked body");
        if n == 0 {
          break;
        }
        body.extend_from_slice(&buf[..n]);
      }
      let mut total = 0usize;
      let mut cur = body.as_slice();
      while let Some(pos) = cur.windows(2).position(|w| w == b"\r\n") {
        let sz = usize::from_str_radix(std::str::from_utf8(&cur[..pos]).expect("hex").trim(), 16).expect("hex size");
        cur = &cur[pos + 2..];
        if sz == 0 {
          break;
        }
        total += sz;
        cur = &cur[sz + 2..];
      }
      total
    } else {
      let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
      while body.len() < cl {
        let n = sock.read(&mut buf).await.expect("read body");
        if n == 0 {
          break;
        }
        body.extend_from_slice(&buf[..n]);
      }
      body.len()
    };
    let reply = format!("{prefix}:{decoded_len}");
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
    sock.write_all(resp.as_bytes()).await.expect("write resp");
  })
  .await
}
const OUTBOUND_FORWARD_IMPORTS: &[&str] = &[
  "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-drop", "fut-get", "in-resp-status", "in-resp-consume",
  "in-body-stream", "in-stream-read", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
];
const FORWARD_UPSTREAM_BODY_WAT: &str = r#"(local.set $iresp (i32.load (i32.const 2072))) (local.set $status (call $in-resp-status (local.get $iresp))) (call $in-resp-consume (local.get $iresp) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $istream (i32.load (i32.const 2052))) (call $in-stream-read (local.get $istream) (i64.const 4096) (i32.const 2048)) (local.set $chunk_ptr (i32.load (i32.const 2052))) (local.set $chunk_len (i32.load (i32.const 2056))) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (local.get $status))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $ostream (i32.load (i32.const 2052))) (call $stream-write (local.get $ostream) (local.get $chunk_ptr) (local.get $chunk_len) (i32.const 2048)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#;
fn build_wasi_http_responder_wasm(status: u16, body: &str) -> Vec<u8> {
  common::build_wasi_http_responder_wasm(status, body, &[("x-wasi-http", "native-ntex")])
}
fn build_wasi_http_minimal_wasm(label: &str, body: &str) -> Vec<u8> {
  compile_wasi_http_component(label, WasiHttpWatSpec { pages: 0, body, ..Default::default() })
}
fn build_wasi_http_header_validation_wasm() -> Vec<u8> {
  compile_wasi_http_component(
    "header-validation",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "bad\0d\0aname") (data (i32.const 1040) "connection") (data (i32.const 1056) "keep-alive") (data (i32.const 1072) "x-checks") (data (i32.const 1088) "ok") (data (i32.const 1096) "fail")"#,
      imports: &["fields-new", "fields-append", "resp-new", "outparam-set"],
      body: r#"(local $hdrs i32) (local $resp i32) (local $r1_tag i32) (local $r1_err i32) (local $r2_tag i32) (local $r2_err i32) (local.set $hdrs (call $fields-new)) (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 9) (i32.const 1088) (i32.const 2) (i32.const 2048)) (local.set $r1_tag (i32.load8_u (i32.const 2048))) (local.set $r1_err (i32.load8_u (i32.const 2049))) (call $fields-append (local.get $hdrs) (i32.const 1040) (i32.const 10) (i32.const 1056) (i32.const 10) (i32.const 2048)) (local.set $r2_tag (i32.load8_u (i32.const 2048))) (local.set $r2_err (i32.load8_u (i32.const 2049))) (if (i32.and (i32.and (i32.eq (local.get $r1_tag) (i32.const 1)) (i32.eq (local.get $r1_err) (i32.const 0))) (i32.and (i32.eq (local.get $r2_tag) (i32.const 1)) (i32.eq (local.get $r2_err) (i32.const 1)))) (then (call $fields-append (local.get $hdrs) (i32.const 1072) (i32.const 8) (i32.const 1088) (i32.const 2) (i32.const 2048))) (else (call $fields-append (local.get $hdrs) (i32.const 1072) (i32.const 8) (i32.const 1096) (i32.const 4) (i32.const 2048)))) (local.set $resp (call $resp-new (local.get $hdrs))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  )
}
fn build_wasi_http_outbound_client_wasm(authority: &str, path: &str) -> Vec<u8> {
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}")"#);
  let body = format!(
    r#"(local $hdrs i32) (local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $hdrs (call $fields-new)) (local.set $oreq (call $out-req-new (local.get $hdrs))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {}))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
    authority.len(),
    path.len()
  );
  compile_wasi_http_component(
    "outbound-client",
    WasiHttpWatSpec { pages: 2, bump_start: 8192, outgoing_handler: true, data: &data, imports: OUTBOUND_FORWARD_IMPORTS, body: &body, ..Default::default() },
  )
}
fn build_unknown_world_component_wasm() -> Vec<u8> {
  wat::parse_str(
r#"(component (core module $m (func (export "noop"))) (core instance $i (instantiate $m)) (func $f (canon lift (core func $i "noop"))) (instance $unknown (export "noop" (func $f))) (export "acme:unknown/world@0.1.0" (instance $unknown)) )"#,
  )
  .expect("parse unknown world WAT")
}
fn build_wasi_http_table_exhaust_wasm(count: u32) -> Vec<u8> {
  let body = format!("(local $i i32) (loop $alloc (drop (call $fields-new)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $alloc (i32.lt_u (local.get $i) (i32.const {count}))))");
  compile_wasi_http_component("table-exhaust", WasiHttpWatSpec { pages: 0, imports: &["fields-new"], body: &body, ..Default::default() })
}
fn build_wasi_http_drop_body_without_finish_wasm() -> Vec<u8> {
  compile_wasi_http_component(
    "drop-body-without-finish",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "partial")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "outparam-set", "stream-write", "stream-drop", "body-drop"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 7) (i32.const 2048)) (call $stream-drop (local.get $stream)) (call $body-drop (local.get $body)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  )
}
#[cfg(feature = "bridge-server")]
fn build_wasi_http_host_and_scheme_check_wasm() -> Vec<u8> {
  compile_wasi_http_component(
    "host-and-scheme-check",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "host") (data (i32.const 1040) "evil.internal") (data (i32.const 1064) "x-host-blocked") (data (i32.const 1088) "yes") (data (i32.const 1096) "no") (data (i32.const 1104) "x-scheme") (data (i32.const 1120) "http") (data (i32.const 1128) "https") (data (i32.const 1136) "other")"#,
      imports: &["fields-new", "fields-append", "resp-new", "outparam-set", "req-scheme"],
      body: r#"(local $hdrs i32) (local $resp i32) (local $tag i32) (local $err i32) (local $has_scheme i32) (local $scheme_tag i32) (local.set $hdrs (call $fields-new)) (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 4) (i32.const 1040) (i32.const 13) (i32.const 2048)) (local.set $tag (i32.load8_u (i32.const 2048))) (local.set $err (i32.load8_u (i32.const 2049))) (if (i32.and (i32.eq (local.get $tag) (i32.const 1)) (i32.eq (local.get $err) (i32.const 1))) (then (call $fields-append (local.get $hdrs) (i32.const 1064) (i32.const 14) (i32.const 1088) (i32.const 3) (i32.const 2048))) (else (call $fields-append (local.get $hdrs) (i32.const 1064) (i32.const 14) (i32.const 1096) (i32.const 2) (i32.const 2048)))) (call $req-scheme (local.get $req) (i32.const 2048)) (local.set $has_scheme (i32.load8_u (i32.const 2048))) (local.set $scheme_tag (i32.load8_u (i32.const 2052))) (if (i32.and (i32.eq (local.get $has_scheme) (i32.const 1)) (i32.eq (local.get $scheme_tag) (i32.const 0))) (then (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1120) (i32.const 4) (i32.const 2048))) (else (if (i32.and (i32.eq (local.get $has_scheme) (i32.const 1)) (i32.eq (local.get $scheme_tag) (i32.const 1))) (then (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1128) (i32.const 5) (i32.const 2048))) (else (call $fields-append (local.get $hdrs) (i32.const 1104) (i32.const 8) (i32.const 1136) (i32.const 5) (i32.const 2048)))))) (local.set $resp (call $resp-new (local.get $hdrs))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  )
}
fn build_wasi_http_streaming_post_wasm(authority: &str, path: &str, post_body: &str) -> Vec<u8> {
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}") (data (i32.const 1536) "{post_body}")"#);
  let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  imports.extend(["out-req-set-method", "out-req-body"]);
  let body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {}))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (local.set $req_body (i32.load (i32.const 2052))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056))) (call $body-write (local.get $req_body) (i32.const 2048)) (local.set $req_stream (i32.load (i32.const 2052))) (call $stream-write (local.get $req_stream) (i32.const 1536) (i32.const {}) (i32.const 2048)) (call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
    authority.len(),
    path.len(),
    post_body.len()
  );
  compile_wasi_http_component("streaming-post", WasiHttpWatSpec { pages: 2, bump_start: 8192, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() })
}
async fn read_request_line(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
  let mut line = Vec::with_capacity(64);
  let mut tmp = [0u8; 256];
  while let Ok(n) = sock.read(&mut tmp).await {
    if n == 0 {
      break;
    }
    line.extend_from_slice(&tmp[..n]);
    if let Some(pos) = line.windows(2).position(|w| w == b"\r\n") {
      line.truncate(pos);
      break;
    }
    if line.len() >= 1024 {
      break;
    }
  }
  line
}
#[cfg(feature = "bridge-server")]
fn build_wasi_http_cancel_safe_poll_wasm(authority: &str, slow_path: &str, release_path: &str) -> Vec<u8> {
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{slow_path}") (data (i32.const 1536) "{release_path}")"#);
  let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  imports.extend(["clock-sub", "poll-list"]);
  let body = format!(
    r#"(local $oreq i32) (local $fut i32) (local $hpoll i32) (local $tpoll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {slow_len}))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $hpoll (call $fut-sub (local.get $fut))) (local.set $tpoll (call $clock-sub (i64.const 1))) (i32.store (i32.const 3000) (local.get $hpoll)) (i32.store (i32.const 3004) (local.get $tpoll)) (call $poll-list (i32.const 3000) (i32.const 2) (i32.const 2048)) (call $poll-drop (local.get $tpoll)) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1536) (i32.const {rel_len}))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $poll-block (local.get $hpoll)) (call $poll-drop (local.get $hpoll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 1)) (then (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 500))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
    auth_len = authority.len(),
    slow_len = slow_path.len(),
    rel_len = release_path.len(),
  );
  compile_wasi_http_component(
    "cancel-safe-poll",
    WasiHttpWatSpec { pages: 2, bump_start: 8192, outgoing_handler: true, mono_clock: true, data: &data, imports: &imports, body: &body, ..Default::default() },
  )
}
fn build_cordis_outbound_leak_wasm(authority: &str, path: &str, leak_in_apply: bool) -> Vec<u8> {
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}") (data (i32.const 1400) "started") (data (i32.const 1416) "handle-failed")"#);
  let defs = format!(
    r#"(func $start-outbound (result i32) (local $req i32) (local.set $req (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $req) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $req) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $req) (i32.const 1) (i32.const 1280) (i32.const {}))) (call $oh-handle (local.get $req) (i32.const 0) (i32.const 0) (i32.const 2048)) (i32.load8_u (i32.const 2048)))"#,
    authority.len(),
    path.len()
  );
  let apply_prefix = if leak_in_apply { "(drop (call $start-outbound))" } else { "" };
  let body = format!(
    r#"(func (export "apply") (param i32 i32) (result i32) {apply_prefix} {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (if (i32.eqz (call $start-outbound)) (then (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1400)) (i32.store (i32.const 264) (i32.const 7))) (else (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const 1416)) (i32.store (i32.const 264) (i32.const 13)))) (i32.const 256)) (func (export "dispose"))"#
  );
  compile_wasi_http_component(
    "cordis outbound leak",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      cordis_guest: true,
      data: &data,
      imports: &["fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle"],
      defs: &defs,
      body: &body,
      ..Default::default()
    },
  )
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_world_detection_and_strict_mldsa65_trust_verification() {
  let (bytes, strict_loader) = (build_wasi_http_responder_wasm(200, "signed-ok"), WasmPluginLoader::with_defaults().expect("default strict loader"));
  let err = compile_bytes(&strict_loader, "unsigned-http", bytes.clone(), CompileOptions::default()).await.err().expect("unsigned compile should fail");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }), "expected UnsignedPluginRejected, got {err:?}");
  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let (env, trusted) = (sign_bytes(&kp, &bytes, Some("signed-http")), trusted_loader(&kp));
  let compiled = compile_bytes(&trusted, "signed-http", bytes, opts_envelope(env)).await.expect("compile signed wasi-http component");
  assert_eq!(compiled.world(), WasmComponentWorld::WasiHttpProxy);
  let (ctx, observer) = (Context::new(), WasmPluginObserver::new());
  let comp = trusted.into_component(compiled, ComponentOptions::new().with_observer(observer.clone())).expect("into_component");
  let fiber = ctx.use_component(comp).expect("mount wasi-http component");
  fiber.await_active().await.expect("await active");
  let handle = observer.latest_handle().expect("plugin handle");
  assert_eq!(handle.world(), WasmComponentWorld::WasiHttpProxy);
  let resp = handle
    .handle_wasi_http_request(WasiHttpIncomingRequestData { headers: vec![("accept".to_owned(), b"text/plain".to_vec())], ..wasi_get_request("example.test", "/hello") })
    .await
    .expect("handle wasi-http request");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"signed-ok");
  assert!(resp.headers.iter().any(|(k, v)| k == "x-wasi-http" && v == b"native-ntex"));
  fiber.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_unknown_world_rejected_and_malformed_headers_and_dropped_outparam_do_not_panic() {
  let (loader, ctx) = (default_loader(), Context::new());
  let abi_err = compile_bytes(&loader, "unknown-world", build_unknown_world_component_wasm(), CompileOptions::default()).await.err().expect("unknown world should fail");
  assert!(abi_err.to_string().contains("ABI mismatch"), "expected ABI mismatch error, got: {abi_err}");
  let (fiber_drop, h_drop) = mount_loaded(&ctx, &loader, "dropped-outparam", build_wasi_http_minimal_wasm("dropped-outparam", "")).await.expect("mount dropped-outparam");
  let drop_err = h_drop.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(drop_err.to_string().contains("http-response-incomplete") || drop_err.to_string().contains("HttpResponseIncomplete"), "expected incomplete response error, got: {drop_err}");
  fiber_drop.dispose().await.expect("dispose");
  let (fiber_hdr, h_hdr) = mount_loaded(&ctx, &loader, "hdr-validate", build_wasi_http_header_validation_wasm()).await.expect("mount hdr-validate");
  let hdr_resp = h_hdr.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("header validation component should succeed");
  assert_eq!(hdr_resp.status, 200);
  assert!(hdr_resp.headers.iter().any(|(k, v)| k == "x-checks" && v == b"ok"), "expected x-checks: ok, got {:?}", hdr_resp.headers);
  fiber_hdr.dispose().await.expect("dispose");
  let small_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 8, ..Default::default() });
  let (fiber_big, h_big) = mount_loaded(&ctx, &small_loader, "oversized-body", build_wasi_http_responder_wasm(200, "this-body-exceeds-eight-bytes")).await.expect("mount oversized-body");
  let big_err = h_big.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(big_err.to_string().contains("blocking-write-and-flush") && big_err.to_string().contains("8"), "expected blocking-write-and-flush max_payload_bytes trap, got: {big_err}");
  fiber_big.dispose().await.expect("dispose oversized-body");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_fuel_budget_enforced_identically_to_cordis_plugin() {
  let (loader, ctx) = (permissive_loader(WasmResourceLimits { initial_fuel: Some(50_000), ..Default::default() }), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "spin-http", build_wasi_http_minimal_wasm("spin", "(loop $spin (br $spin))")).await.expect("mount spin");
  let err = handle.handle_wasi_http_request(wasi_get_request("localhost", "/spin")).await.unwrap_err();
  assert!(matches!(err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap, got: {err:?}");
  fiber.dispose().await.expect("dispose");
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_serves_through_cordis_server_ntex_and_enforces_outbound_allowlist_and_loopback() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let (bridge, loader) = (WasmHttpBridge::new(server.clone()), default_loader());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "wasi-responder", build_wasi_http_responder_wasm(201, "hello-from-wasi-http-ntex")).await.expect("mount responder");
  let _route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi/hello", handle, 1024 * 1024).expect("mount wasi-http route");
  let resp = server.inject(Request::new("GET", "/wasi/hello?x=1", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp.status, 201);
  assert_eq!(resp.headers.get_first("x-wasi-http"), Some("native-ntex"));
  assert_eq!(resp.headers.get_first("content-type"), Some("text/plain"));
  assert_eq!(resp.into_text().await.expect("body text"), "hello-from-wasi-http-ntex");
  let (fiber_bad, h_bad) = mount_loaded(&ctx, &loader, "wasi-bad", build_wasi_http_minimal_wasm("dropped-outparam", "")).await.expect("mount bad");
  let _bad_route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi/bad", h_bad, 1024 * 1024).expect("mount bad route");
  let bad_resp = server.inject(Request::new("GET", "/wasi/bad", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(bad_resp.status, 502);
  let (upstream_authority, upstream_task) = spawn_static_http_server(1, b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nupstream-pong").await;
  let client_wasm = build_wasi_http_outbound_client_wasm(&upstream_authority, "/ping");
  let (fiber_deny, h_deny) = mount_loaded(&ctx, &loader, "outbound-deny", client_wasm.clone()).await.expect("mount deny");
  let deny_err = h_deny.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(deny_err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied for blocked host, got: {deny_err}");
  let loader_no_loopback = default_loader().with_allowed_outbound_hosts([format!("http://{upstream_authority}")]).expect("allow host");
  let (fiber_nolb, h_nolb) = mount_loaded(&ctx, &loader_no_loopback, "outbound-nolb", client_wasm.clone()).await.expect("mount nolb");
  let nolb_err = h_nolb.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(nolb_err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied when loopback is blocked, got: {nolb_err}");
  let loader_allow = outbound_loader(WasmResourceLimits::default(), [format!("http://{upstream_authority}")]);
  let (fiber_ok, h_ok) = mount_loaded(&ctx, &loader_allow, "outbound-ok", client_wasm).await.expect("mount ok");
  let ok_resp = h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("allowed outbound loopback request should succeed");
  assert_eq!((ok_resp.status, ok_resp.body.as_slice()), (200, b"upstream-pong".as_slice()));
  let _ = upstream_task.await;
  for f in [fiber_ok, fiber_nolb, fiber_deny, fiber_bad, fiber] {
    f.dispose().await.expect("dispose");
  }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_resource_table_cap_prevents_handle_zero_aliasing_and_drop_without_finish_fails() {
  let (loader, ctx) = (permissive_loader(WasmResourceLimits { max_wasi_resources: 8, ..Default::default() }), Context::new());
  let (fiber_tbl, h_tbl) = mount_loaded(&ctx, &loader, "table-cap", build_wasi_http_table_exhaust_wasm(16)).await.expect("mount table-cap");
  let tbl_err = h_tbl.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(matches!(tbl_err.trap_kind(), Some(WasmTrapKind::Other { .. })), "expected resource table trap, got: {tbl_err:?}");
  fiber_tbl.dispose().await.expect("dispose table-cap");
  let (fiber_drop, h_drop) = mount_loaded(&ctx, &loader, "drop-body", build_wasi_http_drop_body_without_finish_wasm()).await.expect("mount drop-body");
  let drop_err = h_drop.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(drop_err.to_string().contains("dropped before finish") || drop_err.to_string().contains("http-response-incomplete"), "expected incomplete body error, got: {drop_err}");
  fiber_drop.dispose().await.expect("dispose drop-body");
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_blocks_host_override_spoofed_forwarded_proto_host_creds_and_redirects() {
  let ctx = Context::new();
  let _host_http = Http::register(&ctx, HttpConfig::default().bearer_auth("TOP_SECRET_HOST_TOKEN").header("cookie", "session=host_only_secret")).expect("register host http");
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let (fiber_sec, h_sec) = mount_loaded(&ctx, &default_loader(), "sec-checks", build_wasi_http_host_and_scheme_check_wasm()).await.expect("mount sec-checks");
  let untrusted_bridge = WasmHttpBridge::new(server.clone());
  let _r1 = untrusted_bridge.mount_wasi_http_route(&ctx, "GET", "/untrusted", h_sec.clone(), 64 * 1024).expect("mount untrusted");
  let trusted_bridge = WasmHttpBridge::new(server.clone()).with_trust_forwarded_proto(true);
  let _r2 = trusted_bridge.mount_wasi_http_route(&ctx, "GET", "/trusted", h_sec, 64 * 1024).expect("mount trusted");
  let mut spoof_hdrs = Headers::new();
  spoof_hdrs.set("x-forwarded-proto", "https");
  let r_untrusted = server.inject(Request::new("GET", "/untrusted", spoof_hdrs.clone(), None, BodyLimit::default())).await;
  assert_eq!((r_untrusted.status, r_untrusted.headers.get_first("x-host-blocked"), r_untrusted.headers.get_first("x-scheme")), (200, Some("yes"), Some("http")));
  let r_trusted = server.inject(Request::new("GET", "/trusted", spoof_hdrs, None, BodyLimit::default())).await;
  assert_eq!((r_trusted.status, r_trusted.headers.get_first("x-scheme")), (200, Some("https")));
  let mut bogus_hdrs = Headers::new();
  bogus_hdrs.set("x-forwarded-proto", "javascript");
  let r_bogus = server.inject(Request::new("GET", "/trusted", bogus_hdrs, None, BodyLimit::default())).await;
  assert_eq!(r_bogus.headers.get_first("x-scheme"), Some("http"), "invalid X-Forwarded-Proto must fall back to http");
  let captured_req = Arc::new(Mutex::new(String::new()));
  let captured_clone = Arc::clone(&captured_req);
  let (auth, upstream_task) = spawn_tcp_server(2, move |_, mut sock| {
    let captured_clone = Arc::clone(&captured_clone);
    async move {
      let mut buf = [0u8; 2048];
      let n = sock.read(&mut buf).await.unwrap_or(0);
      let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
      if raw.starts_with("GET /redirect ") {
        let _ = sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
      } else {
        *captured_clone.lock().expect("lock") = raw;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      }
    }
  })
  .await;
  let out_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{auth}")]).with_block_private_ips(true);
  let (fiber_cred, h_cred) = mount_loaded(&ctx, &out_loader, "cred-iso", build_wasi_http_outbound_client_wasm(&auth, "/check-creds")).await.expect("mount cred-iso");
  let cred_resp = h_cred.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("outbound cred check");
  assert_eq!(cred_resp.status, 200);
  let seen_raw = captured_req.lock().expect("lock").to_ascii_lowercase();
  assert!(!seen_raw.contains("top_secret_host_token"), "WASI outbound HTTP leaked host Authorization token: {seen_raw}");
  assert!(!seen_raw.contains("host_only_secret"), "WASI outbound HTTP leaked host Cookie: {seen_raw}");
  let (fiber_redir, h_redir) = mount_loaded(&ctx, &out_loader, "redir-ssrf", build_wasi_http_outbound_client_wasm(&auth, "/redirect")).await.expect("mount redir");
  let redir_err = h_redir.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(redir_err.to_string().contains("HttpRequestDenied") || redir_err.to_string().contains("LoopDetected"), "expected redirect SSRF denial, got: {redir_err}");
  let _ = upstream_task.await;
  for f in [fiber_redir, fiber_cred, fiber_sec] {
    f.dispose().await.expect("dispose");
  }
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_response_size_cap_streaming_wakeup_cancel_safe_poll_and_concurrent_dispatch() {
  let ctx = Context::new();
  let (big_auth, big_task) = spawn_tcp_server(1, |_, mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let payload = vec![b'A'; 4096];
    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    let _ = sock.write_all(hdr.as_bytes()).await;
    let _ = sock.write_all(&payload).await;
  })
  .await;
  let cap_loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }, [format!("http://{big_auth}")]);
  let (fiber_cap, h_cap) = mount_loaded(&ctx, &cap_loader, "resp-cap", build_wasi_http_outbound_client_wasm(&big_auth, "/big")).await.expect("mount resp-cap");
  let cap_err = h_cap.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(cap_err.to_string().contains("HttpResponseBodySize"), "expected HttpResponseBodySize error, got: {cap_err}");
  let _ = big_task.await;
  fiber_cap.dispose().await.expect("dispose cap");
  let (post_auth, post_task) = spawn_tcp_server(1, |_, mut sock| async move {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    while let Ok(n) = sock.read(&mut tmp).await {
      if n == 0 {
        break;
      }
      buf.extend_from_slice(&tmp[..n]);
      if String::from_utf8_lossy(&buf).contains("streamed-post-ok") {
        break;
      }
    }
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npost-ok").await;
  })
  .await;
  let post_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{post_auth}")]);
  let (fiber_post, h_post) = mount_loaded(&ctx, &post_loader, "stream-post", build_wasi_http_streaming_post_wasm(&post_auth, "/upload", "streamed-post-ok")).await.expect("mount stream-post");
  let post_resp = tokio::time::timeout(Duration::from_secs(3), h_post.handle_wasi_http_request(wasi_get_request("localhost", "/")))
    .await
    .expect("streaming POST must complete without 10s wakeup stall")
    .expect("streaming POST response");
  assert_eq!((post_resp.status, post_resp.body.as_slice()), (200, b"post-ok".as_slice()));
  let _ = post_task.await;
  fiber_post.dispose().await.expect("dispose post");
  let cs_release = Arc::new(Notify::new());
  let cs_rel_s = Arc::clone(&cs_release);
  let (cs_auth, cs_task) = spawn_tcp_server_concurrent(2, move |_, mut sock| {
    let rel = Arc::clone(&cs_rel_s);
    async move {
      let line = read_request_line(&mut sock).await;
      if line.starts_with(b"GET /slow ") {
        tokio::time::timeout(Duration::from_secs(3), rel.notified()).await.expect("release cancel-safe upstream");
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ncancel-safe").await;
      } else if line.starts_with(b"GET /release ") {
        rel.notify_one();
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
      } else {
        panic!("unexpected cancel-safe request line: {}", String::from_utf8_lossy(&line));
      }
    }
  })
  .await;
  let cs_loader = outbound_loader(WasmResourceLimits { wasi_allow_monotonic_clock: true, ..Default::default() }, [format!("http://{cs_auth}")])
    .with_wasi_policy(WasmWasiPolicy::bounded_logger().with_monotonic_clock(true));
  let (fiber_cs, cs_handle) = mount_loaded(&ctx, &cs_loader, "cancel-safe", build_wasi_http_cancel_safe_poll_wasm(&cs_auth, "/slow", "/release")).await.expect("mount cs");
  let cs_req = tokio::spawn(async move { cs_handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
  let cs_resp = tokio::time::timeout(Duration::from_secs(3), cs_req).await.expect("cancel-safe poll must not hang").expect("join").expect("cancel-safe response");
  assert_eq!((cs_resp.status, cs_resp.body.as_slice()), (200, b"cancel-safe".as_slice()));
  let _ = cs_task.await;
  fiber_cs.dispose().await.expect("dispose cs");
  let (conc_auth, conc_task) = spawn_barrier_parallel_server().await;
  let conc_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{conc_auth}")]);
  let (fiber_conc, h_conc) = mount_loaded(&ctx, &conc_loader, "conc-proxy", build_wasi_http_outbound_client_wasm(&conc_auth, "/par")).await.expect("mount conc");
  let (r1, r2) = tokio::time::timeout(Duration::from_secs(3), async {
    tokio::join!(h_conc.handle_wasi_http_request(wasi_get_request("localhost", "/")), h_conc.handle_wasi_http_request(wasi_get_request("localhost", "/")))
  })
  .await
  .expect("concurrent WASI HTTP requests must not serialize or deadlock");
  assert_eq!((r1.expect("r1").body.as_slice(), r2.expect("r2").body.as_slice()), (b"parallel".as_slice(), b"parallel".as_slice()));
  let _ = conc_task.await;
  fiber_conc.dispose().await.expect("dispose conc");
}
#[tokio::test]
async fn wasi_http_proxy_reuse_preserves_cached_wasi_stdout_and_preopened_dir() {
  let extra_imports = format!("{}{}", super::common_wat::WAT_HTTP_CLI_STDOUT, common::wasi_fs_imports_wat(false));
  let wasm = compile_wasi_http_component(
    "cached wasi handles proxy",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      data: r#"(data (i32.const 1024) "req-ok\n") (data (i32.const 1040) "hello.txt")"#,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      extra_imports: &extra_imports,
      extra_aliases: r#"(alias export $cli-stdout "get-stdout" (func $get-stdout)) (alias export $fp "get-directories" (func $get-dirs)) (alias export $ft "[method]descriptor.open-at" (func $open-at)) (alias export $ft "[method]descriptor.read" (func $read-desc))"#,
      extra_lowers: r#"(core func $c-get-stdout (canon lower (func $get-stdout))) (core func $c-get-dirs (canon lower (func $get-dirs) (memory $memory) (realloc $realloc))) (core func $c-open-at (canon lower (func $open-at) (memory $memory) (realloc $realloc))) (core func $c-read (canon lower (func $read-desc) (memory $memory) (realloc $realloc))) (core func $c-desc-drop (canon resource.drop $d))"#,
      extra_core_imports: r#"(import "env" "get-stdout" (func $get-stdout (result i32))) (import "env" "get-dirs" (func $get-dirs (param i32))) (import "env" "open-at" (func $open-at (param i32 i32 i32 i32 i32 i32 i32))) (import "env" "read" (func $read (param i32 i64 i64 i32))) (import "env" "desc-drop" (func $desc-drop (param i32)))"#,
      extra_env_exports: r#"(export "get-stdout" (func $c-get-stdout)) (export "get-dirs" (func $c-get-dirs)) (export "open-at" (func $c-open-at)) (export "read" (func $c-read)) (export "desc-drop" (func $c-desc-drop))"#,
      defs: "(global $cached-stdout (mut i32) (i32.const -1)) (global $cached-dir (mut i32) (i32.const -1))",
      body: r#"(local $fd i32) (local $hdrs i32) (local $resp i32) (local $body i32) (local $stream i32) (local $status i32) (local $ptr i32) (local $len i32) (if (i32.eq (global.get $cached-stdout) (i32.const -1)) (then (global.set $cached-stdout (call $get-stdout)))) (if (i32.eq (global.get $cached-dir) (i32.const -1)) (then (call $get-dirs (i32.const 512)) (if (i32.gt_u (i32.load (i32.const 516)) (i32.const 0)) (then (global.set $cached-dir (i32.load (i32.load (i32.const 512)))))))) (local.set $status (i32.const 200)) (call $stream-write (global.get $cached-stdout) (i32.const 1024) (i32.const 7) (i32.const 2048)) (if (i32.load8_u (i32.const 2048)) (then (local.set $status (i32.const 501)))) (call $open-at (global.get $cached-dir) (i32.const 1) (i32.const 1040) (i32.const 9) (i32.const 0) (i32.const 1) (i32.const 2080)) (if (i32.load8_u (i32.const 2080)) (then (local.set $status (i32.const 502))) (else (local.set $fd (i32.load (i32.const 2084))) (call $read (local.get $fd) (i64.const 64) (i64.const 0) (i32.const 2112)) (call $desc-drop (local.get $fd)) (if (i32.load8_u (i32.const 2112)) (then (local.set $status (i32.const 503))) (else (local.set $ptr (i32.load (i32.const 2116))) (local.set $len (i32.load (i32.const 2120))))))) (local.set $hdrs (call $fields-new)) (local.set $resp (call $resp-new (local.get $hdrs))) (drop (call $resp-set-status (local.get $resp) (local.get $status))) (call $resp-body (local.get $resp) (i32.const 2200)) (local.set $body (i32.load (i32.const 2204))) (call $body-write (local.get $body) (i32.const 2200)) (local.set $stream (i32.load (i32.const 2204))) (if (i32.gt_u (local.get $len) (i32.const 0)) (then (call $stream-write (local.get $stream) (local.get $ptr) (local.get $len) (i32.const 2200)))) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2200)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let tmp = TempDir::new("wasi-http-reuse-handles");
  std::fs::write(tmp.path().join("hello.txt"), b"from-preopen").expect("write hello.txt");
  let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
  let lines_clone = Arc::clone(&stdout_lines);
  let log_sink: WasmLogSink = Arc::new(move |_plugin, _level, msg| lines_clone.lock().unwrap().push(msg.to_owned()));
  let wasi = WasmWasiPolicy::bounded_logger().with_read_only_dir(tmp.path().to_string_lossy().into_owned(), "/data");
  let loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), wasi_allow_stdout: true, ..Default::default() }).with_wasi_policy(wasi).with_log_sink(log_sink);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "cached-wasi-handles", wasm).await.expect("mount proxy");
  for i in 0..3 {
    let resp = handle
      .handle_wasi_http_request(wasi_get_request("localhost", &format!("/req-{i}")))
      .await
      .expect("sequential reused WasiHttpProxy call must preserve cached WASI stdout and preopen dir handles");
    assert_eq!((resp.status, resp.body.as_slice()), (200, b"from-preopen".as_slice()), "call {i}");
  }
  assert_eq!(*stdout_lines.lock().unwrap(), vec!["req-ok", "req-ok", "req-ok"]);
  fiber.dispose().await.expect("dispose proxy");
}
#[tokio::test]
async fn cordis_plugin_checkin_cleans_up_leaked_wasi_http_outbound_permit() {
  let (authority, rel_tx, server_task) = spawn_holding_server(2).await;
  let wasm = build_cordis_outbound_leak_wasm(&authority, "/stall", false);
  let loader = outbound_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_open_http_streams: 1, ..Default::default() }, [format!("http://{authority}")]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "cordis-outbound-leak", wasm).await.expect("mount plugin");
  assert_eq!(handle.call_service_bytes("s", "leak", b"").await.expect("first outbound call must succeed"), b"started");
  assert_eq!(handle.call_service_bytes("s", "leak", b"").await.expect("second outbound call must succeed after check-in permit cleanup"), b"started");
  let _ = rel_tx.send(true);
  fiber.dispose().await.expect("dispose plugin");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test]
async fn wasi_http_streaming_request_body_overflow_aborts_upstream() {
  let complete_request_received = Arc::new(AtomicBool::new(false));
  let (closed_tx, closed_rx) = oneshot::channel::<()>();
  let (closed_tx, complete_c) = (Arc::new(Mutex::new(Some(closed_tx))), Arc::clone(&complete_request_received));
  let (authority, server_task) = spawn_tcp_server(1, move |_, mut sock| {
    let (complete_c, closed_tx) = (Arc::clone(&complete_c), Arc::clone(&closed_tx));
    async move {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 512];
      loop {
        match sock.read(&mut tmp).await {
          Ok(0) | Err(_) => break,
          Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
              complete_c.store(true, Ordering::SeqCst);
              let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\nTRUNCATED_ACCEPTED").await;
              break;
            }
          }
        }
      }
      if let Some(tx) = closed_tx.lock().expect("lock").take() {
        let _ = tx.send(());
      }
    }
  })
  .await;
  let data = format!(
    r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/upload") (data (i32.const 1536) "0123456789abcdef") (data (i32.const 1600) "ghijklmnopqrstuv") (data (i32.const 1700) "aborted-ok") (data (i32.const 1720) "unexpected-ok")"#
  );
  let body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $finish_is_err i32) (local $fut_is_err i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (local.set $req_body (i32.load (i32.const 2052))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (call $body-write (local.get $req_body) (i32.const 2048)) (local.set $req_stream (i32.load (i32.const 2052))) (call $stream-write (local.get $req_stream) (i32.const 1536) (i32.const 16) (i32.const 2048)) (call $stream-write (local.get $req_stream) (i32.const 1600) (i32.const 16) (i32.const 2048)) (call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $finish_is_err (i32.load8_u (i32.const 2048))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (local.set $fut_is_err (i32.load8_u (i32.const 2064))) (local.set $resp (call $resp-new (call $fields-new))) (if (i32.and (i32.ne (local.get $finish_is_err) (i32.const 0)) (i32.ne (local.get $fut_is_err) (i32.const 0))) (then (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $ostream (i32.load (i32.const 2052))) (call $stream-write (local.get $ostream) (i32.const 1700) (i32.const 10) (i32.const 2048))) (else (drop (call $resp-set-status (local.get $resp) (i32.const 500))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $ostream (i32.load (i32.const 2052))) (call $stream-write (local.get $ostream) (i32.const 1720) (i32.const 13) (i32.const 2048)))) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
    authority.len()
  );
  let wasm = compile_wasi_http_component(
    "streaming overflow",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-method", "out-req-body", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-drop",
        "fut-get", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
      ],
      body: &body,
      ..Default::default()
    },
  );
  let (loader, ctx) = (outbound_loader(WasmResourceLimits { max_payload_bytes: 24, ..Default::default() }, [format!("http://{authority}")]), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "wasi-http-stream-overflow", wasm).await.expect("mount");
  let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/trigger")).await.expect("invoke guest");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"aborted-ok".as_slice()));
  tokio::time::timeout(Duration::from_secs(2), closed_rx).await.expect("upstream connection must close on streaming body overflow").expect("closed signal");
  assert!(!complete_request_received.load(Ordering::SeqCst), "overflowing streaming request body must abort instead of transmitting a truncated complete request");
  fiber.dispose().await.expect("dispose");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test]
async fn wasi_http_asterisk_path_rejected_for_host_and_host_port() {
  let server_hit = Arc::new(AtomicBool::new(false));
  let hit_c = Arc::clone(&server_hit);
  let (host_port, server_task) = spawn_tcp_server(1, move |_, _| {
    let hit_c = Arc::clone(&hit_c);
    async move {
      hit_c.store(true, Ordering::SeqCst);
    }
  })
  .await;
  let run_asterisk_case = |authority: String, allowed_host: String| async move {
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "*")"#);
    let body = format!(
      r#"(local $oreq i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 6) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 1))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (call $outparam-set (local.get $out) (i32.const 1) (i32.const 38) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      authority.len()
    );
    let wasm = compile_wasi_http_component(
      "asterisk path",
      WasiHttpWatSpec {
        pages: 2,
        bump_start: 8192,
        outgoing_handler: true,
        data: &data,
        imports: &["fields-new", "out-req-new", "out-req-set-method", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "outparam-set"],
        body: &body,
        ..Default::default()
      },
    );
    let (loader, ctx) = (outbound_loader(WasmResourceLimits::default(), [allowed_host]), Context::new());
    let (fiber, handle) = mount_loaded(&ctx, &loader, "wasi-http-asterisk", wasm).await.expect("mount");
    let err = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err().to_string();
    fiber.dispose().await.expect("dispose");
    err
  };
  let err_host = run_asterisk_case("example.com".into(), "http://example.com".into()).await;
  assert!(err_host.contains("HttpRequestUriInvalid"), "expected HttpRequestUriInvalid for host with '*', got: {err_host}");
  let err_host_port = run_asterisk_case(host_port.clone(), format!("http://{host_port}")).await;
  assert!(err_host_port.contains("HttpRequestUriInvalid"), "expected HttpRequestUriInvalid for host:port with '*', got: {err_host_port}");
  assert!(!server_hit.load(Ordering::SeqCst), "asterisk-form request must be rejected before contacting upstream");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test]
async fn wasi_http_sequential_outbound_requests_exceeding_stream_limit_succeed() {
  const TOTAL_REQUESTS: u32 = 6;
  let served = Arc::new(AtomicUsize::new(0));
  let served_srv = Arc::clone(&served);
  let (authority, server_task) = spawn_tcp_server(TOTAL_REQUESTS as usize, move |_, mut sock| {
    let served_srv = Arc::clone(&served_srv);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      served_srv.fetch_add(1, Ordering::SeqCst);
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/seq") (data (i32.const 1400) "done")"#);
  let body = format!(
    r#"(local $i i32) (local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $ibody i32) (local $istream i32) (local $resp i32) (local $obody i32) (local $ostream i32) (loop $req_loop (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 4))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2304)) (local.set $iresp (i32.load (i32.const 2328))) (call $in-resp-consume (local.get $iresp) (i32.const 2560)) (local.set $ibody (i32.load (i32.const 2564))) (call $in-body-stream (local.get $ibody) (i32.const 2600)) (local.set $istream (i32.load (i32.const 2604))) (block $eof (loop $drain (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2700)) (br_if $eof (i32.ne (i32.load8_u (i32.const 2700)) (i32.const 0))) (br $drain))) (call $in-stream-drop (local.get $istream)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $req_loop (i32.lt_u (local.get $i) (i32.const {TOTAL_REQUESTS})))) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 3000)) (local.set $obody (i32.load (i32.const 3004))) (call $body-write (local.get $obody) (i32.const 3040)) (local.set $ostream (i32.load (i32.const 3044))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $ostream) (i32.const 1400) (i32.const 4) (i32.const 3100)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))"#,
    authority.len()
  );
  let wasm = compile_wasi_http_component(
    "sequential outbound",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-drop", "fut-get", "in-resp-consume",
        "in-body-stream", "in-stream-read", "in-stream-drop", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
      ],
      body: &body,
      ..Default::default()
    },
  );
  let (loader, ctx) = (outbound_loader(WasmResourceLimits { max_open_http_streams: 2, ..Default::default() }, [format!("http://{authority}")]), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "wasi-http-seq-permits", wasm).await.expect("mount");
  let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("6 sequential outbound requests must succeed with max_open_http_streams=2");
  assert_eq!((resp.status, resp.body.as_slice(), served.load(Ordering::SeqCst)), (200, b"done".as_slice(), TOTAL_REQUESTS as usize));
  fiber.dispose().await.expect("dispose");
  let _ = server_task.await;
}
#[tokio::test]
async fn wasi_http_dropping_untaken_future_incoming_response_frees_permit_immediately() {
  let (authority, rel_tx, server_task) = spawn_holding_tcp_server(None, |_, mut sock| async move {
    let mut buf = [0u8; 512];
    let n = sock.read(&mut buf).await.unwrap_or(0);
    if buf[..n].starts_with(b"GET /fast") {
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast").await;
      None
    } else {
      Some(sock)
    }
  })
  .await;
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/stall") (data (i32.const 1300) "/fast")"#);
  let body = format!(
    r#"(local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 6))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (call $fut-drop (i32.load (i32.const 2056))) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1300) (i32.const 5))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2304)) (local.set $iresp (i32.load (i32.const 2328))) (call $in-resp-consume (local.get $iresp) (i32.const 2560)) (local.set $ibody (i32.load (i32.const 2564))) (call $in-body-stream (local.get $ibody) (i32.const 2600)) (local.set $istream (i32.load (i32.const 2604))) (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2700)) (local.set $chunk_ptr (i32.load (i32.const 2704))) (local.set $chunk_len (i32.load (i32.const 2708))) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 3000)) (local.set $obody (i32.load (i32.const 3004))) (call $body-write (local.get $obody) (i32.const 3040)) (local.set $ostream (i32.load (i32.const 3044))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $ostream) (local.get $chunk_ptr) (local.get $chunk_len) (i32.const 3100)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))"#,
    auth_len = authority.len()
  );
  let wasm = compile_wasi_http_component(
    "drop untaken future",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-drop", "fut-sub", "poll-block", "poll-drop", "fut-get", "in-resp-consume",
        "in-body-stream", "in-stream-read", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
      ],
      body: &body,
      ..Default::default()
    },
  );
  let (loader, ctx) = (outbound_loader(WasmResourceLimits { max_open_http_streams: 1, ..Default::default() }, [format!("http://{authority}")]), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "wasi-http-drop-untaken", wasm).await.expect("mount");
  let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("dropping untaken future-incoming-response must free permit immediately");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"fast".as_slice()));
  let _ = rel_tx.send(true);
  fiber.dispose().await.expect("dispose");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test]
async fn cordis_plugin_apply_outbound_request_resets_wasi_http_permits() {
  let (authority, rel_tx, server_task) = spawn_holding_server(2).await;
  let wasm = build_cordis_outbound_leak_wasm(&authority, "/init", true);
  let loader = outbound_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_open_http_streams: 1, ..Default::default() }, [format!("http://{authority}")]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "cordis-apply-outbound-leak", wasm).await.expect("mount plugin");
  assert_eq!(handle.call_service_bytes("s", "after-apply", b"").await.expect("outbound request after apply must not be starved by leaked init permit"), b"started");
  let _ = rel_tx.send(true);
  fiber.dispose().await.expect("dispose plugin");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test]
async fn wasi_http_proxy_max_concurrent_instances_validation_serialization_and_parallel_default() {
  let zero_limits = WasmResourceLimits { max_concurrent_instances: Some(0), ..Default::default() };
  assert!(zero_limits.validate().expect_err("Some(0) must fail").to_string().contains("max_concurrent_instances"));
  assert!(WasmPluginLoader::new(zero_limits).err().expect("Some(0) loader must fail").to_string().contains("max_concurrent_instances"));
  let (in_flight, max_in_flight, arrived) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (first_arrived_tx, first_arrived_rx) = oneshot::channel::<()>();
  let (release_first_tx, release_first_rx) = oneshot::channel::<()>();
  let (if_srv, mif_srv, arr_srv) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&arrived));
  let (first_arrived_tx, release_first_rx) = (Arc::new(Mutex::new(Some(first_arrived_tx))), Arc::new(Mutex::new(Some(release_first_rx))));
  let (ser_auth, ser_task) = spawn_tcp_server_concurrent(2, move |idx, mut sock| {
    let (if_c, mif_c, arr_c, fa_c, rf_c) = (Arc::clone(&if_srv), Arc::clone(&mif_srv), Arc::clone(&arr_srv), Arc::clone(&first_arrived_tx), Arc::clone(&release_first_rx));
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let cur = if_c.fetch_add(1, Ordering::SeqCst) + 1;
      mif_c.fetch_max(cur, Ordering::SeqCst);
      arr_c.fetch_add(1, Ordering::SeqCst);
      if idx == 0 {
        let tx = fa_c.lock().expect("lock").take();
        if let Some(tx) = tx {
          let _ = tx.send(());
        }
        let rx = rf_c.lock().expect("lock").take();
        if let Some(rx) = rx {
          let _ = rx.await;
        }
      }
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nserial").await;
      if_c.fetch_sub(1, Ordering::SeqCst);
    }
  })
  .await;
  let (ctx, ser_loader) = (Context::new(), outbound_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() }, [format!("http://{ser_auth}")]));
  let (fiber_ser, h_ser) = mount_loaded(&ctx, &ser_loader, "ser-proxy", build_wasi_http_outbound_client_wasm(&ser_auth, "/ser")).await.expect("mount ser");
  let h1 = h_ser.clone();
  let t1 = tokio::spawn(async move { h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
  tokio::time::timeout(Duration::from_secs(3), first_arrived_rx).await.expect("first request must arrive").expect("first arrived signal");
  let mut t2 = std::pin::pin!(h_ser.handle_wasi_http_request(wasi_get_request("localhost", "/")));
  assert!(common::poll_once(&mut t2).await.is_none(), "second request must block on max_concurrent_instances=1 permit");
  assert_eq!((arrived.load(Ordering::SeqCst), in_flight.load(Ordering::SeqCst)), (1, 1));
  let _ = release_first_tx.send(());
  let (r1, r2) = tokio::time::timeout(Duration::from_secs(3), async {
    let (r1, r2) = tokio::join!(t1, t2);
    (r1.expect("join t1").expect("r1"), r2.expect("r2"))
  })
  .await
  .expect("serialized requests must complete after release");
  assert_eq!((r1.body.as_slice(), r2.body.as_slice()), (b"serial".as_slice(), b"serial".as_slice()));
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);
  let _ = ser_task.await;
  fiber_ser.dispose().await.expect("dispose ser");
  let (par_auth, par_task) = spawn_barrier_parallel_server().await;
  let par_loader = outbound_loader(WasmResourceLimits { max_concurrent_instances: None, ..Default::default() }, [format!("http://{par_auth}")]);
  let (fiber_par, h_par) = mount_loaded(&ctx, &par_loader, "par-proxy", build_wasi_http_outbound_client_wasm(&par_auth, "/par")).await.expect("mount par");
  let (p1, p2) = tokio::time::timeout(Duration::from_secs(3), async {
    tokio::join!(h_par.handle_wasi_http_request(wasi_get_request("localhost", "/")), h_par.handle_wasi_http_request(wasi_get_request("localhost", "/")))
  })
  .await
  .expect("max_concurrent_instances=None must preserve parallel proxy dispatch");
  assert_eq!((p1.expect("p1").body.as_slice(), p2.expect("p2").body.as_slice()), (b"parallel".as_slice(), b"parallel".as_slice()));
  let _ = par_task.await;
  fiber_par.dispose().await.expect("dispose par");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_enforces_max_host_calls_and_host_call_fuel_cost() {
  let ctx = Context::new();
  let simple_wasm = compile_wasi_http_component(
    "wasi-http-call-limit",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "x-k") (data (i32.const 1040) "v")"#,
      imports: &["fields-new", "fields-append", "resp-new", "outparam-set"],
      body: r#"(local $hdrs i32) (local $resp i32) (local.set $hdrs (call $fields-new)) (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 1) (i32.const 2048)) (local.set $resp (call $resp-new (local.get $hdrs))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ok_loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(4), ..Default::default() });
  let (f_ok, h_ok) = mount_loaded(&ctx, &ok_loader, "http-calls-ok", simple_wasm.clone()).await.expect("mount ok");
  assert_eq!(h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("4 calls within limit").status, 200);
  f_ok.dispose().await.expect("dispose ok");
  let tight_loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(3), ..Default::default() });
  let (f_tight, h_tight) = mount_loaded(&ctx, &tight_loader, "http-calls-tight", simple_wasm).await.expect("mount tight");
  let limit_err = h_tight.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(limit_err.to_string().contains("host call limit exceeded"), "expected host call limit trap, got: {limit_err}");
  f_tight.dispose().await.expect("dispose tight");
  let typed_err_wasm = compile_wasi_http_component(
    "wasi-http-typed-limit",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      cordis_guest: true,
      data: r#"(data (i32.const 1024) "x-k") (data (i32.const 1040) "v") (data (i32.const 1056) "hdr-ok") (data (i32.const 1072) "req-denied") (data (i32.const 1088) "unexpected")"#,
      imports: &["fields-new", "fields-append", "out-req-new", "oh-handle"],
      body: &format!(
        r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param i32) (param i32) (result i32) (local $h i32) (local $oreq i32) (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 104)) (then (local.set $h (call $fields-new)) (call $fields-append (local.get $h) (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 1) (i32.const 2048)) (call $fields-append (local.get $h) (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 1) (i32.const 2048)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1056)) (i32.store (i32.const 264) (i32.const 6)) (return (i32.const 256))) (else (local.set $oreq (call $out-req-new (call $fields-new))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.and (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2056)) (i32.const 15))) (then (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1072)) (i32.store (i32.const 264) (i32.const 10)) (return (i32.const 256)))))) (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const 1088)) (i32.store (i32.const 264) (i32.const 10)) (i32.const 256)) (func (export "dispose"))"#
      ),
      ..Default::default()
    },
  );
  let typed_loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(2), ..Default::default() }).with_allowed_outbound_hosts(["http://example.com"]).unwrap();
  let (f_typed, h_typed) = mount_loaded(&ctx, &typed_loader, "http-typed-limit", typed_err_wasm).await.expect("mount typed");
  let fields_trap = h_typed.call_service_bytes("s", "h", b"").await.unwrap_err();
  assert!(fields_trap.to_string().contains("host call limit exceeded"), "expected host call limit trap on fields.append, got: {fields_trap}");
  assert_eq!(h_typed.call_service_bytes("s", "o", b"").await.expect("HttpRequestDenied"), b"req-denied");
  f_typed.dispose().await.expect("dispose typed");
  let fuel_loop_wasm = compile_wasi_http_component(
    "wasi-http-fuel-cost",
    WasiHttpWatSpec {
      imports: &["fields-new", "fields-drop", "resp-new", "outparam-set"],
      body: r#"(local $i i32) (local $resp i32) (loop $l (call $fields-drop (call $fields-new)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 5)))) (local.set $resp (call $resp-new (call $fields-new))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let fuel_ok_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(50_000), host_call_fuel_cost: None, ..Default::default() });
  let (f_fok, h_fok) = mount_loaded(&ctx, &fuel_ok_loader, "http-fuel-ok", fuel_loop_wasm.clone()).await.expect("mount fuel ok");
  assert_eq!(h_fok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("succeeds without host_call_fuel_cost").status, 200);
  f_fok.dispose().await.expect("dispose fuel ok");
  let fuel_cost_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(50_000), host_call_fuel_cost: Some(20_000), ..Default::default() });
  let (f_fc, h_fc) = mount_loaded(&ctx, &fuel_cost_loader, "http-fuel-cost", fuel_loop_wasm).await.expect("mount fuel cost");
  let fuel_err = h_fc.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(matches!(fuel_err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel trap from host_call_fuel_cost, got: {fuel_err:?}");
  f_fc.dispose().await.expect("dispose fuel cost");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_task_tracker_stays_bounded_across_fields_allocate_and_drop_loop() {
  let ctx = Context::new();
  let loop_wasm = compile_wasi_http_component(
    "fields-alloc-drop-loop",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "loop-ok")"#,
      imports: &["fields-new", "fields-drop", "resp-new", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"(local $i i32) (local $resp i32) (local $body i32) (local $stream i32) (loop $alloc_drop (call $fields-drop (call $fields-new)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $alloc_drop (i32.lt_u (local.get $i) (i32.const 5000)))) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 7) (i32.const 2048)) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let loader = permissive_loader(WasmResourceLimits { max_wasi_resources: 16, max_host_calls: None, ..Default::default() });
  let (fiber, handle) = mount_loaded(&ctx, &loader, "fields-loop", loop_wasm).await.expect("mount fields-loop");
  let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/loop")).await.expect("5000 alloc/drop iterations must succeed");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"loop-ok".as_slice()));
  fiber.dispose().await.expect("dispose fields-loop");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_task_tracker_reset_preserves_reused_dyn_pollable_rep() {
  let (rel_tx, rel_rx) = oneshot::channel::<()>();
  let rel_rx = Arc::new(Mutex::new(Some(rel_rx)));
  let (authority, server_task) = spawn_tcp_server(1, move |_, mut sock| {
    let rel_rx = Arc::clone(&rel_rx);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      let rx = rel_rx.lock().expect("lock").take();
      if let Some(rx) = rx {
        let _ = rx.await;
      }
      drop(sock);
    }
  })
  .await;
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/hold") (data (i32.const 1400) "setup-ok") (data (i32.const 1416) "intact")"#);
  let defs = "(global $saved_poll (mut i32) (i32.const 0))";
  let body = format!(
    r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param i32) (param i32) (result i32) (local $oreq i32) (local $fut i32) (local $p1 i32) (local $p2 i32) (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 115)) (then (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 5))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $p1 (call $fut-sub (local.get $fut))) (call $poll-drop (local.get $p1)) (local.set $p2 (call $clock-sub (i64.const 1000000000000))) (global.set $saved_poll (local.get $p2)) (drop (call $fut-sub (local.get $fut))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1400)) (i32.store (i32.const 264) (i32.const 8)) (return (i32.const 256)))) (drop (call $poll-ready (global.get $saved_poll))) (call $poll-drop (global.get $saved_poll)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1416)) (i32.store (i32.const 264) (i32.const 6)) (i32.const 256)) (func (export "dispose"))"#,
    authority.len()
  );
  let wasm = compile_wasi_http_component(
    "pollable-rep-reuse",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      mono_clock: true,
      cordis_guest: true,
      data: &data,
      imports: &["fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "clock-sub", "poll-ready", "poll-drop"],
      defs,
      body: &body,
      ..Default::default()
    },
  );
  let (loader, ctx) = (outbound_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() }, [format!("http://{authority}")]), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "pollable-reuse", wasm).await.expect("mount pollable-reuse");
  assert_eq!(handle.call_service_bytes("s", "setup", b"").await.expect("setup"), b"setup-ok");
  let verify_err = handle.call_service_bytes("s", "verify", b"").await.expect_err("transient monotonic-clock pollable must be reclaimed on checkin");
  assert!(verify_err.to_string().contains("resource not present"), "expected reclaimed pollable error, got: {verify_err}");
  let _ = rel_tx.send(());
  fiber.dispose().await.expect("dispose pollable-reuse");
  server_task.abort();
  let _ = server_task.await;
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_blocks_forbidden_header_smuggling_and_post_set_mutation_into_cordis_server() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  let (bridge, loader) = (WasmHttpBridge::new(server.clone()), default_loader());
  let clone_and_mutate_wasm = compile_wasi_http_component(
    "clone-and-post-set-mutate",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "host") (data (i32.const 1040) "connection") (data (i32.const 1056) "x-seen-incoming") (data (i32.const 1072) "yes") (data (i32.const 1088) "x-safe") (data (i32.const 1104) "ok") (data (i32.const 1120) "x-post-set") (data (i32.const 1136) "smuggled")"#,
      imports: &["req-headers", "fields-has", "fields-clone", "fields-append", "fields-drop", "resp-new", "resp-headers", "outparam-set"],
      body: r#"(local $in_h i32) (local $cloned i32) (local $resp i32) (local $out_h i32) (local.set $in_h (call $req-headers (local.get $req))) (local.set $cloned (call $fields-clone (local.get $in_h))) (if (i32.and (call $fields-has (local.get $in_h) (i32.const 1024) (i32.const 4)) (call $fields-has (local.get $in_h) (i32.const 1040) (i32.const 10))) (then (call $fields-append (local.get $cloned) (i32.const 1056) (i32.const 15) (i32.const 1072) (i32.const 3) (i32.const 2048)))) (call $fields-append (local.get $cloned) (i32.const 1088) (i32.const 6) (i32.const 1104) (i32.const 2) (i32.const 2048)) (call $fields-drop (local.get $in_h)) (local.set $resp (call $resp-new (local.get $cloned))) (local.set $out_h (call $resp-headers (local.get $resp))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $fields-append (local.get $out_h) (i32.const 1120) (i32.const 10) (i32.const 1136) (i32.const 8) (i32.const 2048)) (if (i32.or (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 1)) (i32.ne (i32.load8_u (i32.const 2049)) (i32.const 2))) (then (unreachable))) (call $fields-drop (local.get $out_h))"#,
      ..Default::default()
    },
  );
  let (f1, h1) = mount_loaded(&ctx, &loader, "hdr-smuggle-clone", clone_and_mutate_wasm).await.expect("mount clone");
  let _r1 = bridge.mount_wasi_http_route(&ctx, "GET", "/smuggle/clone", h1, 64 * 1024).expect("mount route");
  let mut req_hdrs = Headers::new();
  req_hdrs.set("host", "evil.example");
  req_hdrs.set("connection", "keep-alive");
  req_hdrs.set("transfer-encoding", "chunked");
  req_hdrs.set("upgrade", "websocket");
  req_hdrs.set("x-client", "hello");
  let resp = server.inject(Request::new("GET", "/smuggle/clone", req_hdrs, None, BodyLimit::default())).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get_first("x-seen-incoming"), Some("yes"), "guest must keep read-only access to incoming host/connection headers");
  assert_eq!(resp.headers.get_first("x-safe"), Some("ok"));
  assert_eq!(resp.headers.get_first("x-client"), Some("hello"));
  for forbidden in ["host", "connection", "transfer-encoding", "upgrade", "x-post-set"] {
    assert_eq!(resp.headers.get_first(forbidden), None, "forbidden or post-set header `{forbidden}` leaked into cordis-server response");
  }
  let direct_and_trailers_wasm = compile_wasi_http_component(
    "direct-and-trailers-smuggle",
    WasiHttpWatSpec {
      imports: &["req-headers", "resp-new", "resp-body", "body-finish", "outparam-set"],
      body: r#"(local $in_h1 i32) (local $in_h2 i32) (local $resp i32) (local $body i32) (local.set $in_h1 (call $req-headers (local.get $req))) (local.set $in_h2 (call $req-headers (local.get $req))) (local.set $resp (call $resp-new (local.get $in_h1))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-finish (local.get $body) (i32.const 1) (local.get $in_h2) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let (f2, h2) = mount_loaded(&ctx, &loader, "hdr-smuggle-direct", direct_and_trailers_wasm).await.expect("mount direct");
  let direct_resp = h2
    .handle_wasi_http_request(WasiHttpIncomingRequestData {
      headers: vec![
        ("host".to_owned(), b"evil.example".to_vec()),
        ("connection".to_owned(), b"keep-alive".to_vec()),
        ("transfer-encoding".to_owned(), b"chunked".to_vec()),
        ("upgrade".to_owned(), b"websocket".to_vec()),
        ("x-client".to_owned(), b"kept".to_vec()),
      ],
      ..wasi_get_request("evil.example", "/direct")
    })
    .await
    .expect("direct pass should succeed with sanitized headers and trailers");
  assert!(direct_resp.headers.iter().any(|(k, v)| k == "x-client" && v == b"kept"));
  for forbidden in ["host", "connection", "transfer-encoding", "upgrade"] {
    assert!(!direct_resp.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(forbidden)), "forbidden header `{forbidden}` leaked into response headers");
    assert!(!direct_resp.trailers.as_ref().is_some_and(|ts| ts.iter().any(|(k, _)| k.eq_ignore_ascii_case(forbidden))), "forbidden header `{forbidden}` leaked into response trailers");
  }
  assert!(direct_resp.trailers.as_ref().is_some_and(|ts| ts.iter().any(|(k, v)| k == "x-client" && v == b"kept")));
  for f in [f2, f1] {
    f.dispose().await.expect("dispose");
  }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_reset_cascades_leaked_stream_child_pollables() {
  const MAX_RESOURCES: usize = 32;
  const INVOCATIONS: usize = MAX_RESOURCES + 8;
  let (cancel_tx, mut cancel_rx) = watch::channel(0usize);
  let (authority, server_task) = spawn_tcp_server_concurrent(INVOCATIONS, move |_, mut sock| {
    let tx = cancel_tx.clone();
    async move {
      let mut req_buf = [0u8; 512];
      let _ = sock.read(&mut req_buf).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\npartial").await;
      let mut eof_buf = [0u8; 16];
      let _ = sock.read(&mut eof_buf).await;
      tx.send_modify(|c| *c += 1);
    }
  })
  .await;
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/stream") (data (i32.const 1400) "init-ok") (data (i32.const 1416) "leak-ok") (data (i32.const 1432) "intact")"#);
  let defs = "(global $saved_poll (mut i32) (i32.const 0))";
  let body = format!(
    r#"(func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT}) (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param i32) (param i32) (result i32) (local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $ibody i32) (local $istream i32) (local $resp i32) (local $obody i32) (local $ostream i32) (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 105)) (then (global.set $saved_poll (call $clock-sub (i64.const 1000000000000))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1400)) (i32.store (i32.const 264) (i32.const 7)) (return (i32.const 256)))) (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 108)) (then (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (local.set $iresp (i32.load (i32.const 2072))) (call $in-resp-consume (local.get $iresp) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $istream (i32.load (i32.const 2052))) (drop (call $in-stream-sub (local.get $istream))) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $ostream (i32.load (i32.const 2052))) (drop (call $out-stream-sub (local.get $ostream))) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1416)) (i32.store (i32.const 264) (i32.const 7)) (return (i32.const 256)))) (drop (call $poll-ready (global.get $saved_poll))) (call $poll-drop (global.get $saved_poll)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 1432)) (i32.store (i32.const 264) (i32.const 6)) (i32.const 256)) (func (export "dispose"))"#,
    authority.len()
  );
  let wasm = compile_wasi_http_component(
    "stream-child-pollable-leak",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      mono_clock: true,
      cordis_guest: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-ready", "poll-drop", "fut-get", "in-resp-consume",
        "in-body-stream", "in-stream-sub", "resp-new", "resp-body", "body-write", "out-stream-sub", "clock-sub",
      ],
      defs,
      body: &body,
      ..Default::default()
    },
  );
  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), max_wasi_resources: MAX_RESOURCES, max_open_http_streams: 2, ..Default::default() };
  let (loader, ctx) = (outbound_loader(limits, [format!("http://{authority}")]), Context::new());
  let (fiber, handle) = mount_loaded(&ctx, &loader, "stream-pollable-cascade", wasm).await.expect("mount");
  assert_eq!(handle.call_service_bytes("s", "init", b"").await.expect("init"), b"init-ok");
  for i in 0..INVOCATIONS {
    assert_eq!(handle.call_service_bytes("s", "leak", b"").await.unwrap_or_else(|e| panic!("invocation {i}/{INVOCATIONS} failed (table or stream leak): {e}")), b"leak-ok");
  }
  let verify_err = handle.call_service_bytes("s", "verify", b"").await.expect_err("transient monotonic-clock pollable must be reclaimed on checkin");
  assert!(verify_err.to_string().contains("resource not present"), "expected reclaimed pollable error, got: {verify_err}");
  tokio::time::timeout(Duration::from_secs(5), cancel_rx.wait_for(|&c| c >= INVOCATIONS))
    .await
    .expect("all leaked upstream ResponseBody streams must be cancelled on reset")
    .expect("cancel watch open");
  assert_eq!(*cancel_rx.borrow(), INVOCATIONS);
  fiber.dispose().await.expect("dispose");
  server_task.abort();
  let _ = server_task.await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_blocks_ipv6_transition_and_private_ssrf_targets() {
  let ctx = Context::new();
  let blocked_authorities = ["[::127.0.0.1]:80", "[64:ff9b::10.0.0.1]:80", "[2002:7f00:0001::1]:80", "[2001:0000:4136:e378:8000:63bf:f5ff:fffe]:80", "[::ffff:0:10.0.0.1]:80", "[fec0::1]:80"];
  for (idx, authority) in blocked_authorities.iter().enumerate() {
    let loader = default_loader().with_allowed_outbound_hosts([format!("http://{authority}")]).expect("allow host").with_block_private_ips(true);
    let wasm = build_wasi_http_outbound_client_wasm(authority, "/ssrf");
    let (fiber, handle) = mount_loaded(&ctx, &loader, &format!("ipv6-ssrf-{idx}"), wasm).await.expect("mount");
    let err = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("SSRF target must be denied");
    assert!(err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied for {authority}, got: {err}");
    fiber.dispose().await.expect("dispose");
  }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_outbound_request_body_backpressure_and_byte_limit() {
  const CHUNKS: u32 = 16;
  const CHUNK_SIZE: usize = 4096;
  const TOTAL_BYTES: usize = CHUNKS as usize * CHUNK_SIZE;
  let (headers_tx, headers_rx) = oneshot::channel::<()>();
  let (release_tx, release_rx) = oneshot::channel::<()>();
  let (wire_len_tx, wire_len_rx) = oneshot::channel::<usize>();
  let (headers_tx, release_rx, wire_len_tx) = (Arc::new(Mutex::new(Some(headers_tx))), Arc::new(Mutex::new(Some(release_rx))), Arc::new(Mutex::new(Some(wire_len_tx))));
  let (authority, server_task) = spawn_tcp_server(1, move |_, mut sock| {
    let (headers_tx, release_rx, wire_len_tx) = (Arc::clone(&headers_tx), Arc::clone(&release_rx), Arc::clone(&wire_len_tx));
    async move {
      let (mut raw, header_end) = read_http_headers(&mut sock).await;
      if let Some(tx) = headers_tx.lock().expect("lock").take() {
        let _ = tx.send(());
      }
      let rx = release_rx.lock().expect("lock").take();
      if let Some(rx) = rx {
        let _ = rx.await;
      }
      let mut tmp = [0u8; 4096];
      while !raw[header_end..].windows(5).any(|w| w == b"0\r\n\r\n") {
        let n = sock.read(&mut tmp).await.expect("read body");
        if n == 0 {
          break;
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      let body_wire_len = raw.len() - header_end;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
      if let Some(tx) = wire_len_tx.lock().expect("lock").take() {
        let _ = tx.send(body_wire_len);
      }
    }
  })
  .await;
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/upload")"#);
  let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  imports.extend(["out-req-set-method", "out-req-body"]);
  let body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local $i i32) (memory.fill (i32.const 16384) (i32.const 65) (i32.const {CHUNK_SIZE})) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (local.set $req_body (i32.load (i32.const 2052))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (call $body-write (local.get $req_body) (i32.const 2048)) (local.set $req_stream (i32.load (i32.const 2052))) (loop $send (call $stream-write (local.get $req_stream) (i32.const 16384) (i32.const {CHUNK_SIZE}) (i32.const 2048)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $send (i32.lt_u (local.get $i) (i32.const {CHUNKS})))) (call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) {FORWARD_UPSTREAM_BODY_WAT}"#,
    auth_len = authority.len()
  );
  let wasm =
    compile_wasi_http_component("bounded-req-body", WasiHttpWatSpec { pages: 2, bump_start: 24576, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() });
  let (ctx, loader) = (Context::new(), outbound_loader(WasmResourceLimits { max_payload_bytes: 128 * 1024, ..Default::default() }, [format!("http://{authority}")]));
  let (fiber, handle) = mount_loaded(&ctx, &loader, "bounded-req-body", wasm).await.expect("mount");
  let req_task = tokio::spawn(async move { handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
  tokio::time::timeout(Duration::from_secs(3), headers_rx).await.expect("headers must arrive").expect("headers signal");
  let _ = release_tx.send(());
  let resp = tokio::time::timeout(Duration::from_secs(5), req_task).await.expect("bounded streaming request must complete").expect("join").expect("response");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));
  server_task.await.expect("server join");
  let wire_len = wire_len_rx.await.expect("wire_len");
  assert!(wire_len >= TOTAL_BYTES, "expected at least {TOTAL_BYTES} streamed body bytes, got {wire_len}");
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_http_isolates_stage_timeouts() {
  let (req_arrived, release_resp) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ra_srv, rr_srv) = (Arc::clone(&req_arrived), Arc::clone(&release_resp));
  let (authority, server_task) = spawn_tcp_server(2, move |_, mut sock| {
    let (ra, rr) = (Arc::clone(&ra_srv), Arc::clone(&rr_srv));
    async move {
      let mut buf = [0u8; 1024];
      let _ = sock.read(&mut buf).await;
      ra.notify_one();
      tokio::time::timeout(Duration::from_secs(5), rr.notified()).await.expect("release slow headers response");
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;
  let build_timeout_probe = |setter: &str| {
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/slow-hdrs")"#);
    let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
    imports.extend(["opt-new", setter]);
    let body = format!(
      r#"(local $oreq i32) (local $opt i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 10))) (local.set $opt (call $opt-new)) (drop (call ${setter} (local.get $opt) (i32.const 1) (i64.const 100000000))) (call $oh-handle (local.get $oreq) (i32.const 1) (local.get $opt) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.add (i32.const 500) (i32.load8_u (i32.const 2072))))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
      auth_len = authority.len()
    );
    compile_wasi_http_component(setter, WasiHttpWatSpec { pages: 2, bump_start: 16384, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() })
  };
  let (ctx, loader) = (Context::new(), outbound_loader(WasmResourceLimits::default(), [format!("http://{authority}")]));
  for setter in ["opt-set-connect", "opt-set-between-bytes"] {
    let wasm = build_timeout_probe(setter);
    let (fiber, handle) = mount_loaded(&ctx, &loader, setter, wasm).await.expect("mount");
    let arrived = req_arrived.notified();
    tokio::pin!(arrived);
    arrived.as_mut().enable();
    let req_task = tokio::spawn(async move { handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
    tokio::time::timeout(Duration::from_secs(3), arrived).await.expect("request arrived at server");
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(250)).await;
    tokio::time::resume();
    release_resp.notify_one();
    let resp = tokio::time::timeout(Duration::from_secs(3), req_task).await.expect("request completed").expect("join").unwrap_or_else(|e| panic!("{setter} should not fire on delayed headers: {e}"));
    assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));
    fiber.dispose().await.expect("dispose");
  }
  server_task.await.expect("server join");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_bounds_consecutive_empty_chunks() {
  use cordis_http::Bytes;
  let ctx = Context::new();
  let reader_wasm = compile_wasi_http_component(
    "empty-chunk-reader",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "ok") (data (i32.const 1040) "err")"#,
      imports: &[
        "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish",
        "outparam-set",
      ],
      body: r#"(local $ibody i32) (local $is i32) (local $resp i32) (local $obody i32) (local $os i32) (local $status i32) (local $ptr i32) (local $len i32) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $is (i32.load (i32.const 2052))) (call $in-stream-read (local.get $is) (i64.const 4096) (i32.const 2048)) (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (local.set $status (i32.const 200)) (local.set $ptr (i32.const 1024)) (local.set $len (i32.const 2))) (else (local.set $status (i32.const 502)) (local.set $ptr (i32.const 1040)) (local.set $len (i32.const 3)))) (call $in-stream-drop (local.get $is)) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (local.get $status))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $os (i32.load (i32.const 2052))) (call $stream-write (local.get $os) (local.get $ptr) (local.get $len) (i32.const 2048)) (call $stream-drop (local.get $os)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let r_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() });
  let (fiber, handle) = mount_loaded(&ctx, &r_loader, "empty-chunk-reader", reader_wasm).await.expect("mount");
  let empty_stream = futures_util::stream::iter((0..16).map(|_| Ok::<Bytes, cordis_http::HttpError>(Bytes::new())));
  let resp = handle.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/empty", Box::pin(empty_stream), 1024 * 1024, None)).await.expect("streaming resp");
  assert_eq!((resp.status, collect_stream_body(resp.body).await.as_slice()), (502, b"err".as_slice()), "excessive empty chunks must fail stream read");
  let ok_stream = futures_util::stream::iter([Ok::<Bytes, cordis_http::HttpError>(Bytes::from_static(b"hi"))]);
  let ok_resp = handle.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/ok", Box::pin(ok_stream), 1024 * 1024, None)).await.expect("follow-up resp");
  assert_eq!((ok_resp.status, collect_stream_body(ok_resp.body).await.as_slice()), (200, b"ok".as_slice()));
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_http_header_limits_trap_while_spec_errors_return_variants() {
  let (ctx, loader) = (Context::new(), permissive_loader(WasmResourceLimits { max_host_calls: Some(1024), ..Default::default() }));
  let count_wasm = compile_wasi_http_component(
    "hdr-count-trap",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "x-k") (data (i32.const 1040) "v")"#,
      imports: &["fields-new", "fields-append"],
      body: r#"(local $f i32) (local $i i32) (local.set $f (call $fields-new)) (loop $lp (call $fields-append (local.get $f) (i32.const 1024) (i32.const 3) (i32.const 1040) (i32.const 1) (i32.const 2048)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $lp (i32.lt_u (local.get $i) (i32.const 260))))"#,
      ..Default::default()
    },
  );
  let (f1, h1) = mount_loaded(&ctx, &loader, "hdr-count-trap", count_wasm).await.expect("mount");
  let err1 = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("257th header must trap");
  assert!(err1.to_string().contains("header count exceeds limit"), "unexpected count trap: {err1}");
  f1.dispose().await.expect("dispose");
  let val_wasm = compile_wasi_http_component(
    "hdr-val-trap",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 32768,
      data: r#"(data (i32.const 1024) "x-big")"#,
      imports: &["fields-new", "fields-append"],
      body: r#"(local $f i32) (memory.fill (i32.const 16384) (i32.const 65) (i32.const 8193)) (local.set $f (call $fields-new)) (call $fields-append (local.get $f) (i32.const 1024) (i32.const 5) (i32.const 16384) (i32.const 8193) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let (f2, h2) = mount_loaded(&ctx, &loader, "hdr-val-trap", val_wasm).await.expect("mount");
  let err2 = h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("oversized header value must trap");
  assert!(err2.to_string().contains("header value size limit exceeded"), "unexpected value trap: {err2}");
  f2.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_native_streaming_sse_upload_backpressure_and_cancellation() {
  use cordis_http::Bytes;
  use futures_util::StreamExt;
  let ctx = Context::new();
  let sse_wasm = compile_wasi_http_component(
    "streaming-sse",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "content-type") (data (i32.const 1040) "text/event-stream") (data (i32.const 1072) "data: first\n\n") (data (i32.const 1104) "data: second\n\n")"#,
      imports: &[
        "fields-new", "fields-append", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set", "req-consume", "in-body-stream", "in-stream-read",
        "in-stream-drop",
      ],
      body: r#"(local $hdrs i32) (local $resp i32) (local $obody i32) (local $os i32) (local $ibody i32) (local $is i32) (local.set $hdrs (call $fields-new)) (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 12) (i32.const 1040) (i32.const 17) (i32.const 2048)) (local.set $resp (call $resp-new (local.get $hdrs))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $os (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $os) (i32.const 1072) (i32.const 13) (i32.const 2048)) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $is (i32.load (i32.const 2052))) (call $in-stream-read (local.get $is) (i64.const 64) (i32.const 2048)) (call $in-stream-drop (local.get $is)) (call $stream-write (local.get $os) (i32.const 1104) (i32.const 14) (i32.const 2048)) (call $stream-drop (local.get $os)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let sse_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() });
  let (fiber_sse, handle_sse) = mount_loaded(&ctx, &sse_loader, "streaming-sse", sse_wasm.clone()).await.expect("mount");
  let (req_tx, req_rx) = tokio::sync::mpsc::channel::<Result<Bytes, cordis_http::HttpError>>(4);
  let req_stream = futures_util::stream::unfold(req_rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
  let mut resp = tokio::time::timeout(Duration::from_secs(3), handle_sse.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/sse", Box::pin(req_stream), 1024 * 1024, None)))
    .await
    .expect("response head must arrive before handler exits")
    .expect("streaming response");
  assert_eq!(resp.status, 200);
  assert!(resp.headers.iter().any(|(k, v)| k == "content-type" && v.as_slice() == b"text/event-stream"));
  let c1 = tokio::time::timeout(Duration::from_secs(3), resp.body.next()).await.expect("chunk 1 must stream progressively").expect("some").expect("ok");
  assert_eq!(c1.as_ref(), b"data: first\n\n");
  req_tx.send(Ok(Bytes::from_static(b"go"))).await.expect("send go");
  drop(req_tx);
  let c2 = tokio::time::timeout(Duration::from_secs(3), resp.body.next()).await.expect("chunk 2").expect("some").expect("ok");
  assert_eq!(c2.as_ref(), b"data: second\n\n");
  assert!(resp.body.next().await.is_none());
  let (req_tx2, req_rx2) = tokio::sync::mpsc::channel::<Result<Bytes, cordis_http::HttpError>>(4);
  let req_stream2 = futures_util::stream::unfold(req_rx2, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
  let mut resp2 = handle_sse.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/sse-dispose", Box::pin(req_stream2), 1024 * 1024, None)).await.expect("streaming resp 2");
  let first = tokio::time::timeout(Duration::from_secs(3), resp2.body.next()).await.expect("first chunk").expect("some").expect("ok");
  assert_eq!(first.as_ref(), b"data: first\n\n");
  tokio::time::timeout(Duration::from_secs(3), fiber_sse.dispose()).await.expect("dispose must cancel active streaming handler").expect("dispose ok");
  let next_after_dispose = tokio::time::timeout(Duration::from_secs(3), resp2.body.next()).await.expect("stream must end after dispose");
  assert!(next_after_dispose.is_none() || matches!(next_after_dispose, Some(Err(_))));
  drop(req_tx2);
  let timeout_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_call_duration: Some(Duration::from_millis(80)), ..Default::default() });
  let (fiber_to, handle_to) = mount_loaded(&ctx, &timeout_loader, "streaming-timeout", sse_wasm).await.expect("mount");
  let (tx_to, rx_to) = tokio::sync::mpsc::channel::<Result<Bytes, cordis_http::HttpError>>(1);
  let stream_to = futures_util::stream::unfold(rx_to, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
  let mut resp_to = handle_to.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/timeout", Box::pin(stream_to), 1024 * 1024, None)).await.expect("resp_to");
  let _ = resp_to.body.next().await;
  let timed_out = tokio::time::timeout(Duration::from_secs(3), resp_to.body.next()).await.expect("must timeout").expect("some err");
  let timed_out_err = timed_out.expect_err("expected timeout error on streaming body").to_string();
  assert!(
    timed_out_err.contains("dropped before finish") || timed_out_err.contains("timeout") || timed_out_err.contains("timed out"),
    "expected timeout/incomplete error on streaming body, got: {timed_out_err}"
  );
  drop(tx_to);
  drop(resp_to);
  let fast_body = Box::pin(futures_util::stream::iter([Ok::<Bytes, cordis_http::HttpError>(Bytes::from_static(b"x"))]));
  let fast_resp = handle_to.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/fast", fast_body, 1024 * 1024, None)).await.expect("follow-up after timeout");
  assert_eq!(collect_stream_body(fast_resp.body).await, b"data: first\n\ndata: second\n\n");
  fiber_to.dispose().await.expect("dispose");
  let bp_wasm = compile_wasi_http_component(
    "streaming-backpressure",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "chunk-data")"#,
      imports: &[
        "fields-new", "resp-new", "resp-body", "body-write", "stream-check-write", "stream-write-nb", "out-stream-sub", "poll-block", "poll-drop", "stream-drop", "body-finish", "outparam-set",
      ],
      body: r#"(local $resp i32) (local $obody i32) (local $os i32) (local $i i32) (local $p i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $os (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (block $done (loop $send (call $stream-check-write (local.get $os) (i32.const 2048)) (br_if $done (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))) (if (i64.eqz (i64.load (i32.const 2056))) (then (local.set $p (call $out-stream-sub (local.get $os))) (call $poll-block (local.get $p)) (call $poll-drop (local.get $p)) (br $send))) (call $stream-write-nb (local.get $os) (i32.const 1024) (i32.const 10) (i32.const 2048)) (br_if $done (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $send (i32.lt_u (local.get $i) (i32.const 12))))) (call $stream-drop (local.get $os)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let bp_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() });
  let (fiber_bp, handle_bp) = mount_loaded(&ctx, &bp_loader, "streaming-backpressure", bp_wasm).await.expect("mount");
  let full_resp = handle_bp.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/bp", 1024 * 1024)).await.expect("bp resp");
  assert_eq!(collect_stream_body(full_resp.body).await.len(), 120);
  let mut dropped_resp = handle_bp.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/bp-drop", 1024 * 1024)).await.expect("bp drop resp");
  let first_bp = dropped_resp.body.next().await.expect("first bp").expect("ok");
  assert_eq!(first_bp.as_ref(), b"chunk-data");
  drop(dropped_resp);
  let after_drop = tokio::time::timeout(Duration::from_secs(3), handle_bp.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/bp-after", 1024 * 1024)))
    .await
    .expect("permit must be released after client drop")
    .expect("after drop resp");
  assert_eq!(collect_stream_body(after_drop.body).await.len(), 120);
  fiber_bp.dispose().await.expect("dispose");
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_server_bridge_streams_uploads_and_returns_413_on_overflow() {
  let drain_wasm = compile_wasi_http_component(
    "stream-upload-drain",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "ok") (data (i32.const 1040) "overflow")"#,
      imports: &[
        "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish",
        "outparam-set",
      ],
      body: r#"(local $ibody i32) (local $is i32) (local $resp i32) (local $obody i32) (local $os i32) (local $failed i32) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $is (i32.load (i32.const 2052))) (block $eof (loop $rd (call $in-stream-read (local.get $is) (i64.const 4096) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0)) (then (local.set $failed (i32.const 1)))) (br $eof))) (br $rd))) (call $in-stream-drop (local.get $is)) (local.set $resp (call $resp-new (call $fields-new))) (if (local.get $failed) (then (drop (call $resp-set-status (local.get $resp) (i32.const 413))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $os (i32.load (i32.const 2052))) (call $stream-write (local.get $os) (i32.const 1040) (i32.const 8) (i32.const 2048))) (else (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $os (i32.load (i32.const 2052))) (call $stream-write (local.get $os) (i32.const 1024) (i32.const 2) (i32.const 2048)))) (call $stream-drop (local.get $os)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let (server, loader) = (Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server"), permissive_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }));
  let (fiber, handle) = mount_loaded(&ctx, &loader, "stream-upload-drain", drain_wasm).await.expect("mount");
  let bridge = WasmHttpBridge::new(server.clone());
  bridge.mount_wasi_http_route(&ctx, "POST", "/upload", handle, 64).expect("mount route");
  let ok_req = Request::new("POST", "/upload", Headers::new(), Some(vec![b'a'; 48]), BodyLimit::default());
  let ok_res = server.inject(ok_req).await;
  assert_eq!(ok_res.status, 200);
  assert_eq!(ok_res.into_text().await.expect("ok body"), "ok");
  let big_req = Request::new("POST", "/upload", Headers::new(), Some(vec![b'b'; 80]), BodyLimit::default());
  let big_res = server.inject(big_req).await;
  assert_eq!(big_res.status, 413);
  fiber.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_streaming_eof_reuses_pool_flushes_stdio_and_records_telemetry() {
  use futures_util::StreamExt;
  let wasm = compile_wasi_http_component(
    "stream-eof-reuse",
    WasiHttpWatSpec {
      extra_imports: super::common_wat::WAT_HTTP_CLI_STDOUT,
      extra_aliases: r#"(alias export $cli-stdout "get-stdout" (func $get-stdout))"#,
      extra_lowers: r#"(core func $c-get-stdout (canon lower (func $get-stdout)))"#,
      extra_core_imports: r#"(import "env" "get-stdout" (func $get-stdout (result i32)))"#,
      extra_env_exports: r#"(export "get-stdout" (func $c-get-stdout))"#,
      defs: "(global $calls (mut i32) (i32.const 0)) (global $stdout (mut i32) (i32.const -1))",
      data: r#"(data (i32.const 1024) "stream-ok\n") (data (i32.const 1040) "chunk-")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local $n i32) (local.set $n (i32.add (global.get $calls) (i32.const 1))) (global.set $calls (local.get $n)) (if (i32.eq (global.get $stdout) (i32.const -1)) (then (global.set $stdout (call $get-stdout)))) (call $stream-write (global.get $stdout) (i32.const 1024) (i32.const 10) (i32.const 2048)) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $stream) (i32.const 1040) (i32.const 6) (i32.const 2048)) (i32.store8 (i32.const 1056) (i32.add (i32.const 48) (local.get $n))) (call $stream-write (local.get $stream) (i32.const 1056) (i32.const 1) (i32.const 2048)) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
  let lines_clone = Arc::clone(&stdout_lines);
  let log_sink: WasmLogSink = Arc::new(move |_, _, msg| lines_clone.lock().unwrap().push(msg.to_owned()));
  let (wasi, observer) = (WasmWasiPolicy::bounded_logger().with_stdout(true), WasmPluginObserver::new());
  let loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), wasi_allow_stdout: true, ..Default::default() })
    .with_wasi_policy(wasi)
    .with_log_sink(log_sink);
  let ctx = Context::new();
  let compiled = compile_bytes(&loader, "stream-eof-reuse", wasm, CompileOptions::default()).await.expect("compile");
  let comp = loader.into_component(compiled, ComponentOptions::new().with_observer(observer.clone())).expect("into_component");
  let fiber = ctx.use_component(comp).expect("mount");
  fiber.await_active().await.expect("await active");
  let handle = observer.latest_handle().expect("plugin handle");
  for expected_call in 1..=2 {
    let resp = handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/stream", 1024)).await.expect("streaming response");
    assert_eq!(resp.status, 200);
    assert_eq!(collect_stream_body(resp.body).await, format!("chunk-{expected_call}").into_bytes(), "normal EOF must reuse pooled instance rather than destroying it");
  }
  let probe_resp = handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/probe", 1024)).await.expect("probe streaming response");
  assert_eq!(collect_stream_body(probe_resp.body).await, b"chunk-3");
  assert!(observer.invocation_count() >= 2, "observer must record completed streaming invocations (got {})", observer.invocation_count());
  assert!(stdout_lines.lock().unwrap().len() >= 2, "stdio must be flushed after normal streaming EOF");
  fiber.dispose().await.expect("dispose");
  let infinite_wasm = compile_wasi_http_component(
    "stream-infinite",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "ping")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (loop $forever (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 4) (i32.const 2048)) (br $forever))"#,
      ..Default::default()
    },
  );
  let cancel_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_call_duration: Some(Duration::from_secs(10)), initial_fuel: None, ..Default::default() });
  let (cancel_fiber, cancel_handle) = mount_loaded(&ctx, &cancel_loader, "stream-infinite", infinite_wasm).await.expect("mount infinite");
  let mut resp1 = cancel_handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/sse", 1024)).await.expect("first sse");
  assert_eq!(&resp1.body.next().await.expect("first chunk").expect("chunk ok")[..], b"ping");
  drop(resp1);
  let mut resp2 = tokio::time::timeout(Duration::from_secs(3), cancel_handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/sse", 1024)))
    .await
    .expect("permit must be freed promptly after premature client drop")
    .expect("second sse");
  assert_eq!(&resp2.body.next().await.expect("second chunk").expect("chunk ok")[..], b"ping");
  drop(resp2);
  cancel_fiber.dispose().await.expect("dispose infinite");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_streaming_enforces_response_cap_and_clamps_inbound_limit() {
  use futures_util::{StreamExt, stream};
  let big_resp_wasm = compile_wasi_http_component(
    "stream-oversized-resp",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "0123456789abcdef0123456789abcdef0123456789abcdef")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 48) (i32.const 2048)) (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 48) (i32.const 2048)) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let (ctx, resp_loader) = (Context::new(), permissive_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }));
  let (resp_fiber, resp_handle) = mount_loaded(&ctx, &resp_loader, "stream-oversized-resp", big_resp_wasm).await.expect("mount");
  let mut resp = resp_handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/big", 64)).await.expect("headers received");
  let mut saw_err = None;
  while let Some(item) = resp.body.next().await {
    if let Err(err) = item {
      saw_err = Some(err.to_string());
      break;
    }
  }
  let err_msg = saw_err.expect("streaming response exceeding max_payload_bytes must yield an error");
  assert!(err_msg.contains("exceeds maximum allowed"), "unexpected error: {err_msg}");
  resp_fiber.dispose().await.expect("dispose");
  let drain_wasm = compile_wasi_http_component(
    "stream-inbound-clamp",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      imports: &["req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "fields-new", "resp-new", "resp-set-status", "outparam-set"],
      body: r#"(local $ibody i32) (local $is i32) (local $resp i32) (local $failed i32) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $is (i32.load (i32.const 2052))) (block $eof (loop $rd (call $in-stream-read (local.get $is) (i64.const 1024) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0)) (then (local.set $failed (i32.const 1)))) (br $eof))) (br $rd))) (call $in-stream-drop (local.get $is)) (local.set $resp (call $resp-new (call $fields-new))) (if (local.get $failed) (then (drop (call $resp-set-status (local.get $resp) (i32.const 413))))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let clamp_loader = permissive_loader(WasmResourceLimits { max_inbound_stream_bytes: 32, max_payload_bytes: 1024, ..Default::default() });
  let (clamp_fiber, clamp_handle) = mount_loaded(&ctx, &clamp_loader, "stream-inbound-clamp", drain_wasm).await.expect("mount clamp");
  let oversized_req = wasi_streaming_request("POST", "/upload", Box::pin(stream::iter(vec![Ok(cordis_http::Bytes::from(vec![b'z'; 64]))])), 1024 * 1024, None);
  let clamp_resp = clamp_handle.handle_wasi_http_request_streaming(oversized_req).await.expect("413 response");
  assert_eq!(clamp_resp.status, 413, "inbound streaming request body limit must be clamped to max_inbound_stream_bytes");
  clamp_fiber.dispose().await.expect("dispose clamp");
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_streaming_outgoing_post_large_body_exceeding_16kib_no_deadlock() {
  let (authority, server_task) = spawn_body_counter_server("received").await;
  let path = "/large-upload";
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}")"#);
  let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  imports.extend(["out-req-set-method", "out-req-body"]);
  let body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local $i i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {}))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (local.set $req_body (i32.load (i32.const 2052))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (call $body-write (local.get $req_body) (i32.const 2048)) (local.set $req_stream (i32.load (i32.const 2052))) (local.set $i (i32.const 0)) (loop $wr (call $stream-write (local.get $req_stream) (i32.const 4096) (i32.const 4096) (i32.const 2048)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $wr (i32.lt_u (local.get $i) (i32.const 16)))) (call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) {FORWARD_UPSTREAM_BODY_WAT}"#,
    authority.len(),
    path.len()
  );
  let wasm =
    compile_wasi_http_component("large-streaming-post", WasiHttpWatSpec { pages: 2, bump_start: 16384, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() });
  let ctx = Context::new();
  let _ = Http::register(&ctx, HttpConfig::default()).expect("register http");
  let loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 128 * 1024, ..Default::default() }, ["127.0.0.1"]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "large-streaming-post", wasm).await.expect("mount");
  let resp = tokio::time::timeout(Duration::from_secs(5), handle.handle_wasi_http_request(wasi_get_request("localhost", "/trigger")))
    .await
    .expect("must not deadlock on >16 KiB outgoing body")
    .expect("http ok");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"received:65536");
  server_task.await.expect("server done");
  fiber.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_streaming_failure_propagates_real_error_and_stderr_instead_of_incomplete() {
  use cordis_package_wasm::WasmTrapKind;
  let ctx = Context::new();
  let mk_req = |path: &str| wasi_empty_streaming_get(path, 1024);
  let trap_wasm = compile_wasi_http_component(
    "stream-trap-stderr",
    WasiHttpWatSpec {
      extra_imports: super::common_wat::WAT_HTTP_CLI_STDERR,
      extra_aliases: r#"(alias export $cli-stderr "get-stderr" (func $get-stderr))"#,
      extra_lowers: r#"(core func $c-get-stderr (canon lower (func $get-stderr)))"#,
      extra_core_imports: r#"(import "env" "get-stderr" (func $get-stderr (result i32)))"#,
      extra_env_exports: r#"(export "get-stderr" (func $c-get-stderr))"#,
      data: r#"(data (i32.const 1024) "boom-stderr-detail\n")"#,
      imports: &["stream-write"],
      body: r#"(local $se i32) (local.set $se (call $get-stderr)) (call $stream-write (local.get $se) (i32.const 1024) (i32.const 19) (i32.const 2048)) (unreachable)"#,
      ..Default::default()
    },
  );
  let trap_loader = permissive_loader(WasmResourceLimits { wasi_allow_stderr: true, ..Default::default() }).with_wasi_policy(WasmWasiPolicy::bounded_logger().with_stderr(true));
  let (f_trap, h_trap) = mount_loaded(&ctx, &trap_loader, "stream-trap-stderr", trap_wasm).await.expect("mount trap");
  let trap_err = h_trap.handle_wasi_http_request_streaming(mk_req("/trap")).await.err().expect("trap must return Err");
  let trap_msg = trap_err.to_string();
  assert!(!trap_msg.contains("HttpResponseIncomplete"), "trap must not be masked by HttpResponseIncomplete: {trap_msg}");
  assert!(trap_msg.contains("boom-stderr-detail"), "trap error must include stderr excerpt: {trap_msg}");
  f_trap.dispose().await.expect("dispose trap");
  let spin_wasm = compile_wasi_http_component("stream-spin", WasiHttpWatSpec { body: "(loop $spin (br $spin))", ..Default::default() });
  let to_loader =
    permissive_loader(WasmResourceLimits { max_call_duration: Some(Duration::from_millis(80)), initial_fuel: None, epoch_tick_interval: Some(Duration::from_millis(5)), ..Default::default() });
  let (f_to, h_to) = mount_loaded(&ctx, &to_loader, "stream-spin-timeout", spin_wasm.clone()).await.expect("mount timeout");
  let to_err = h_to.handle_wasi_http_request_streaming(mk_req("/timeout")).await.err().expect("timeout must return Err");
  assert!(matches!(to_err.trap_kind(), Some(WasmTrapKind::CallTimedOut { .. })), "expected CallTimedOut, got {to_err:?}");
  f_to.dispose().await.expect("dispose timeout");
  let fuel_loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(5_000), max_call_duration: Some(Duration::from_secs(5)), ..Default::default() });
  let (f_fuel, h_fuel) = mount_loaded(&ctx, &fuel_loader, "stream-spin-fuel", spin_wasm).await.expect("mount fuel");
  let fuel_err = h_fuel.handle_wasi_http_request_streaming(mk_req("/fuel")).await.err().expect("fuel exhaustion must return Err");
  assert!(matches!(fuel_err.trap_kind(), Some(WasmTrapKind::OutOfFuel { .. })), "expected OutOfFuel, got {fuel_err:?}");
  f_fuel.dispose().await.expect("dispose fuel");
  let block_wasm = compile_wasi_http_component(
    "stream-block-dispose",
    WasiHttpWatSpec {
      imports: &["req-consume", "in-body-stream", "in-stream-read", "in-stream-drop"],
      body: r#"(local $ibody i32) (local $is i32) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $is (i32.load (i32.const 2052))) (call $in-stream-read (local.get $is) (i64.const 64) (i32.const 2048)) (call $in-stream-drop (local.get $is))"#,
      ..Default::default()
    },
  );
  let disp_loader = permissive_loader(WasmResourceLimits { max_call_duration: Some(Duration::from_secs(10)), ..Default::default() });
  let (f_disp, h_disp) = mount_loaded(&ctx, &disp_loader, "stream-block-dispose", block_wasm).await.expect("mount disp");
  let (req_tx, req_rx) = tokio::sync::mpsc::channel::<Result<cordis_http::Bytes, cordis_http::HttpError>>(1);
  let (polled_tx, polled_rx) = oneshot::channel::<()>();
  let polled_tx = Arc::new(Mutex::new(Some(polled_tx)));
  let req_stream = futures_util::stream::unfold((req_rx, polled_tx), |(mut rx, tx)| async move {
    if let Some(t) = tx.lock().expect("lock").take() {
      let _ = t.send(());
    }
    rx.recv().await.map(|item| (item, (rx, tx)))
  });
  let h_disp_call = h_disp.clone();
  let call_task = tokio::spawn(async move { h_disp_call.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/disp", Box::pin(req_stream), 1024, None)).await });
  tokio::time::timeout(Duration::from_secs(3), polled_rx).await.expect("guest must start reading request stream").expect("polled signal");
  f_disp.dispose().await.expect("dispose");
  drop(req_tx);
  let disp_err = tokio::time::timeout(Duration::from_secs(3), call_task).await.expect("call must finish after dispose").expect("join").err().expect("disposed call must return Err");
  let disp_msg = disp_err.to_string();
  assert!(!disp_msg.contains("HttpResponseIncomplete"), "disposal must not be masked by HttpResponseIncomplete: {disp_msg}");
  assert!(disp_msg.contains("disposed") || disp_msg.contains("aborted"), "expected disposed/aborted error, got: {disp_msg}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_finish_before_stream_drop_and_per_chunk_cap_and_trailers() {
  let ctx = Context::new();
  let bad_order_wasm = compile_wasi_http_component(
    "finish-before-stream-drop",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "hello")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-check-write", "stream-write-nb", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-check-write (local.get $stream) (i32.const 2048)) (call $stream-write-nb (local.get $stream) (i32.const 1024) (i32.const 5) (i32.const 2048)) (call $stream-check-write (local.get $stream) (i32.const 2048)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let bo_loader = permissive_loader(WasmResourceLimits { max_call_duration: Some(Duration::from_secs(10)), ..Default::default() });
  let (f_bo, h_bo) = mount_loaded(&ctx, &bo_loader, "finish-before-stream-drop", bad_order_wasm).await.expect("mount");
  let bo_res = tokio::time::timeout(Duration::from_secs(3), h_bo.handle_wasi_http_request(wasi_get_request("localhost", "/"))).await.expect("must not hang when finish called before stream drop");
  let bo_err = bo_res.expect_err("calling finish with live child output-stream must fail rather than hanging").to_string();
  assert!(
    bo_err.contains("child") || bo_err.contains("stream") || bo_err.contains("live") || bo_err.contains("drop") || bo_err.contains("trap"),
    "unexpected error when calling finish with live child output-stream: {bo_err}"
  );
  f_bo.dispose().await.expect("dispose");
  let big_chunk_wasm = compile_wasi_http_component(
    "per-chunk-cap",
    WasiHttpWatSpec {
      pages: 3,
      bump_start: 16384,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "stream-check-write", "stream-write-nb", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-check-write (local.get $stream) (i32.const 2048)) (call $stream-write-nb (local.get $stream) (i32.const 16384) (i32.const 65537) (i32.const 2048)) (if (i32.eqz (i32.load8_u (i32.const 2048))) (then (unreachable))) (call $stream-drop (local.get $stream)) (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let cap_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 256 * 1024, ..Default::default() });
  let (f_cap, h_cap) = mount_loaded(&ctx, &cap_loader, "per-chunk-cap", big_chunk_wasm).await.expect("mount cap");
  let cap_err = h_cap.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("oversized single chunk must trap");
  assert!(cap_err.to_string().contains("exceeds per-chunk limit"), "expected per-chunk limit trap, got: {cap_err}");
  f_cap.dispose().await.expect("dispose cap");
  let trailer_wasm = compile_wasi_http_component(
    "stream-trailers",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "payload") (data (i32.const 1040) "x-checksum") (data (i32.const 1056) "sha256=abc") (data (i32.const 1072) "host") (data (i32.const 1088) "evil.example")"#,
      imports: &["fields-new", "fields-append", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local $tr i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 7) (i32.const 2048)) (call $stream-drop (local.get $stream)) (local.set $tr (call $fields-new)) (call $fields-append (local.get $tr) (i32.const 1040) (i32.const 10) (i32.const 1056) (i32.const 10) (i32.const 2048)) (call $fields-append (local.get $tr) (i32.const 1072) (i32.const 4) (i32.const 1088) (i32.const 12) (i32.const 2048)) (call $body-finish (local.get $body) (i32.const 1) (local.get $tr) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let tr_loader = default_loader();
  let (f_tr, h_tr) = mount_loaded(&ctx, &tr_loader, "stream-trailers", trailer_wasm).await.expect("mount trailers");
  let mut tr_resp = h_tr.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/trailers", 1024)).await.expect("streaming trailer resp");
  let tr_body = collect_stream_body(std::mem::replace(&mut tr_resp.body, Box::pin(futures_util::stream::empty()))).await;
  assert_eq!(tr_body, b"payload");
  let trailers = tr_resp.trailers().expect("trailers must be propagated after EOF");
  assert!(trailers.iter().any(|(k, v)| k == "x-checksum" && v == b"sha256=abc"), "expected x-checksum trailer, got {trailers:?}");
  assert!(!trailers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")), "forbidden host trailer must be stripped: {trailers:?}");
  f_tr.dispose().await.expect("dispose trailers");
}
fn build_sdk_http_component(crate_name: &str, lib_rs: &str) -> Vec<u8> {
  use std::path::Path;
  use std::process::Command;
  assert!(common::has_wasm32_wasip2_target(), "wasm32-wasip2 target is required");
  let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates dir");
  let sdk_src_dir = crates_dir.join("cordis-package-sdk");
  let dir = TempDir::new(crate_name);
  let target_dir = dir.path().join("target");
  let src_dir = dir.path().join("src");
  std::fs::create_dir_all(&src_dir).expect("mkdir src");
  let cargo_toml = format!(
    "[workspace]\n[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ncrate-type = [\"cdylib\"]\n[dependencies]\ncordis-package-sdk = {{ path = {:?}, features = [\"wasi-http\"] }}\n",
    sdk_src_dir
  );
  std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
  std::fs::write(src_dir.join("lib.rs"), lib_rs).expect("write lib.rs");
  let status = Command::new("cargo")
    .env("CARGO_INCREMENTAL", "0")
    .arg("build")
    .arg("--manifest-path")
    .arg(dir.path().join("Cargo.toml"))
    .args(["--target", "wasm32-wasip2", "--target-dir"])
    .arg(&target_dir)
    .status()
    .expect("spawn cargo build for sdk wasm32-wasip2 guest");
  assert!(status.success(), "cargo build failed for {crate_name}: {status}");
  let wasm_name = format!("{}.wasm", crate_name.replace('-', "_"));
  std::fs::read(target_dir.join("wasm32-wasip2").join("debug").join(wasm_name)).expect("read compiled wasm32-wasip2 component")
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_sdk_wasm32_wasip2_export_macros_and_large_outgoing_body() {
  use futures_util::stream;
  let (authority, server_task) = spawn_body_counter_server("sdk-received").await;
  let buffered_wasm = build_sdk_http_component(
    "sdk-http-buffered-guest",
    r#"
use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response, Scheme, send};

struct MyHandler;
impl HttpHandler for MyHandler {
  type Response = Response;
  fn handle(req: Request) -> Response {
    if req.path() == "/proxy-large" {
      let target = req.header_value("x-target").unwrap_or("127.0.0.1:80");
      let out = Request::post("/upload").scheme(Scheme::Http).authority(target).body(vec![b'A'; 65_536]);
      match send(&out) {
        Ok(resp) => Response::new(resp.status, resp.body),
        Err(err) => Response::internal_error(err.to_string()),
      }
    } else if req.path() == "/proxy-full-url" {
      let target = req.header_value("x-target").unwrap_or("127.0.0.1:80");
      let out = Request::post(format!("http://{target}/upload?mode=full#frag")).body(b"full-url-payload".to_vec());
      match send(&out) {
        Ok(resp) => Response::new(resp.status, resp.body),
        Err(err) => Response::internal_error(err.to_string()),
      }
    } else {
      Response::text(format!("echo:{}", req.path()))
    }
  }
}
cordis_package_sdk::export_http_handler!(MyHandler);
"#,
  );
  let streaming_wasm = build_sdk_http_component(
    "sdk-http-streaming-guest",
    r#"
use cordis_package_sdk::wasi_http::{HttpError, ResponseWriter, StreamingHttpHandler, StreamingRequest};

struct MyStreamHandler;
impl StreamingHttpHandler for MyStreamHandler {
  fn handle(mut req: StreamingRequest, res: ResponseWriter) -> Result<(), HttpError> {
    if req.path() == "/echo-body" {
      let body = req.body.read_to_end(1024 * 1024)?;
      let mut writer = res.start(200, vec![])?;
      writer.write_chunk(&body)?;
      return writer.finish();
    }
    let mut writer = res.start(200, vec![("x-streamed".into(), req.path().into())])?;
    writer.write_str("part-1:")?;
    writer.write_str("part-2")?;
    writer.finish()
  }
}
cordis_package_sdk::export_streaming_http_handler!(MyStreamHandler);
"#,
  );
  let (full_url_authority, full_url_task) = spawn_tcp_server(1, |_, mut sock| async move {
    let (raw, header_end) = read_http_headers(&mut sock).await;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let first_line = head.lines().next().unwrap_or("");
    assert_eq!(first_line, "POST /upload?mode=full HTTP/1.1", "expected parsed path+query without fragment, got: {first_line}");
    let reply = b"full-url-ok";
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
    sock.write_all(resp.as_bytes()).await.expect("write resp head");
    sock.write_all(reply).await.expect("write resp body");
  })
  .await;
  let ctx = Context::new();
  let loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 256 * 1024, ..Default::default() }, [format!("http://{authority}"), format!("http://{full_url_authority}")]);
  let (f_buf, h_buf) = mount_loaded(&ctx, &loader, "sdk-http-buffered-guest", buffered_wasm).await.expect("mount buffered sdk component");
  let echo_resp = h_buf.handle_wasi_http_request(wasi_get_request("localhost", "/hello")).await.expect("echo ok");
  assert_eq!((echo_resp.status, echo_resp.body.as_slice()), (200, b"echo:/hello".as_slice()));
  let oversized_stream = stream::iter(vec![Ok::<cordis_http::Bytes, cordis_http::HttpError>(cordis_http::Bytes::from(vec![b'x'; 128])), Ok(cordis_http::Bytes::from(vec![b'y'; 128]))]);
  let too_large_buf =
    h_buf.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/hello", Box::pin(oversized_stream), 100, None)).await.expect("buffered oversized streamed req returns 413");
  assert_eq!(too_large_buf.status, 413, "expected HTTP 413 for oversized streamed body in buffered SDK handler");
  assert_eq!(collect_stream_body(too_large_buf.body).await, b"HTTP request body exceeds limit of 100 bytes");
  let mut large_req = wasi_get_request("localhost", "/proxy-large");
  large_req.headers.push(("x-target".into(), authority.into_bytes()));
  let large_resp = tokio::time::timeout(Duration::from_secs(5), h_buf.handle_wasi_http_request(large_req)).await.expect("sdk send_outgoing >16 KiB must not deadlock").expect("proxy-large ok");
  assert_eq!((large_resp.status, large_resp.body.as_slice()), (200, b"sdk-received:65536".as_slice()));
  server_task.await.expect("server done");
  let mut full_url_req = wasi_get_request("localhost", "/proxy-full-url");
  full_url_req.headers.push(("x-target".into(), full_url_authority.into_bytes()));
  let full_url_resp = tokio::time::timeout(Duration::from_secs(5), h_buf.handle_wasi_http_request(full_url_req)).await.expect("full-url request must complete").expect("proxy-full-url ok");
  assert_eq!((full_url_resp.status, full_url_resp.body.as_slice()), (200, b"full-url-ok".as_slice()));
  full_url_task.await.expect("full-url server done");
  f_buf.dispose().await.expect("dispose buffered");
  let (f_str, h_str) = mount_loaded(&ctx, &default_loader(), "sdk-http-streaming-guest", streaming_wasm).await.expect("mount streaming sdk component");
  let stream_resp = h_str.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/sse", 1024)).await.expect("streaming sdk resp");
  assert_eq!((stream_resp.status, collect_stream_body(stream_resp.body).await.as_slice()), (200, b"part-1:part-2".as_slice()));
  let oversized_stream2 = stream::iter(vec![Ok::<cordis_http::Bytes, cordis_http::HttpError>(cordis_http::Bytes::from(vec![b'x'; 128])), Ok(cordis_http::Bytes::from(vec![b'y'; 128]))]);
  let too_large_str =
    h_str.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/echo-body", Box::pin(oversized_stream2), 100, None)).await.expect("streaming oversized req returns 413");
  assert_eq!(too_large_str.status, 413, "expected HTTP 413 for oversized streamed body in streaming SDK handler");
  assert_eq!(collect_stream_body(too_large_str.body).await, b"HTTP request body exceeds limit of 100 bytes");
  f_str.dispose().await.expect("dispose streaming");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_streaming_observer_records_invocations_on_trap_and_client_disconnect() {
  use futures_util::{StreamExt, stream};
  let (trap_wasm, ctx, trap_obs) = (compile_wasi_http_component("stream-trap-obs", WasiHttpWatSpec { body: "(unreachable)", ..Default::default() }), Context::new(), WasmPluginObserver::new());
  let trap_comp = default_loader().load_bytes("stream-trap-obs", trap_wasm, ComponentOptions::new().with_observer(trap_obs.clone())).await.expect("load trap");
  let trap_fiber = ctx.use_component(trap_comp).expect("mount trap");
  trap_fiber.await_active().await.expect("active trap");
  let trap_handle = trap_obs.latest_handle().expect("trap handle");
  let trap_res = trap_handle.handle_wasi_http_request_streaming(wasi_streaming_request("GET", "/trap", Box::pin(stream::empty()), 1024, None)).await;
  let trap_err = trap_res.err().expect("trapping streaming guest must return Err");
  assert!(
    trap_err.context().and_then(|c| c.trap.as_ref()) == Some(&WasmTrapKind::Unreachable) || trap_err.to_string().contains("unreachable"),
    "expected Unreachable trap error for trapping streaming guest, got: {trap_err:?}"
  );
  let trap_snap = trap_obs.snapshot();
  assert_eq!(trap_snap.invocation_count, 1, "streaming trap must record invocation in observer");
  assert_eq!(trap_snap.error_count, 1, "streaming trap must record error in observer");
  trap_fiber.dispose().await.expect("dispose trap");
  let infinite_wasm = compile_wasi_http_component(
    "stream-disconnect-obs",
    WasiHttpWatSpec {
      data: r#"(data (i32.const 1024) "ping")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "outparam-set"],
      body: r#"(local $resp i32) (local $body i32) (local $stream i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052))) (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (loop $forever (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 4) (i32.const 2048)) (br $forever))"#,
      ..Default::default()
    },
  );
  let disc_obs = WasmPluginObserver::new();
  let disc_loader = permissive_loader(WasmResourceLimits { max_concurrent_instances: Some(1), max_call_duration: Some(Duration::from_secs(10)), initial_fuel: None, ..Default::default() });
  let disc_comp = disc_loader.load_bytes("stream-disconnect-obs", infinite_wasm, ComponentOptions::new().with_observer(disc_obs.clone())).await.expect("load sse");
  let disc_fiber = ctx.use_component(disc_comp).expect("mount sse");
  disc_fiber.await_active().await.expect("active sse");
  let disc_handle = disc_obs.latest_handle().expect("sse handle");
  let mut stream_resp = disc_handle.handle_wasi_http_request_streaming(wasi_streaming_request("GET", "/sse", Box::pin(stream::empty()), 1024, None)).await.expect("streaming response head");
  let first = stream_resp.body.next().await.expect("first chunk").expect("chunk ok");
  assert_eq!(&first[..], b"ping");
  drop(stream_resp);
  tokio::time::timeout(Duration::from_secs(5), async {
    while disc_obs.snapshot().invocation_count == 0 {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("client disconnect must still record invocation in observer");
  assert_eq!(disc_obs.snapshot().invocation_count, 1);
  disc_fiber.dispose().await.expect("dispose sse");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_error_code_maps_stream_errors_and_returns_none_for_non_http() {
  use cordis_http::{Bytes, HttpError};
  use cordis_package_wasm::WasmWasiPreopenDir;
  use futures_util::stream;
  let incoming_probe_wasm = compile_wasi_http_component(
    "http-error-code-incoming",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      imports: &[
        "fields-new", "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "http-error-code", "io-err-drop", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish",
        "outparam-set", "stream-write", "stream-drop",
      ],
      body: r#"(local $ibody i32) (local $istream i32) (local $ioerr i32) (local $resp i32) (local $obody i32) (local $ostream i32) (call $req-consume (local.get $req) (i32.const 2048)) (local.set $ibody (i32.load (i32.const 2052))) (call $in-body-stream (local.get $ibody) (i32.const 2048)) (local.set $istream (i32.load (i32.const 2052))) (block $done (loop $drain (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2048)) (br_if $done (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))) (br $drain))) (if (i32.and (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0))) (then (local.set $ioerr (i32.load (i32.const 2056))) (call $http-error-code (local.get $ioerr) (i32.const 2200)) (call $io-err-drop (local.get $ioerr)) (i32.store8 (i32.const 3000) (i32.load8_u (i32.const 2200))) (i32.store8 (i32.const 3001) (i32.load8_u (i32.const 2208))) (i32.store8 (i32.const 3002) (i32.load8_u (i32.const 2216))) (i32.store8 (i32.const 3003) (i32.const 0)) (i64.store (i32.const 3004) (i64.load (i32.const 2224)))) (else (i32.store8 (i32.const 3000) (i32.const 255)))) (call $in-stream-drop (local.get $istream)) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 2400)) (local.set $obody (i32.load (i32.const 2404))) (call $body-write (local.get $obody) (i32.const 2400)) (local.set $ostream (i32.load (i32.const 2404))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $ostream) (i32.const 3000) (i32.const 12) (i32.const 2400)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let (f_in, h_in) = mount_loaded(&ctx, &default_loader(), "http-error-code-incoming", incoming_probe_wasm).await.expect("mount incoming probe");
  let overflow_resp = h_in
    .handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/overflow", Box::pin(stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"12345678"))])), 4, None))
    .await
    .expect("overflow response");
  let overflow_probe = collect_stream_body(overflow_resp.body).await;
  assert_eq!(overflow_probe.len(), 12);
  assert_eq!((overflow_probe[0], overflow_probe[1], overflow_probe[2]), (1, 17, 1), "expected Some(HttpRequestBodySize(Some(4))), got {overflow_probe:?}");
  assert_eq!(u64::from_le_bytes(overflow_probe[4..12].try_into().unwrap()), 4);
  let timeout_resp = h_in
    .handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/timeout", Box::pin(stream::pending::<Result<Bytes, HttpError>>()), 1024, Some(Duration::from_millis(25))))
    .await
    .expect("timeout response");
  let timeout_probe = collect_stream_body(timeout_resp.body).await;
  assert_eq!((timeout_probe[0], timeout_probe[1]), (1, 9), "expected Some(ConnectionReadTimeout), got {timeout_probe:?}");
  let empty_chunks = (0..128).map(|_| Ok::<Bytes, HttpError>(Bytes::new())).collect::<Vec<_>>();
  let proto_resp = h_in.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/empty-chunks", Box::pin(stream::iter(empty_chunks)), 1024, None)).await.expect("proto response");
  let proto_probe = collect_stream_body(proto_resp.body).await;
  assert_eq!((proto_probe[0], proto_probe[1]), (1, 35), "expected Some(HttpProtocolError), got {proto_probe:?}");
  f_in.dispose().await.expect("dispose incoming probe");
  let (chunk_auth, chunk_task) = spawn_tcp_server(1, move |_, mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await;
    let _ = sock.read(&mut buf).await;
  })
  .await;
  let out_timeout_data = format!(r#"(data (i32.const 1024) "{chunk_auth}") (data (i32.const 1280) "/slow-stream")"#);
  let out_timeout_body = format!(
    r#"(local $oreq i32) (local $opts i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $ibody i32) (local $istream i32) (local $ioerr i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 12))) (local.set $opts (call $opt-new)) (drop (call $opt-set-between-bytes (local.get $opts) (i32.const 1) (i64.const 30000000))) (call $oh-handle (local.get $oreq) (i32.const 1) (local.get $opts) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2304)) (local.set $iresp (i32.load (i32.const 2328))) (call $in-resp-consume (local.get $iresp) (i32.const 2560)) (local.set $ibody (i32.load (i32.const 2564))) (call $in-body-stream (local.get $ibody) (i32.const 2600)) (local.set $istream (i32.load (i32.const 2604))) (block $done (loop $drain (call $in-stream-read (local.get $istream) (i64.const 64) (i32.const 2700)) (br_if $done (i32.ne (i32.load8_u (i32.const 2700)) (i32.const 0))) (br $drain))) (if (i32.and (i32.eq (i32.load8_u (i32.const 2700)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2704)) (i32.const 0))) (then (local.set $ioerr (i32.load (i32.const 2708))) (call $http-error-code (local.get $ioerr) (i32.const 2800)) (call $io-err-drop (local.get $ioerr)) (i32.store8 (i32.const 3000) (i32.load8_u (i32.const 2800))) (i32.store8 (i32.const 3001) (i32.load8_u (i32.const 2808)))) (else (i32.store8 (i32.const 3000) (i32.const 255)))) (call $in-stream-drop (local.get $istream)) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 3100)) (local.set $obody (i32.load (i32.const 3104))) (call $body-write (local.get $obody) (i32.const 3100)) (local.set $ostream (i32.load (i32.const 3104))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $ostream) (i32.const 3000) (i32.const 2) (i32.const 3200)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))"#,
    chunk_auth.len()
  );
  let out_timeout_wasm = compile_wasi_http_component(
    "http-error-code-outbound-timeout",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &out_timeout_data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "opt-new", "opt-set-between-bytes", "oh-handle", "fut-sub", "poll-block", "poll-drop",
        "fut-get", "in-resp-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "http-error-code", "io-err-drop", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish",
        "outparam-set", "stream-write", "stream-drop",
      ],
      body: &out_timeout_body,
      ..Default::default()
    },
  );
  let out_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{chunk_auth}")]);
  let (f_out, h_out) = mount_loaded(&ctx, &out_loader, "http-error-code-out-timeout", out_timeout_wasm).await.expect("mount out timeout");
  let out_resp = tokio::time::timeout(Duration::from_secs(5), h_out.handle_wasi_http_request(wasi_get_request("localhost", "/"))).await.expect("must not hang").expect("out timeout resp");
  assert_eq!(out_resp.body.as_slice(), &[1, 33], "expected Some(HttpResponseTimeout), got {:?}", out_resp.body);
  f_out.dispose().await.expect("dispose out timeout");
  chunk_task.abort();
  let _ = chunk_task.await;
  let out_body_overflow_wasm = compile_wasi_http_component(
    "http-error-code-out-body-overflow",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      data: r#"(data (i32.const 1024) "12345678")"#,
      imports: &["fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop", "http-error-code", "io-err-drop"],
      body: r#"(local $resp i32) (local $resp2 i32) (local $obody i32) (local $ostream i32) (local $ioerr i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $obody (i32.load (i32.const 2052))) (call $body-write (local.get $obody) (i32.const 2048)) (local.set $ostream (i32.load (i32.const 2052))) (call $stream-write (local.get $ostream) (i32.const 1024) (i32.const 4) (i32.const 2048)) (call $stream-write (local.get $ostream) (i32.const 1028) (i32.const 4) (i32.const 2048)) (local.set $resp2 (call $resp-new (call $fields-new))) (if (i32.and (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0))) (then (local.set $ioerr (i32.load (i32.const 2056))) (call $http-error-code (local.get $ioerr) (i32.const 2200)) (call $io-err-drop (local.get $ioerr)) (if (i32.and (i32.and (i32.eq (i32.load8_u (i32.const 2200)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2208)) (i32.const 28))) (i32.and (i32.eq (i32.load8_u (i32.const 2216)) (i32.const 1)) (i64.eq (i64.load (i32.const 2224)) (i64.const 4)))) (then (drop (call $resp-set-status (local.get $resp2) (i32.const 204)))) (else (drop (call $resp-set-status (local.get $resp2) (i32.const 500)))))) (else (drop (call $resp-set-status (local.get $resp2) (i32.const 502))))) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp2) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let small_loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 4, ..Default::default() });
  let (f_ovf, h_ovf) = mount_loaded(&ctx, &small_loader, "http-error-code-out-ovf", out_body_overflow_wasm).await.expect("mount out ovf");
  let ovf_resp = h_ovf.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("out ovf resp");
  assert_eq!(ovf_resp.status, 204, "expected guest to observe Some(HttpResponseBodySize(Some(4)))");
  f_ovf.dispose().await.expect("dispose out ovf");
  let tmp_dir = TempDir::new("http-error-code-fs");
  std::fs::write(tmp_dir.path().join("f.txt"), b"hi").expect("write f.txt");
  let extra_imports = common::wasi_fs_imports_wat(true);
  let non_http_wasm = compile_wasi_http_component(
    "http-error-code-non-http",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      data: r#"(data (i32.const 1024) "f.txt")"#,
      imports: &[
        "fields-new", "in-stream-read", "in-stream-drop", "http-error-code", "io-err-drop", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write",
        "stream-drop",
      ],
      extra_imports: &extra_imports,
      extra_aliases: "\n  (alias export $fp \"get-directories\" (func $get-dirs))\n  (alias export $ft \"[method]descriptor.open-at\" (func $open-at))\n  (alias export $ft \"[method]descriptor.read-via-stream\" (func $read-via-stream))",
      extra_lowers: "\n  (core func $c-get-dirs (canon lower (func $get-dirs) (memory $memory) (realloc $realloc)))\n  (core func $c-open-at (canon lower (func $open-at) (memory $memory) (realloc $realloc)))\n  (core func $c-read-via-stream (canon lower (func $read-via-stream) (memory $memory)))\n  (core func $c-desc-drop (canon resource.drop $d))",
      extra_core_imports: "\n    (import \"env\" \"get-dirs\" (func $get-dirs (param i32)))\n    (import \"env\" \"open-at\" (func $open-at (param i32 i32 i32 i32 i32 i32 i32)))\n    (import \"env\" \"read-via-stream\" (func $read-via-stream (param i32 i64 i32)))\n    (import \"env\" \"desc-drop\" (func $desc-drop (param i32)))",
      extra_env_exports: "\n      (export \"get-dirs\" (func $c-get-dirs))\n      (export \"open-at\" (func $c-open-at))\n      (export \"read-via-stream\" (func $c-read-via-stream))\n      (export \"desc-drop\" (func $c-desc-drop))",
      body: r#"(local $dir i32) (local $fd i32) (local $istream i32) (local $ioerr i32) (local $resp i32) (local $obody i32) (local $ostream i32) (call $get-dirs (i32.const 2048)) (local.set $dir (i32.load (i32.load (i32.const 2048)))) (call $open-at (local.get $dir) (i32.const 1) (i32.const 1024) (i32.const 5) (i32.const 0) (i32.const 1) (i32.const 2080)) (local.set $fd (i32.load (i32.const 2084))) (call $read-via-stream (local.get $fd) (i64.const -1) (i32.const 2100)) (local.set $istream (i32.load (i32.const 2104))) (call $in-stream-read (local.get $istream) (i64.const 16) (i32.const 2200)) (if (i32.and (i32.eq (i32.load8_u (i32.const 2200)) (i32.const 1)) (i32.eq (i32.load8_u (i32.const 2204)) (i32.const 0))) (then (local.set $ioerr (i32.load (i32.const 2208))) (call $http-error-code (local.get $ioerr) (i32.const 2304)) (call $io-err-drop (local.get $ioerr)) (i32.store8 (i32.const 3000) (i32.load8_u (i32.const 2304)))) (else (i32.store8 (i32.const 3000) (i32.const 255)))) (call $in-stream-drop (local.get $istream)) (call $desc-drop (local.get $fd)) (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.const 200))) (call $resp-body (local.get $resp) (i32.const 2400)) (local.set $obody (i32.load (i32.const 2404))) (call $body-write (local.get $obody) (i32.const 2400)) (local.set $ostream (i32.load (i32.const 2404))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $stream-write (local.get $ostream) (i32.const 3000) (i32.const 1) (i32.const 2504)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2504))"#,
      ..Default::default()
    },
  );
  let fs_loader = default_loader().with_wasi_policy(WasmWasiPolicy::bounded_logger().with_preopened_dir(WasmWasiPreopenDir::read_only(tmp_dir.path().to_string_lossy(), "/mnt")));
  let (f_fs, h_fs) = mount_loaded(&ctx, &fs_loader, "http-error-code-non-http", non_http_wasm).await.expect("mount non-http");
  let fs_resp = h_fs.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("non-http resp");
  assert_eq!(fs_resp.body.as_slice(), &[0], "non-HTTP IoError must map to None (0), got {:?}", fs_resp.body);
  f_fs.dispose().await.expect("dispose non-http");
}
#[tokio::test]
async fn wasi_http_streaming_forbidden_and_oversized_headers_preserve_outparam_500_fallback() {
  let wasm = build_sdk_http_component(
    "sdk-stream-header-fallback",
    r#"
use cordis_package_sdk::wasi_http::{HttpError, ResponseWriter, StreamingHttpHandler, StreamingRequest};

struct BadHeaderStreamHandler;
impl StreamingHttpHandler for BadHeaderStreamHandler {
  fn handle(req: StreamingRequest, res: ResponseWriter) -> Result<(), HttpError> {
    let headers = match req.path() {
      "/forbidden" => vec![("connection".into(), "close".into())],
      "/oversized" => vec![("x-".repeat(200), "1".into())],
      _ => vec![("x-ok".into(), "1".into())],
    };
    let mut writer = res.start(200, headers)?;
    writer.write_str("ok")?;
    writer.finish()
  }
}
cordis_package_sdk::export_streaming_http_handler!(BadHeaderStreamHandler);
"#,
  );
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &default_loader(), "sdk-stream-header-fallback", wasm).await.expect("mount");
  for path in ["/forbidden", "/oversized"] {
    let resp = handle.handle_wasi_http_request(wasi_get_request("localhost", path)).await.unwrap_or_else(|e| panic!("path {path} must return 500 fallback, not protocol error: {e}"));
    assert_eq!(resp.status, 500, "path {path} should produce 500 fallback response");
  }
  let ok_resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/ok")).await.expect("valid request");
  assert_eq!((ok_resp.status, ok_resp.body.as_slice()), (200, b"ok".as_slice()));
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_http_outbound_connect_and_first_byte_timeout_budgeting() {
  let (req_arrived, release_resp) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ra_srv, rr_srv) = (Arc::clone(&req_arrived), Arc::clone(&release_resp));
  let (authority, server_task) = spawn_tcp_server(2, move |_, mut sock| {
    let (ra, rr) = (Arc::clone(&ra_srv), Arc::clone(&rr_srv));
    async move {
      let mut buf = [0u8; 1024];
      let _ = sock.read(&mut buf).await;
      ra.notify_one();
      tokio::time::timeout(Duration::from_secs(60), rr.notified()).await.expect("release response");
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;
  let build_probe = |setter: &str, ns: u64| {
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/budget")"#);
    let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
    imports.extend(["opt-new", setter]);
    let body = format!(
      r#"(local $oreq i32) (local $opt i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7))) (local.set $opt (call $opt-new)) (drop (call ${setter} (local.get $opt) (i32.const 1) (i64.const {ns}))) (call $oh-handle (local.get $oreq) (i32.const 1) (local.get $opt) (i32.const 2048)) (local.set $fut (i32.load (i32.const 2056))) (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (local.set $resp (call $resp-new (call $fields-new))) (drop (call $resp-set-status (local.get $resp) (i32.add (i32.const 500) (i32.load8_u (i32.const 2072))))) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
      auth_len = authority.len()
    );
    compile_wasi_http_component(setter, WasiHttpWatSpec { pages: 2, bump_start: 16384, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() })
  };
  let (ctx, limits) = (Context::new(), WasmResourceLimits { max_outbound_http_timeout_ms: 60_000, max_call_duration: Some(Duration::from_secs(60)), ..Default::default() });
  let (loader, connect_wasm) = (outbound_loader(limits, [format!("http://{authority}")]), build_probe("opt-set-connect", 25_000_000_000));
  let (f1, h1) = mount_loaded(&ctx, &loader, "connect-25s", connect_wasm).await.expect("mount connect-25s");
  let arrived = req_arrived.notified();
  tokio::pin!(arrived);
  arrived.as_mut().enable();
  let req_task = tokio::spawn(async move { h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
  tokio::time::timeout(Duration::from_secs(3), arrived).await.expect("request arrived");
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(15)).await;
  tokio::time::resume();
  release_resp.notify_one();
  let resp = tokio::time::timeout(Duration::from_secs(3), req_task).await.expect("completed").expect("join").expect("connect 25s should not abort at 10s");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));
  f1.dispose().await.expect("dispose f1");
  let fb_wasm = build_probe("opt-set-first-byte", 500_000_000);
  let (f2, h2) = mount_loaded(&ctx, &loader, "first-byte-500ms", fb_wasm).await.expect("mount fb-500ms");
  let arrived2 = req_arrived.notified();
  tokio::pin!(arrived2);
  arrived2.as_mut().enable();
  let req_task2 = tokio::spawn(async move { h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await });
  tokio::time::timeout(Duration::from_secs(3), arrived2).await.expect("request 2 arrived");
  tokio::time::pause();
  tokio::time::advance(Duration::from_millis(600)).await;
  tokio::time::resume();
  let resp2 = tokio::time::timeout(Duration::from_secs(3), req_task2).await.expect("completed 2").expect("join 2").expect("guest returns mapped error status");
  assert!(resp2.status >= 500, "expected timeout error mapped to >= 500, got {}", resp2.status);
  release_resp.notify_one();
  f2.dispose().await.expect("dispose f2");
  server_task.await.expect("server join");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_pre_handle_request_body_buffering_overflow_and_streaming() {
  async fn spawn_body_echo_server(max_conns: usize) -> (String, tokio::task::JoinHandle<()>) {
    spawn_tcp_server(max_conns, move |_, mut sock| async move {
      let (raw, header_end) = read_http_headers(&mut sock).await;
      let head = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
      let mut body = raw[header_end..].to_vec();
      let mut buf = [0u8; 4096];
      let decoded = if head.contains("transfer-encoding: chunked") {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
          let n = sock.read(&mut buf).await.expect("read chunked body");
          if n == 0 {
            break;
          }
          body.extend_from_slice(&buf[..n]);
        }
        let mut out = Vec::new();
        let mut cur = body.as_slice();
        while let Some(pos) = cur.windows(2).position(|w| w == b"\r\n") {
          let sz = usize::from_str_radix(std::str::from_utf8(&cur[..pos]).expect("hex").trim(), 16).expect("hex size");
          cur = &cur[pos + 2..];
          if sz == 0 {
            break;
          }
          out.extend_from_slice(&cur[..sz]);
          cur = &cur[sz + 2..];
        }
        out
      } else {
        let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
        while body.len() < cl {
          let n = sock.read(&mut buf).await.expect("read body");
          if n == 0 {
            break;
          }
          body.extend_from_slice(&buf[..n]);
        }
        body.truncate(cl);
        body
      };
      let resp_head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", decoded.len());
      sock.write_all(resp_head.as_bytes()).await.expect("write resp head");
      sock.write_all(&decoded).await.expect("write resp body");
    })
    .await
  }
  fn build_chunked_post_wasm(authority: &str, path: &str, pre_chunks: u32, post_chunks: u32) -> Vec<u8> {
    let chunks_data: String = (0..12).map(|i| format!("chunk{i:02}!")).collect();
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}") (data (i32.const 1536) "{chunks_data}")"#);
    let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
    imports.extend(["out-req-set-method", "out-req-body"]);
    let pre_loop = if pre_chunks > 0 {
      format!(
        r#"(loop $pre (call $stream-write (local.get $req_stream) (i32.add (i32.const 1536) (i32.mul (local.get $i) (i32.const 8))) (i32.const 8) (i32.const 2048)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $pre (i32.lt_u (local.get $i) (i32.const {pre_chunks}))))"#
      )
    } else {
      String::new()
    };
    let handle_and_finish = if post_chunks == 0 {
      r#"(call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056)))"#        .to_owned()
    } else {
      let total = pre_chunks + post_chunks;
      format!(
        r#"(call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) (local.set $fut (i32.load (i32.const 2056))) (loop $post (call $stream-write (local.get $req_stream) (i32.add (i32.const 1536) (i32.mul (local.get $i) (i32.const 8))) (i32.const 8) (i32.const 2048)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $post (i32.lt_u (local.get $i) (i32.const {total})))) (call $stream-drop (local.get $req_stream)) (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return)))"#
      )
    };
    let body = format!(
      r#"(local $i i32) (local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local.set $oreq (call $out-req-new (call $fields-new))) (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len}))) (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len}))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (local.set $req_body (i32.load (i32.const 2052))) (call $body-write (local.get $req_body) (i32.const 2048)) (local.set $req_stream (i32.load (i32.const 2052))) {pre_loop} {handle_and_finish} (local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (return))) {FORWARD_UPSTREAM_BODY_WAT}"#,
      auth_len = authority.len(),
      path_len = path.len(),
    );
    compile_wasi_http_component("chunked-post", WasiHttpWatSpec { pages: 2, bump_start: 8192, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() })
  }
  let ctx = Context::new();
  let (authority, server_task) = spawn_body_echo_server(3).await;
  let expected_10: Vec<u8> = (0..10).flat_map(|i| format!("chunk{i:02}!").into_bytes()).collect();
  let expected_12: Vec<u8> = (0..12).flat_map(|i| format!("chunk{i:02}!").into_bytes()).collect();
  let exact_loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 80, ..Default::default() }, [format!("http://{authority}")]);
  let (f_pre, h_pre) = mount_loaded(&ctx, &exact_loader, "pre-handle-10", build_chunked_post_wasm(&authority, "/pre", 10, 0)).await.expect("mount pre-handle-10");
  let pre_resp = tokio::time::timeout(Duration::from_secs(5), h_pre.handle_wasi_http_request(wasi_get_request("localhost", "/")))
    .await
    .expect("pre-handle > 8 chunks must not deadlock")
    .expect("pre-handle 10 chunks should succeed");
  assert_eq!((pre_resp.status, pre_resp.body.as_slice()), (200, expected_10.as_slice()));
  f_pre.dispose().await.expect("dispose pre");
  let small_loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }, [format!("http://{authority}")]);
  let (f_ovf, h_ovf) = mount_loaded(&ctx, &small_loader, "pre-handle-overflow", build_chunked_post_wasm(&authority, "/ovf", 10, 0)).await.expect("mount pre-handle-overflow");
  let ovf_err = tokio::time::timeout(Duration::from_secs(5), h_ovf.handle_wasi_http_request(wasi_get_request("localhost", "/"))).await.expect("pre-handle overflow must not deadlock").unwrap_err();
  assert!(ovf_err.to_string().contains("HttpRequestBodySize"), "expected HttpRequestBodySize error, got: {ovf_err}");
  f_ovf.dispose().await.expect("dispose ovf");
  let stream_loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 256, ..Default::default() }, [format!("http://{authority}")]);
  let (f_hyb, h_hyb) = mount_loaded(&ctx, &stream_loader, "hybrid-stream", build_chunked_post_wasm(&authority, "/hybrid", 6, 6)).await.expect("mount hybrid");
  let hyb_resp = tokio::time::timeout(Duration::from_secs(5), h_hyb.handle_wasi_http_request(wasi_get_request("localhost", "/")))
    .await
    .expect("hybrid pre+post-handle streaming must not deadlock")
    .expect("hybrid streaming should succeed");
  assert_eq!((hyb_resp.status, hyb_resp.body.as_slice()), (200, expected_12.as_slice()));
  f_hyb.dispose().await.expect("dispose hybrid");
  let (f_post, h_post) = mount_loaded(&ctx, &stream_loader, "post-handle-stream", build_chunked_post_wasm(&authority, "/post", 0, 10)).await.expect("mount post-handle");
  let post_resp = tokio::time::timeout(Duration::from_secs(5), h_post.handle_wasi_http_request(wasi_get_request("localhost", "/")))
    .await
    .expect("pure post-handle streaming must not deadlock")
    .expect("pure post-handle streaming should succeed");
  assert_eq!((post_resp.status, post_resp.body.as_slice()), (200, expected_10.as_slice()));
  f_post.dispose().await.expect("dispose post");
  server_task.await.expect("echo server join");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_minimal_profile_enforces_host_heap_budget_string_caps_and_host_calls() {
  use cordis_package_wasm::WasmResourceProfile;
  let (min_limits, std_limits) = (WasmResourceLimits::from_profile(WasmResourceProfile::Minimal), WasmResourceLimits::from_profile(WasmResourceProfile::Standard));
  let poly_limits = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);
  assert_eq!(min_limits.max_wasi_http_host_bytes, 4 * 1024 * 1024);
  assert_eq!(std_limits.max_wasi_http_host_bytes, 16 * 1024 * 1024);
  assert_eq!(poly_limits.max_wasi_http_host_bytes, 32 * 1024 * 1024);
  let mut zero_budget = min_limits.clone();
  zero_budget.max_wasi_http_host_bytes = 0;
  let zero_err = zero_budget.validate().unwrap_err().to_string();
  assert!(zero_err.contains("max_wasi_http_host_bytes"), "expected max_wasi_http_host_bytes validation error, got: {zero_err}");
  let clamped = poly_limits.clamp_to(&min_limits);
  assert_eq!(clamped.max_wasi_http_host_bytes, min_limits.max_wasi_http_host_bytes);
  let ctx = Context::new();
  let string_caps_wasm = compile_wasi_http_component(
    "string-caps",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "/") (data (i32.const 2048) "a")"#,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "resp-new", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write",
        "stream-drop",
      ],
      body: r#"(local $oreq i32) (local $i i32) (local $ok i32) (local $resp i32) (local $obody i32) (local $ostream i32) (i32.store8 (i32.const 4096) (i32.const 47)) (local.set $i (i32.const 1)) (loop $fill (i32.store8 (i32.add (i32.const 4096) (local.get $i)) (i32.const 97)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $fill (i32.lt_u (local.get $i) (i32.const 8194)))) (local.set $oreq (call $out-req-new (call $fields-new))) (local.set $ok (i32.const 1)) (if (i32.ne (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 4096) (i32.const 8192)) (i32.const 0)) (then (local.set $ok (i32.const 0)))) (if (i32.ne (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 4096) (i32.const 8193)) (i32.const 1)) (then (local.set $ok (i32.const 0)))) (if (i32.ne (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 4097) (i32.const 256)) (i32.const 0)) (then (local.set $ok (i32.const 0)))) (if (i32.ne (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 4097) (i32.const 257)) (i32.const 1)) (then (local.set $ok (i32.const 0)))) (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 2) (i32.const 4097) (i32.const 16)) (i32.const 0)) (then (local.set $ok (i32.const 0)))) (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 2) (i32.const 4097) (i32.const 17)) (i32.const 1)) (then (local.set $ok (i32.const 0)))) (i32.store8 (i32.const 3000) (i32.add (i32.const 48) (local.get $ok))) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2400)) (local.set $obody (i32.load (i32.const 2404))) (call $body-write (local.get $obody) (i32.const 2400)) (local.set $ostream (i32.load (i32.const 2404))) (call $stream-write (local.get $ostream) (i32.const 3000) (i32.const 1) (i32.const 2400)) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400)) (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let (f_caps, h_caps) =
    mount_loaded(&ctx, &permissive_loader(min_limits.clone()).with_allowed_outbound_hosts(["http://example.com"]).unwrap(), "string-caps", string_caps_wasm).await.expect("mount string-caps");
  let caps_resp = h_caps.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("string-caps ok");
  assert_eq!(caps_resp.body.as_slice(), b"1", "all string cap boundary checks must pass");
  f_caps.dispose().await.expect("dispose string-caps");
  let budget_wasm = compile_wasi_http_component(
    "heap-budget",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "x-big")"#,
      imports: &["fields-new", "fields-has", "req-headers", "resp-new", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"(local $is_big i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local $w_tag i32) (local.set $is_big (call $fields-has (call $req-headers (local.get $req)) (i32.const 1024) (i32.const 5))) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2400)) (local.set $obody (i32.load (i32.const 2404))) (call $body-write (local.get $obody) (i32.const 2400)) (local.set $ostream (i32.load (i32.const 2404))) (if (local.get $is_big) (then (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 3000) (i32.const 2400)) (local.set $w_tag (i32.load8_u (i32.const 2400))) (if (i32.eqz (local.get $w_tag)) (then (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 3000) (i32.const 2400)) (local.set $w_tag (i32.load8_u (i32.const 2400)))))) (else (call $stream-write (local.get $ostream) (i32.const 4096) (i32.const 512) (i32.const 2400)) (local.set $w_tag (i32.load8_u (i32.const 2400))))) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400)) (if (i32.ne (local.get $w_tag) (i32.const 0)) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.const 39) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))) (else (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))"#,
      ..Default::default()
    },
  );
  let mut tight_budget = min_limits.clone();
  tight_budget.max_wasi_http_host_bytes = 4096;
  let (f_bud, h_bud) = mount_loaded(&ctx, &permissive_loader(tight_budget), "heap-budget", budget_wasm).await.expect("mount heap-budget");
  let mut big_req = wasi_get_request("localhost", "/big");
  big_req.headers.push(("x-big".into(), b"1".to_vec()));
  let big_err = h_bud.handle_wasi_http_request(big_req).await.unwrap_err();
  assert!(big_err.to_string().contains("WASI HTTP host heap budget exceeded"), "expected budget rejection on /big, got: {big_err}");
  let small_resp = h_bud.handle_wasi_http_request(wasi_get_request("localhost", "/small")).await.expect("small after big must succeed");
  assert_eq!(small_resp.body.len(), 512);
  f_bud.dispose().await.expect("dispose heap-budget");
  let one_byte_loop_wasm = compile_wasi_http_component(
    "one-byte-chunks",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      data: r#"(data (i32.const 1024) "x")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"(local $i i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local $failed i32) (local.set $resp (call $resp-new (call $fields-new))) (call $resp-body (local.get $resp) (i32.const 2400)) (local.set $obody (i32.load (i32.const 2404))) (call $body-write (local.get $obody) (i32.const 2400)) (local.set $ostream (i32.load (i32.const 2404))) (block $done (loop $w (call $stream-write (local.get $ostream) (i32.const 1024) (i32.const 1) (i32.const 2400)) (if (i32.ne (i32.load8_u (i32.const 2400)) (i32.const 0)) (then (local.set $failed (i32.const 1)) (br $done))) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $w (i32.lt_u (local.get $i) (i32.const 2000))))) (call $stream-drop (local.get $ostream)) (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400)) (if (local.get $failed) (then (call $outparam-set (local.get $out) (i32.const 1) (i32.const 39) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))) (else (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))"#,
      ..Default::default()
    },
  );
  let mut low_calls = min_limits.clone();
  low_calls.max_host_calls = Some(50);
  let (f_hc, h_hc) = mount_loaded(&ctx, &permissive_loader(low_calls), "low-host-calls", one_byte_loop_wasm.clone()).await.expect("mount low-host-calls");
  let hc_err = h_hc.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(hc_err.to_string().contains("WASM host call limit exceeded"), "OutputStream::write must enforce max_host_calls, got: {hc_err}");
  f_hc.dispose().await.expect("dispose low-host-calls");
  let mut coalesce_limits = min_limits;
  coalesce_limits.max_host_calls = Some(5000);
  coalesce_limits.max_wasi_http_host_bytes = 8192;
  let (f_coal, h_coal) = mount_loaded(&ctx, &permissive_loader(coalesce_limits), "coalesce-1b", one_byte_loop_wasm).await.expect("mount coalesce-1b");
  let coal_resp = h_coal.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("2000 x 1-byte coalesced writes must succeed under 8 KiB budget");
  assert_eq!(coal_resp.body.len(), 2000);
  assert!(coal_resp.body.iter().all(|&b| b == b'x'));
  f_coal.dispose().await.expect("dispose coalesce-1b");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_sdk_concurrent_multi_response_poll_wait_any_wait_all_and_drop() {
  let (release_slow_any, release_slow_all) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (slow_any_n, slow_all_n) = (Arc::clone(&release_slow_any), Arc::clone(&release_slow_all));
  let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind slow tcp server");
  let slow_auth = slow_listener.local_addr().expect("slow local_addr").to_string();
  let (slow_shutdown_tx, mut slow_shutdown_rx) = watch::channel(false);
  let slow_task = tokio::spawn(async move {
    let mut conns = Vec::new();
    let shut_template = slow_shutdown_rx.clone();
    loop {
      tokio::select! {
        accepted = slow_listener.accept() => {
          let Ok((mut sock, _)) = accepted else { break };
          let (any_n, all_n, mut shut_rx) = (Arc::clone(&slow_any_n), Arc::clone(&slow_all_n), shut_template.clone());
          conns.push(tokio::spawn(async move {
            let line = read_request_line(&mut sock).await;
            if line.starts_with(b"GET /s-any ") {
              tokio::select! {
                _ = any_n.notified() => {}
                _ = shut_rx.wait_for(|&s| s) => return,
              }
            } else if line.starts_with(b"GET /s-all ") {
              tokio::select! {
                _ = all_n.notified() => {}
                _ = shut_rx.wait_for(|&s| s) => return,
              }
            } else {
              return;
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow").await;
          }));
        }
        _ = slow_shutdown_rx.wait_for(|&s| s) => break,
      }
    }
    for conn in conns {
      let _ = conn.await;
    }
  });
  let fast_notify = Arc::clone(&release_slow_all);
  let (fast_auth, fast_task) = spawn_tcp_server(2, move |_, mut sock| {
    let n = Arc::clone(&fast_notify);
    async move {
      let line = read_request_line(&mut sock).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast").await;
      if line.starts_with(b"GET /f-all ") {
        n.notify_one();
      } else {
        assert!(line.starts_with(b"GET /f-any "), "unexpected fast request line: {}", String::from_utf8_lossy(&line));
      }
    }
  })
  .await;
  let multi_poll_wasm = build_sdk_http_component(
    "sdk-http-multi-poll-guest",
    r#"
use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response, Scheme, poll_ready, start_request, wait_all, wait_any};

struct MultiPollHandler;
impl HttpHandler for MultiPollHandler {
  type Response = Response;
  fn handle(req: Request) -> Response {
    let (slow, fast) = (req.header_value("x-slow").unwrap_or("127.0.0.1:80"), req.header_value("x-fast").unwrap_or("127.0.0.1:80"));
    // Empty-slice guards on wasm32-wasip2
    if poll_ready(&[]).map(|v| !v.is_empty()).unwrap_or(true) {
      return Response::internal_error("empty poll_ready failed");
    }
    if !matches!(wait_any(&mut Vec::new()), Ok(None)) {
      return Response::internal_error("empty wait_any should return Ok(None)");
    }
    if !wait_all(Vec::new()).is_empty() {
      return Response::internal_error("empty wait_all failed");
    }
    if req.path() == "/wait-any" {
      let (r_slow, r_fast) = (Request::get("/s-any").scheme(Scheme::Http).authority(slow), Request::get("/f-any").scheme(Scheme::Http).authority(fast));
      let p0 = match start_request(&r_slow) { Ok(p) => p, Err(e) => return Response::internal_error(e.to_string()) };
      let p1 = match start_request(&r_fast) { Ok(p) => p, Err(e) => return Response::internal_error(e.to_string()) };
      let mut pending = vec![p0, p1];
      let (idx, mut first) = match wait_any(&mut pending) {
        Ok(Some((idx, Ok(resp)))) => (idx, resp),
        Ok(Some((_, Err(e)))) => return Response::internal_error(e.to_string()),
        Ok(None) => return Response::internal_error("unexpected None"),
        Err(e) => return Response::internal_error(e.to_string()),
      };
      let body = first.read_body_to_end(1024).unwrap_or_default();
      // Deliberately drop remaining pending[0] without waiting to test topological cleanup!
      drop(pending);
      Response::text(format!("first={idx}:{}", String::from_utf8_lossy(&body)))
    } else {
      let (r_slow, r_fast) = (Request::get("/s-all").scheme(Scheme::Http).authority(slow), Request::get("/f-all").scheme(Scheme::Http).authority(fast));
      let p0 = match start_request(&r_slow) { Ok(p) => p, Err(e) => return Response::internal_error(e.to_string()) };
      let p1 = match start_request(&r_fast) { Ok(p) => p, Err(e) => return Response::internal_error(e.to_string()) };
      let resps = wait_all(vec![p0, p1]);
      let mut iter = resps.into_iter();
      let mut r0 = match iter.next() { Some(Ok(r)) => r, Some(Err(e)) => return Response::internal_error(e.to_string()), None => return Response::internal_error("missing r0") };
      let mut r1 = match iter.next() { Some(Ok(r)) => r, Some(Err(e)) => return Response::internal_error(e.to_string()), None => return Response::internal_error("missing r1") };
      let (b0, b1) = (r0.read_body_to_end(1024).unwrap_or_default(), r1.read_body_to_end(1024).unwrap_or_default());
      Response::text(format!("{}:{}", String::from_utf8_lossy(&b0), String::from_utf8_lossy(&b1)))
    }
  }
}
cordis_package_sdk::export_http_handler!(MultiPollHandler);
"#,
  );
  let (ctx, loader) = (Context::new(), outbound_loader(WasmResourceLimits::default(), [format!("http://{slow_auth}"), format!("http://{fast_auth}")]));
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sdk-http-multi-poll-guest", multi_poll_wasm).await.expect("mount multi-poll");
  let mut req_any = wasi_get_request("localhost", "/wait-any");
  req_any.headers.push(("x-slow".into(), slow_auth.as_bytes().to_vec()));
  req_any.headers.push(("x-fast".into(), fast_auth.as_bytes().to_vec()));
  let resp_any = tokio::time::timeout(Duration::from_secs(5), handle.handle_wasi_http_request(req_any)).await.expect("wait_any timeout").expect("wait_any ok");
  assert_eq!((resp_any.status, resp_any.body.as_slice()), (200, b"first=1:fast".as_slice()));
  release_slow_any.notify_one();
  let mut req_all = wasi_get_request("localhost", "/wait-all");
  req_all.headers.push(("x-slow".into(), slow_auth.as_bytes().to_vec()));
  req_all.headers.push(("x-fast".into(), fast_auth.as_bytes().to_vec()));
  let resp_all = tokio::time::timeout(Duration::from_secs(5), handle.handle_wasi_http_request(req_all)).await.expect("wait_all timeout").expect("wait_all ok");
  assert_eq!((resp_all.status, resp_all.body.as_slice()), (200, b"slow:fast".as_slice()));
  fiber.dispose().await.expect("dispose multi-poll");
  let _ = slow_shutdown_tx.send(true);
  slow_task.await.expect("slow server join");
  fast_task.await.expect("fast server join");
}
#[cfg(feature = "bridge-http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_and_custom_bridge_share_policy_and_concurrency_cap() {
  use cordis_package_wasm::bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy};
  use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse, HttpStreamOpenResponse};
  use cordis_package_wasm::{OutboundHostMatcher, WasmRpcCallerContext};
  use std::collections::HashSet;
  let (ctx, accepted) = (Context::new(), Arc::new(Notify::new()));
  let accepted_srv = Arc::clone(&accepted);
  let (hold_auth, hold_release, hold_task) = spawn_holding_tcp_server(Some(1), move |_, mut sock| {
    let accepted_srv = Arc::clone(&accepted_srv);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      accepted_srv.notify_one();
      Some(sock)
    }
  })
  .await;
  let (http_client, policy) = (Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register http")), WasmHttpPolicy::default().with_allow_loopback(true));
  let (svc, limits) = (http_client_rpc_service_with_policy(http_client, policy), WasmResourceLimits { max_open_http_streams: 1, ..Default::default() });
  let hold_origin = format!("http://{hold_auth}");
  let allowed = Arc::new(OutboundHostMatcher::compile([hold_origin.as_str()]).expect("compile allowed"));
  let caller = WasmRpcCallerContext::for_plugin(7, Arc::new(HashSet::new()), &limits).with_context(ctx.clone()).with_allowed_outbound_hosts(allowed);
  let (hold_req, svc_clone) = (HttpRequest { method: "GET".into(), url: format!("http://{hold_auth}/hold"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) }, svc.clone());
  let (caller_clone, req_clone) = (caller.clone(), hold_req.clone());
  let in_flight = tokio::spawn(async move { common::rpc_call::<HttpRequest, HttpResponse>(&svc_clone, &caller_clone, "request", &req_clone).await });
  tokio::time::timeout(Duration::from_secs(5), accepted.notified()).await.expect("holding server must accept first request");
  let buffered_err = common::rpc_call::<HttpRequest, HttpResponse>(&svc, &caller, "request", &hold_req).await.unwrap_err();
  assert!(buffered_err.contains("open HTTP stream limit exceeded"), "second buffered request must hit concurrency cap, got: {buffered_err}");
  let stream_err = common::rpc_call::<HttpRequest, HttpStreamOpenResponse>(&svc, &caller, "stream_open", &hold_req).await.unwrap_err();
  assert!(stream_err.contains("open HTTP stream limit exceeded"), "stream_open must share concurrency permit with buffered request, got: {stream_err}");
  let _ = hold_release.send(true);
  let _ = in_flight.await;
  hold_task.await.expect("hold server join");
  let redirect_target = "http://127.0.0.1:9/forbidden";
  let redirect_reply: &'static [u8] = Box::leak(format!("HTTP/1.1 302 Found\r\nLocation: {redirect_target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes().into_boxed_slice());
  let (redir_auth, redir_task) = spawn_static_http_server(2, redirect_reply).await;
  let redir_origin = format!("http://{redir_auth}");
  let redir_allowed = Arc::new(OutboundHostMatcher::compile([redir_origin.as_str()]).expect("compile redir allowed"));
  let redir_caller = WasmRpcCallerContext::for_plugin(8, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(ctx.clone()).with_allowed_outbound_hosts(redir_allowed);
  let bridge_err = common::rpc_call::<HttpRequest, HttpResponse>(
    &svc,
    &redir_caller,
    "request",
    &HttpRequest { method: "GET".into(), url: format!("http://{redir_auth}/go"), headers: Default::default(), body: Vec::new(), timeout_ms: Some(5_000) },
  )
  .await
  .unwrap_err();
  assert!(bridge_err.contains("allowed_outbound_hosts") || bridge_err.contains("redirect"), "custom bridge must reject disallowed redirect, got: {bridge_err}");
  let (ctx, wasi_loader) = (Context::new(), outbound_loader(WasmResourceLimits::default(), [format!("http://{redir_auth}")]));
  let (f_redir, h_redir) = mount_loaded(&ctx, &wasi_loader, "redir-parity", build_wasi_http_outbound_client_wasm(&redir_auth, "/go")).await.expect("mount redir-parity");
  let wasi_err = h_redir.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err();
  assert!(wasi_err.to_string().contains("wasi:http response error"), "WASI HTTP must reject disallowed redirect, got: {wasi_err}");
  f_redir.dispose().await.expect("dispose redir-parity");
  redir_task.await.expect("redir server join");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_sdk_oversized_streamed_request_body_returns_413_without_debug_leak() {
  use futures_util::stream;
  let wasm = build_sdk_http_component(
    "sdk-oversized-body-413",
    r#"
use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response};

struct EchoLenHandler;
impl HttpHandler for EchoLenHandler {
  type Response = Response;
  fn handle(req: Request) -> Response {
    Response::text(format!("len={}", req.body.len()))
  }
}
cordis_package_sdk::export_http_handler!(EchoLenHandler);
"#,
  );
  let (ctx, loader) = (Context::new(), permissive_loader(WasmResourceLimits { max_payload_bytes: 64 * 1024, max_inbound_stream_bytes: 1024, ..Default::default() }));
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sdk-oversized-413", wasm).await.expect("mount");
  let ok_body = Box::pin(stream::iter(vec![Ok(cordis_http::Bytes::from(vec![b'a'; 512])), Ok(cordis_http::Bytes::from(vec![b'b'; 512]))]));
  let ok_resp = handle.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/upload", ok_body, 1024, None)).await.expect("within-limit streaming request");
  assert_eq!((ok_resp.status, String::from_utf8_lossy(&collect_stream_body(ok_resp.body).await).as_ref()), (200, "len=1024"));
  let big_body = Box::pin(stream::iter(vec![Ok(cordis_http::Bytes::from(vec![b'x'; 800])), Ok(cordis_http::Bytes::from(vec![b'y'; 800]))]));
  let err_resp = handle.handle_wasi_http_request_streaming(wasi_streaming_request("POST", "/upload", big_body, 1024, None)).await.expect("oversized streaming request must produce HTTP 413 response");
  assert_eq!(err_resp.status, 413, "oversized streamed request body must return HTTP 413, not 500");
  let err_bytes = collect_stream_body(err_resp.body).await;
  let err_text = String::from_utf8_lossy(&err_bytes);
  assert_eq!(err_text, "HTTP request body exceeds limit of 1024 bytes", "expected sanitized limit message in 413 body, got: {err_text}");
  for forbidden in ["WasiHttpStreamError", "LastOperationFailed", "wasmtime", "ErrorCode"] {
    assert!(!err_text.contains(forbidden), "413 body leaked internal debug string {forbidden:?}: {err_text}");
  }
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_http_proxy_supports_0_2_2_and_0_2_6_inbound_and_outbound_components() {
  fn build_versioned_http_component(ver: &str, pages: usize, bump: usize, data: &str, outgoing: bool, items: &[(&str, &str, &str, &str)], handle_body: &str) -> Vec<u8> {
    let types_decl = common::WASI_HTTP_TYPES_IMPORT_DECL.replace("wasi:http/types@0.2.0", &format!("wasi:http/types@{ver}"));
    let mem = common::mem_mod_wat(pages, bump, data);
    let out_decl = if outgoing {
      format!(
        r#"(alias export $http-types "outgoing-request" (type $out-req-ty))
  (alias export $http-types "request-options" (type $req-opts-ty))
  (alias export $http-types "future-incoming-response" (type $fut-resp-ty))
  (alias export $http-types "error-code" (type $err-code-ty))
  (import "wasi:http/outgoing-handler@{ver}" (instance $outgoing-handler
    (alias outer 1 $out-req-ty (type $or-o)) (export "outgoing-request" (type $or (eq $or-o)))
    (alias outer 1 $req-opts-ty (type $ro-o)) (export "request-options" (type $ro (eq $ro-o)))
    (alias outer 1 $fut-resp-ty (type $fr-o)) (export "future-incoming-response" (type $fr (eq $fr-o)))
    (alias outer 1 $err-code-ty (type $ec-o)) (export "error-code" (type $ec (eq $ec-o)))
    (export "handle" (func (param "request" (own $or)) (param "options" (option (own $ro))) (result (result (own $fr) (error $ec)))))
  ))"#
      )
    } else {
      String::new()
    };
    let (mut aliases, mut lowers, mut imports, mut exports) = (String::new(), String::new(), String::new(), String::new());
    for &(name, src, lower_opts, sig) in items {
      if let Some(res_ty) = src.strip_prefix("drop:") {
        lowers.push_str(&format!("  (core func $c-{name} (canon resource.drop ${res_ty}))\n"));
      } else {
        let (inst, wit) = src.split_once('|').unwrap();
        aliases.push_str(&format!("  (alias export ${inst} \"{wit}\" (func ${name}))\n"));
        lowers.push_str(&format!("  (core func $c-{name} (canon lower (func ${name}) {lower_opts}))\n"));
      }
      imports.push_str(&format!("    (import \"env\" \"{name}\" (func ${name} {sig}))\n"));
      exports.push_str(&format!("    (export \"{name}\" (func $c-{name}))\n"));
    }
    let wat = format!(
      r#"(component
  {types_decl}
  {out_decl}
  {mem}
{aliases}{lowers}  (core module $impl_mod
    (import "env" "memory" (memory {pages}))
{imports}    (func (export "handle") (param $req i32) (param $out i32)
      {handle_body}
    )
  )
  (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
    (export "memory" (memory $memory))
{exports}  ))))
  (alias export $http-types "incoming-request" (type $inc-req))
  (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
  (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
  (export "wasi:http/incoming-handler@{ver}" (instance $ih))
)"#
    );
    wat::parse_str(&wat).unwrap_or_else(|e| panic!("versioned component {ver} WAT failed: {e}"))
  }
  const BASE_RESP: &[(&str, &str, &str, &str)] = &[
    ("fields-new", "http-types|[constructor]fields", "", "(result i32)"),
    ("resp-new", "http-types|[constructor]outgoing-response", "", "(param i32) (result i32)"),
    ("resp-set-status", "http-types|[method]outgoing-response.set-status-code", "", "(param i32 i32) (result i32)"),
    ("resp-body", "http-types|[method]outgoing-response.body", "(memory $memory)", "(param i32 i32)"),
    ("body-write", "http-types|[method]outgoing-body.write", "(memory $memory)", "(param i32 i32)"),
    ("body-finish", "http-types|[static]outgoing-body.finish", "(memory $memory) (realloc $realloc)", "(param i32 i32 i32 i32)"),
    ("outparam-set", "http-types|[static]response-outparam.set", "(memory $memory)", "(param i32 i32 i32 i32 i64 i32 i32 i32 i32)"),
    ("stream-write", "io-streams|[method]output-stream.blocking-write-and-flush", "(memory $memory) (realloc $realloc)", "(param i32 i32 i32 i32)"),
    ("stream-drop", "drop:output-stream", "", "(param i32)"),
  ];
  let build_versioned_responder = |ver: &str, status: u16, body: &str| -> Vec<u8> {
    let mut items = BASE_RESP.to_vec();
    items.push(("fields-append", "http-types|[method]fields.append", "(memory $memory)", "(param i32 i32 i32 i32 i32 i32)"));
    let data = format!(r#"(data (i32.const 1024) "{}") (data (i32.const 1536) "x-wasi-ver") (data (i32.const 1600) "{ver}")"#, common::escape_wat_bytes(body.as_bytes()));
    let hbody = format!(
      r#"(local $hdrs i32) (local $resp i32) (local $obody i32) (local $ostream i32)
      (local.set $hdrs (call $fields-new))
      (call $fields-append (local.get $hdrs) (i32.const 1536) (i32.const 10) (i32.const 1600) (i32.const {ver_len}) (i32.const 2048))
      (local.set $resp (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $resp) (i32.const {status})))
      (call $resp-body (local.get $resp) (i32.const 2048))
      (local.set $obody (i32.load (i32.const 2052)))
      (call $body-write (local.get $obody) (i32.const 2048))
      (local.set $ostream (i32.load (i32.const 2052)))
      (call $stream-write (local.get $ostream) (i32.const 1024) (i32.const {body_len}) (i32.const 2048))
      (call $stream-drop (local.get $ostream))
      (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ver_len = ver.len(),
      body_len = body.len(),
    );
    build_versioned_http_component(ver, 1, 4096, &data, false, &items, &hbody)
  };
  let build_versioned_outbound_forwarder = |ver: &str, authority: &str, path: &str| -> Vec<u8> {
    let mut items = BASE_RESP.to_vec();
    items.extend([
      ("out-req-new", "http-types|[constructor]outgoing-request", "", "(param i32) (result i32)"),
      ("out-req-set-scheme", "http-types|[method]outgoing-request.set-scheme", "(memory $memory)", "(param i32 i32 i32 i32 i32) (result i32)"),
      ("out-req-set-authority", "http-types|[method]outgoing-request.set-authority", "(memory $memory)", "(param i32 i32 i32 i32) (result i32)"),
      ("out-req-set-path", "http-types|[method]outgoing-request.set-path-with-query", "(memory $memory)", "(param i32 i32 i32 i32) (result i32)"),
      ("oh-handle", "outgoing-handler|handle", "(memory $memory) (realloc $realloc)", "(param i32 i32 i32 i32)"),
      ("fut-sub", "http-types|[method]future-incoming-response.subscribe", "", "(param i32) (result i32)"),
      ("poll-block", "io-poll|[method]pollable.block", "", "(param i32)"),
      ("poll-drop", "drop:pollable", "", "(param i32)"),
      ("fut-get", "http-types|[method]future-incoming-response.get", "(memory $memory) (realloc $realloc)", "(param i32 i32)"),
      ("in-resp-status", "http-types|[method]incoming-response.status", "", "(param i32) (result i32)"),
      ("in-resp-consume", "http-types|[method]incoming-response.consume", "(memory $memory)", "(param i32 i32)"),
      ("in-body-stream", "http-types|[method]incoming-body.stream", "(memory $memory)", "(param i32 i32)"),
      ("in-stream-read", "io-streams|[method]input-stream.blocking-read", "(memory $memory) (realloc $realloc)", "(param i32 i64 i32)"),
    ]);
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}")"#);
    let hbody = format!(
      r#"(local $hdrs i32) (local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32)
      (local.set $hdrs (call $fields-new))
      (local.set $oreq (call $out-req-new (local.get $hdrs)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (local.set $fut (i32.load (i32.const 2056)))
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))
      (call $fut-get (local.get $fut) (i32.const 2048))
      {FORWARD_UPSTREAM_BODY_WAT}"#,
      auth_len = authority.len(),
      path_len = path.len(),
    );
    build_versioned_http_component(ver, 2, 8192, &data, true, &items, &hbody)
  };
  let ctx = Context::new();
  let loader = default_loader();
  for ver in ["0.2.2", "0.2.6"] {
    let wasm = build_versioned_responder(ver, 201, &format!("hello-{ver}"));
    let compiled = compile_bytes(&loader, &format!("wasi-http-{ver}"), wasm, CompileOptions::default()).await.expect("compile versioned component");
    assert_eq!(compiled.world(), WasmComponentWorld::WasiHttpProxy);
    let (fiber, handle) = mount_loaded(&ctx, &loader, &format!("wasi-http-{ver}"), build_versioned_responder(ver, 201, &format!("hello-{ver}"))).await.expect("mount versioned component");
    let resp = handle.handle_wasi_http_request(wasi_get_request("example.test", "/check")).await.expect("invoke versioned component");
    assert_eq!(resp.status, 201);
    assert_eq!(resp.body, format!("hello-{ver}").as_bytes());
    assert!(resp.headers.iter().any(|(k, v)| k == "x-wasi-ver" && v == ver.as_bytes()));
    fiber.dispose().await.expect("dispose");
  }
  let (addr, server_task) = spawn_tcp_server(2, |_, mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nupstream-ok").await;
  })
  .await;
  let out_loader = outbound_loader(WasmResourceLimits::default(), [addr.as_str()]);
  for ver in ["0.2.2", "0.2.6"] {
    let wasm = build_versioned_outbound_forwarder(ver, &addr, "/v");
    let (fiber, handle) = mount_loaded(&ctx, &out_loader, &format!("wasi-http-out-{ver}"), wasm).await.expect("mount versioned outbound component");
    let resp = handle.handle_wasi_http_request(wasi_get_request("example.test", "/")).await.expect("invoke versioned outbound component");
    assert_eq!((resp.status, resp.body.as_slice()), (200, b"upstream-ok".as_slice()));
    fiber.dispose().await.expect("dispose");
  }
  server_task.await.expect("server task");
}
#[cfg(feature = "bridge-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_server_bridge_returns_413_for_wrapped_payload_too_large() {
  use cordis_server::{BodyLimit, Headers, Request, Server, ServerConfig};

  // Guest reads the incoming body stream and drops response-outparam on stream error
  // (without crafting a 413 itself), causing runtime/handle.rs to return
  // WasmHostError::Plugin { source: WasmHostError::PayloadTooLarge { .. } }.
  let wasm = compile_wasi_http_component(
    "stream-upload-drop-on-overflow",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "ok")"#,
      imports: &[
        "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish",
        "outparam-set",
      ],
      body: r#"(local $ibody i32) (local $is i32) (local $resp i32) (local $obody i32) (local $os i32)
        (call $req-consume (local.get $req) (i32.const 2048))
        (local.set $ibody (i32.load (i32.const 2052)))
        (call $in-body-stream (local.get $ibody) (i32.const 2048))
        (local.set $is (i32.load (i32.const 2052)))
        (block $eof (loop $rd
          (call $in-stream-read (local.get $is) (i64.const 4096) (i32.const 2048))
          (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then
            (if (i32.eq (i32.load8_u (i32.const 2052)) (i32.const 0)) (then
              (call $in-stream-drop (local.get $is))
              (return)
            ))
            (br $eof)
          ))
          (br $rd)
        ))
        (call $in-stream-drop (local.get $is))
        (local.set $resp (call $resp-new (call $fields-new)))
        (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $obody (i32.load (i32.const 2052)))
        (call $body-write (local.get $obody) (i32.const 2048))
        (local.set $os (i32.load (i32.const 2052)))
        (call $stream-write (local.get $os) (i32.const 1024) (i32.const 2) (i32.const 2048))
        (call $stream-drop (local.get $os))
        (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");
  // Loader enforces 64B while route allows 1024B so server-side inbound_server_overflow is NOT triggered;
  // only unwrapping WasmHostError::Plugin { source: PayloadTooLarge } maps this to HTTP 413 instead of 502.
  let loader = permissive_loader(WasmResourceLimits { max_payload_bytes: 64, max_inbound_stream_bytes: 64, ..Default::default() });
  let (fiber, handle) = mount_loaded(&ctx, &loader, "wrapped-413", wasm).await.expect("mount");
  let bridge = WasmHttpBridge::new(server.clone());
  bridge.mount_wasi_http_route(&ctx, "POST", "/upload-wrapped", handle, 1024).expect("mount route");
  let ok_res = server.inject(Request::new("POST", "/upload-wrapped", Headers::new(), Some(vec![b'a'; 32]), BodyLimit::default())).await;
  assert_eq!(ok_res.status, 200);
  let big_res = server.inject(Request::new("POST", "/upload-wrapped", Headers::new(), Some(vec![b'b'; 96]), BodyLimit::default())).await;
  assert_eq!(big_res.status, 413, "wrapped WasmHostError::PayloadTooLarge must return HTTP 413, not 502");
  fiber.dispose().await.expect("dispose");
}
#[tokio::test]
async fn wasi_http_aliased_fields_from_list_and_set_reject_without_oom() {
  let build_aliased_fields_wasm = |use_set: bool| -> Vec<u8> {
    let body = if use_set {
      r#"(local $f i32) (local $i i32) (local $off i32) (memory.fill (i32.const 4096) (i32.const 98) (i32.const 4096)) (local.set $f (call $fields-new)) (loop $fill (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 8)))) (i32.store (local.get $off) (i32.const 4096)) (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 4096)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $fill (i32.lt_u (local.get $i) (i32.const 2048)))) (call $fields-set (local.get $f) (i32.const 1024) (i32.const 6) (i32.const 16384) (i32.const 2048) (i32.const 2048))"#
    } else {
      r#"(local $i i32) (local $off i32) (memory.fill (i32.const 4096) (i32.const 97) (i32.const 4096)) (loop $fill (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 16)))) (i32.store (local.get $off) (i32.const 1024)) (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 6)) (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 4096)) (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 4096)) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $fill (i32.lt_u (local.get $i) (i32.const 2048)))) (call $fields-from-list (i32.const 16384) (i32.const 2048) (i32.const 2048))"#
    };
    let wat = format!(
      r#"(component (import "wasi:http/types@0.2.0" (instance $http-types (type $hdr-err-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable"))) (export "header-error" (type $hdr-err (eq $hdr-err-def))) (export "fields" (type $fields (sub resource))) (export "incoming-request" (type $inc-req (sub resource))) (export "response-outparam" (type $resp-out (sub resource))) (export "[constructor]fields" (func (result (own $fields)))) (export "[static]fields.from-list" (func (param "entries" (list (tuple string (list u8)))) (result (result (own $fields) (error $hdr-err))))) (export "[method]fields.set" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list (list u8))) (result (result (error $hdr-err))))))) {mem} (alias export $http-types "[constructor]fields" (func $fields-new)) (alias export $http-types "[static]fields.from-list" (func $fields-from-list)) (alias export $http-types "[method]fields.set" (func $fields-set)) (core func $c-fields-new (canon lower (func $fields-new))) (core func $c-fields-from-list (canon lower (func $fields-from-list) (memory $memory))) (core func $c-fields-set (canon lower (func $fields-set) (memory $memory))) (core module $impl (import "env" "memory" (memory 2)) (import "env" "fields-new" (func $fields-new (result i32))) (import "env" "fields-from-list" (func $fields-from-list (param i32 i32 i32))) (import "env" "fields-set" (func $fields-set (param i32 i32 i32 i32 i32 i32))) (func (export "handle") (param $req i32) (param $out i32) {body})) (core instance $impl_inst (instantiate $impl (with "env" (instance (export "memory" (memory $memory)) (export "fields-new" (func $c-fields-new)) (export "fields-from-list" (func $c-fields-from-list)) (export "fields-set" (func $c-fields-set)))))) (alias export $http-types "incoming-request" (type $inc-req)) (alias export $http-types "response-outparam" (type $resp-out)) (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle"))) (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle))) (export "wasi:http/incoming-handler@0.2.0" (instance $ih)))"#,
      mem = common::mem_mod_wat(2, 65536, r#"(data (i32.const 1024) "x-test")"#),
    );
    wat::parse_str(&wat).expect("parse aliased fields WAT")
  };
  let (ctx, loader) = (Context::new(), default_loader());
  for (name, wasm) in [("aliased-from-list", build_aliased_fields_wasm(false)), ("aliased-set", build_aliased_fields_wasm(true))] {
    let (fiber, handle) = mount_loaded(&ctx, &loader, name, wasm).await.expect("mount");
    let err = handle.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("aliased header list must be rejected");
    assert!(err.to_string().contains("header"), "{name}: expected header limit error, got: {err}");
    fiber.dispose().await.expect("dispose");
  }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_sdk_upstream_oversized_response_preserves_body_too_large_and_returns_502() {
  let wasm = build_sdk_http_component(
    "sdk-upstream-body-too-large-502",
    r#"
use cordis_package_sdk::wasi_http::{HttpError, Request, Response, ResponseWriter, StreamingHttpHandler, StreamingRequest, send_streaming};

struct ProxyHandler;
impl StreamingHttpHandler for ProxyHandler {
  fn handle(req: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
    let target = req.header_value("x-target").unwrap_or("").to_owned();
    let out_req = Request::get(format!("http://{target}/huge"));
    let res = send_streaming(&out_req);
    if req.path() == "/check-typed" {
      return match res {
        Err(HttpError::BodyTooLarge { limit, .. }) => writer.send(Response::text(format!("typed-body-too-large:{limit}"))),
        Err(other) => writer.send(Response::text(format!("wrong-err:{other}"))),
        Ok(_) => writer.send(Response::text("unexpected-ok")),
      };
    }
    let _resp = res?;
    writer.send(Response::text("unexpected-ok"))
  }
}
cordis_package_sdk::export_streaming_http_handler!(ProxyHandler);
"#,
  );
  let reply: &'static [u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n";
  let (upstream_auth, server_task) = spawn_static_http_server(2, reply).await;
  let ctx = Context::new();
  let loader = outbound_loader(WasmResourceLimits { max_payload_bytes: 1024, ..Default::default() }, [upstream_auth.as_str()]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sdk-upstream-502", wasm).await.expect("mount");

  let mut typed_req = wasi_get_request("localhost", "/check-typed");
  typed_req.headers.push(("x-target".into(), upstream_auth.as_bytes().to_vec()));
  let typed_resp = handle.handle_wasi_http_request(typed_req).await.expect("typed check");
  assert_eq!(typed_resp.status, 200);
  let typed_body = String::from_utf8_lossy(&typed_resp.body);
  assert!(typed_body.starts_with("typed-body-too-large:"), "expected typed HttpError::BodyTooLarge, got: {typed_body}");

  let mut prop_req = wasi_get_request("localhost", "/propagate");
  prop_req.headers.push(("x-target".into(), upstream_auth.as_bytes().to_vec()));
  let prop_resp = handle.handle_wasi_http_request(prop_req).await.expect("propagated upstream overflow");
  assert_eq!(prop_resp.status, 502, "upstream response overflow must map to HTTP 502, not 413");
  let prop_body = String::from_utf8_lossy(&prop_resp.body);
  assert!(prop_body.contains("upstream HTTP response body exceeds"), "unexpected 502 body: {prop_body}");

  fiber.dispose().await.expect("dispose");
  server_task.await.expect("server task");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_early_outbound_capability_denial_blocks_before_allocation() {
  use cordis_package_wasm::{OutboundHostMatcher, WasmRpcCallerContext};
  use std::collections::HashSet;
  let limits = WasmResourceLimits::default();
  assert!(WasmRpcCallerContext::host().has_outbound_http_capability());
  let denied_ctx = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits);
  assert!(!denied_ctx.has_outbound_http_capability());
  let allowed_ctx = denied_ctx.with_allowed_outbound_hosts(Arc::new(OutboundHostMatcher::compile(["https://example.com"]).unwrap()));
  assert!(allowed_ctx.has_outbound_http_capability());

  // Guest calls out-req-new + out-req-body without ever calling outgoing-handler.handle.
  let alloc_only_wasm = compile_wasi_http_component(
    "early-outbound-deny",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      imports: &["fields-new", "out-req-new", "out-req-body", "resp-new", "outparam-set"],
      body: r#"(local $oreq i32) (local.set $oreq (call $out-req-new (call $fields-new))) (call $out-req-body (local.get $oreq) (i32.const 2048)) (call $outparam-set (local.get $out) (i32.const 0) (call $resp-new (call $fields-new)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let (fiber_deny, h_deny) = mount_loaded(&ctx, &default_loader(), "early-deny", alloc_only_wasm.clone()).await.expect("mount deny");
  let err = h_deny.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("empty allowed_outbound_hosts must fail on HostOutgoingRequest::new");
  let msg = err.to_string();
  assert!(msg.contains("HttpRequestDenied") && msg.contains("allowed_outbound_hosts"), "unexpected early denial error: {msg}");
  fiber_deny.dispose().await.expect("dispose deny");

  let (fiber_ok, h_ok) = mount_loaded(&ctx, &default_loader().with_allowed_outbound_hosts(["https://example.com"]).unwrap(), "early-allow", alloc_only_wasm).await.expect("mount allow");
  let resp = h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("allowed plugin may allocate outgoing request");
  assert_eq!(resp.status, 200);
  fiber_ok.dispose().await.expect("dispose allow");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_inflight_request_bodies_stay_budgeted_and_reclaim_on_abort() {
  use cordis_package_wasm::WasmResourceProfile;
  // Hold up to 5 concurrent connections while the guest fires 5 x 1 MiB buffered POSTs under the 4 MiB Minimal cap.
  let (hold_auth, release_tx, hold_task) = spawn_holding_server(5).await;
  let (ok_auth, ok_task) = spawn_body_counter_server("ok").await;

  let build_burst_wasm = |authority: &str, req_count: u32, chunks_per_req: u32, wait_reply: bool| -> Vec<u8> {
    let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/upload")"#);
    let mut imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
    imports.extend(["out-req-set-method", "out-req-body"]);
    let tail = if wait_reply {
      format!(
        r#"(local.set $poll (call $fut-sub (local.get $fut))) (call $poll-block (local.get $poll)) (call $poll-drop (local.get $poll)) (call $fut-get (local.get $fut) (i32.const 2048)) {FORWARD_UPSTREAM_BODY_WAT}"#
      )
    } else {
      r#"(call $outparam-set (local.get $out) (i32.const 0) (call $resp-new (call $fields-new)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#.to_owned()
    };
    // 4 KiB payload chunk at offset 16384 (blocking-write-and-flush limit); 256 chunks = 1 MiB per request.
    let body = format!(
      r#"(local $r i32) (local $c i32) (local $oreq i32) (local $req_body i32) (local $req_stream i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32)
      (memory.fill (i32.const 16384) (i32.const 65) (i32.const 4096))
      (loop $req_loop
        (local.set $oreq (call $out-req-new (call $fields-new)))
        (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
        (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 7)))
        (call $out-req-body (local.get $oreq) (i32.const 2048))
        (local.set $req_body (i32.load (i32.const 2052)))
        (call $body-write (local.get $req_body) (i32.const 2048))
        (local.set $req_stream (i32.load (i32.const 2052)))
        (local.set $c (i32.const 0))
        (loop $chunk_loop
          (call $stream-write (local.get $req_stream) (i32.const 16384) (i32.const 4096) (i32.const 2048))
          (local.set $c (i32.add (local.get $c) (i32.const 1)))
          (br_if $chunk_loop (i32.lt_u (local.get $c) (i32.const {chunks_per_req})))
        )
        (call $stream-drop (local.get $req_stream))
        (call $body-finish (local.get $req_body) (i32.const 0) (i32.const 0) (i32.const 2048))
        (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
        (local.set $fut (i32.load (i32.const 2056)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br_if $req_loop (i32.lt_u (local.get $r) (i32.const {req_count})))
      )
      {tail}"#,
      auth_len = authority.len(),
    );
    compile_wasi_http_component("burst-budget", WasiHttpWatSpec { pages: 2, bump_start: 24576, outgoing_handler: true, data: &data, imports: &imports, body: &body, ..Default::default() })
  };

  let mut limits = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  limits.max_payload_bytes = 1024 * 1024;
  limits.max_concurrent_instances = Some(1);
  limits.max_host_calls = Some(10_000);
  assert_eq!(limits.max_wasi_http_host_bytes, 4 * 1024 * 1024);
  let ctx = Context::new();
  let loader = outbound_loader(limits.clone(), [format!("http://{hold_auth}"), format!("http://{ok_auth}")]);

  // 5 x 1 MiB concurrent in-flight buffered POSTs exceed the 4 MiB Minimal budget.
  let (f_burst, h_burst) = mount_loaded(&ctx, &loader, "burst-exceed", build_burst_wasm(&hold_auth, 5, 256, false)).await.expect("mount burst");
  let err = h_burst.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("5 x 1 MiB in-flight requests must exceed 4 MiB Minimal budget");
  assert!(err.to_string().contains("WASI HTTP host heap budget exceeded"), "expected host heap budget trap, got: {err}");
  f_burst.dispose().await.expect("dispose burst");

  // After aborting/resetting in-flight requests, a normal 1 MiB buffered POST completes cleanly.
  let (f_ok, h_ok) = mount_loaded(&ctx, &loader, "post-reclaim", build_burst_wasm(&ok_auth, 1, 256, true)).await.expect("mount ok");
  let resp = h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("subsequent 1 MiB POST must succeed");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok:1048576".as_slice()));
  f_ok.dispose().await.expect("dispose ok");

  let _ = release_tx.send(true);
  let _ = hold_task.await;
  ok_task.await.expect("ok server join");
}
#[tokio::test]
async fn wasi_http_captured_response_headers_and_trailers_stay_budgeted_until_finalized() {
  // Guest creates 2 KiB response headers, sets outparam, finishes body with 1.5 KiB trailers,
  // and on `/overflow` tries to allocate an extra 1 KiB fields resource (exceeding 4096-byte budget).
  let wasm = compile_wasi_http_component(
    "resp-headers-trailers-budget",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "x-over") (data (i32.const 1040) "x-hdr") (data (i32.const 1056) "x-trl") (data (i32.const 1072) "x-ext")"#,
      imports: &["fields-new", "fields-append", "fields-has", "req-headers", "resp-new", "resp-body", "body-finish", "outparam-set"],
      body: r#"(local $over i32) (local $h i32) (local $t i32) (local $e i32) (local $resp i32) (local $obody i32)
      (memory.fill (i32.const 4096) (i32.const 97) (i32.const 2048))
      (local.set $over (call $fields-has (call $req-headers (local.get $req)) (i32.const 1024) (i32.const 6)))
      (local.set $h (call $fields-new))
      (call $fields-append (local.get $h) (i32.const 1040) (i32.const 5) (i32.const 4096) (i32.const 2048) (i32.const 2048))
      (local.set $resp (call $resp-new (local.get $h)))
      (call $resp-body (local.get $resp) (i32.const 2400))
      (local.set $obody (i32.load (i32.const 2404)))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      (local.set $t (call $fields-new))
      (call $fields-append (local.get $t) (i32.const 1056) (i32.const 5) (i32.const 4096) (i32.const 1536) (i32.const 2048))
      (call $body-finish (local.get $obody) (i32.const 1) (local.get $t) (i32.const 2400))
      (if (local.get $over) (then
        (local.set $e (call $fields-new))
        (call $fields-append (local.get $e) (i32.const 1072) (i32.const 5) (i32.const 4096) (i32.const 1024) (i32.const 2048))
      ))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let limits = WasmResourceLimits { max_wasi_http_host_bytes: 4096, max_concurrent_instances: Some(1), ..Default::default() };
  let (fiber, handle) = mount_loaded(&ctx, &permissive_loader(limits), "resp-hdr-trl-budget", wasm).await.expect("mount");

  let mut over_req = wasi_get_request("localhost", "/overflow");
  over_req.headers.push(("x-over".into(), b"1".to_vec()));
  let err = handle.handle_wasi_http_request(over_req).await.expect_err("captured headers + trailers must remain charged against host heap budget");
  assert!(err.to_string().contains("WASI HTTP host heap budget exceeded"), "expected host heap budget trap, got: {err}");

  // Repeated normal requests succeed, proving reservations are reclaimed after finalization.
  for _ in 0..4 {
    let ok_resp = handle.handle_wasi_http_request(wasi_get_request("localhost", "/ok")).await.expect("within-budget response must succeed");
    assert_eq!(ok_resp.status, 200);
    assert!(ok_resp.headers.iter().any(|(k, v)| k == "x-hdr" && v.len() == 2048));
    assert!(ok_resp.trailers.as_ref().is_some_and(|ts| ts.iter().any(|(k, v)| k == "x-trl" && v.len() == 1536)));
  }
  fiber.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_response_headers_fail_closed_on_count_and_size_limits() {
  use cordis_package_wasm::{WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest, WasiHttpOutboundHookResponse};
  // 1. Real TCP upstream sending >64 KiB total response headers (20 x 3500B = 70 KiB) followed by a normal 200.
  let (auth, server_task) = spawn_tcp_server(2, move |idx, mut sock| async move {
    let _ = read_http_headers(&mut sock).await;
    if idx == 0 {
      let mut resp = String::from("HTTP/1.1 200 OK\r\n");
      let val = "v".repeat(3500);
      for i in 0..20 {
        resp.push_str(&format!("X-Big-{i:02}: {val}\r\n"));
      }
      resp.push_str("Content-Length: 2\r\nConnection: close\r\n\r\nok");
      let _ = sock.write_all(resp.as_bytes()).await;
    } else {
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;

  let ctx = Context::new();
  let limits = WasmResourceLimits { max_open_http_streams: 1, ..Default::default() };
  let loader = outbound_loader(limits.clone(), [format!("http://{auth}")]);
  let (f1, h1) = mount_loaded(&ctx, &loader, "hdr-size-client", build_wasi_http_outbound_client_wasm(&auth, "/check")).await.expect("mount");
  let err = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("response >64 KiB headers must fail closed");
  assert!(err.to_string().contains("HttpResponseHeaderSectionSize"), "expected HttpResponseHeaderSectionSize, got: {err}");
  // Permit must be released so the next normal request succeeds with concurrency = 1.
  let ok = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("subsequent normal response must succeed");
  assert_eq!((ok.status, ok.body.as_slice()), (200, b"ok".as_slice()));
  f1.dispose().await.expect("dispose");
  server_task.await.expect("tcp server join");

  // 2. Hook returning >128 headers (count overflow) and >8 KiB single header (per-header overflow).
  let hook: WasiHttpOutboundHook = Arc::new(|req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      match req.path_with_query.as_deref() {
        Some("/too-many") => {
          let headers = (0..257).map(|i| (format!("x-h-{i}"), b"v".to_vec())).collect();
          WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, headers, b"no".to_vec())))
        }
        Some("/huge-val") => {
          let headers = vec![("x-huge".into(), vec![b'a'; 9000])];
          WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, headers, b"no".to_vec())))
        }
        Some("/too-large-section") => {
          let headers = (0..10).map(|i| (format!("x-sec-{i}"), vec![b'b'; 7000])).collect();
          WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, headers, b"no".to_vec())))
        }
        _ => WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, vec![("x-ok".into(), b"1".to_vec())], b"ok".to_vec()))),
      }
    })
  });
  let hook_loader = permissive_loader(limits).with_allowed_outbound_hosts(["http://hook.example"]).unwrap().with_outbound_http_hook(hook);
  let (f_many, h_many) = mount_loaded(&ctx, &hook_loader, "hdr-many", build_wasi_http_outbound_client_wasm("hook.example", "/too-many")).await.expect("mount many");
  let many_err = h_many.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err(">128 headers must fail closed");
  assert!(many_err.to_string().contains("HttpResponseHeaderSectionSize"), "expected HttpResponseHeaderSectionSize, got: {many_err}");
  f_many.dispose().await.expect("dispose many");

  let (f_huge, h_huge) = mount_loaded(&ctx, &hook_loader, "hdr-huge", build_wasi_http_outbound_client_wasm("hook.example", "/huge-val")).await.expect("mount huge");
  let huge_err = h_huge.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err(">8 KiB header value must fail closed");
  assert!(huge_err.to_string().contains("HttpResponseHeaderSize"), "expected HttpResponseHeaderSize, got: {huge_err}");
  f_huge.dispose().await.expect("dispose huge");

  let (f_sec, h_sec) = mount_loaded(&ctx, &hook_loader, "hdr-sec", build_wasi_http_outbound_client_wasm("hook.example", "/too-large-section")).await.expect("mount sec");
  let sec_err = h_sec.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err(">64 KiB header section must fail closed");
  assert!(sec_err.to_string().contains("HttpResponseHeaderSectionSize"), "expected HttpResponseHeaderSectionSize, got: {sec_err}");
  f_sec.dispose().await.expect("dispose sec");

  let (f_ok, h_ok) = mount_loaded(&ctx, &hook_loader, "hdr-ok", build_wasi_http_outbound_client_wasm("hook.example", "/ok")).await.expect("mount ok");
  let ok_resp = h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("normal hook response must succeed");
  assert_eq!((ok_resp.status, ok_resp.body.as_slice()), (200, b"ok".as_slice()));
  f_ok.dispose().await.expect("dispose ok");
}
#[tokio::test]
async fn wasi_http_set_method_and_set_scheme_zero_copy_boundaries_and_host_calls() {
  let boundary_wasm = compile_wasi_http_component(
    "method-scheme-zero-copy",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "BAD METHOD") (data (i32.const 1056) "1http")"#,
      imports: &["fields-new", "out-req-new", "out-req-set-method", "out-req-set-scheme", "resp-new", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body: r#"(local $oreq i32) (local $ok i32) (local $resp i32) (local $obody i32) (local $ostream i32)
        (memory.fill (i32.const 4096) (i32.const 65) (i32.const 64))
        (memory.fill (i32.const 4200) (i32.const 97) (i32.const 64))
        (local.set $oreq (call $out-req-new (call $fields-new)))
        (local.set $ok (i32.const 1))
        ;; Standard method GET (tag 0) -> Ok (0)
        (if (i32.ne (call $out-req-set-method (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 0)) (i32.const 0)) (then (local.set $ok (i32.const 0))))
        ;; Method::Other len 32 -> Ok (0)
        (if (i32.ne (call $out-req-set-method (local.get $oreq) (i32.const 9) (i32.const 4096) (i32.const 32)) (i32.const 0)) (then (local.set $ok (i32.const 0))))
        ;; Method::Other len 33 -> Err (1)
        (if (i32.ne (call $out-req-set-method (local.get $oreq) (i32.const 9) (i32.const 4096) (i32.const 33)) (i32.const 1)) (then (local.set $ok (i32.const 0))))
        ;; Method::Other empty -> Err (1)
        (if (i32.ne (call $out-req-set-method (local.get $oreq) (i32.const 9) (i32.const 4096) (i32.const 0)) (i32.const 1)) (then (local.set $ok (i32.const 0))))
        ;; Method::Other with space -> Err (1)
        (if (i32.ne (call $out-req-set-method (local.get $oreq) (i32.const 9) (i32.const 1024) (i32.const 10)) (i32.const 1)) (then (local.set $ok (i32.const 0))))
        ;; Scheme::Http (tag 0) and Scheme::Https (tag 1) -> Ok (0)
        (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)) (i32.const 0)) (then (local.set $ok (i32.const 0))))
        (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 1) (i32.const 0) (i32.const 0)) (i32.const 0)) (then (local.set $ok (i32.const 0))))
        ;; Scheme::Other len 16 -> Ok (0)
        (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 2) (i32.const 4200) (i32.const 16)) (i32.const 0)) (then (local.set $ok (i32.const 0))))
        ;; Scheme::Other len 17 -> Err (1)
        (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 2) (i32.const 4200) (i32.const 17)) (i32.const 1)) (then (local.set $ok (i32.const 0))))
        ;; Scheme::Other starting with digit -> Err (1)
        (if (i32.ne (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 2) (i32.const 1056) (i32.const 5)) (i32.const 1)) (then (local.set $ok (i32.const 0))))
        (i32.store8 (i32.const 3000) (i32.add (i32.const 48) (local.get $ok)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2400))
        (local.set $obody (i32.load (i32.const 2404)))
        (call $body-write (local.get $obody) (i32.const 2400))
        (local.set $ostream (i32.load (i32.const 2404)))
        (call $stream-write (local.get $ostream) (i32.const 3000) (i32.const 1) (i32.const 2400))
        (call $stream-drop (local.get $ostream))
        (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2400))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let ok_loader = permissive_loader(WasmResourceLimits::default()).with_allowed_outbound_hosts(["http://example.com"]).unwrap();
  let (f1, h1) = mount_loaded(&ctx, &ok_loader, "method-scheme-ok", boundary_wasm.clone()).await.expect("mount");
  let resp = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("boundary checks ok");
  assert_eq!(resp.body.as_slice(), b"1", "all set-method and set-scheme boundary checks must pass");
  f1.dispose().await.expect("dispose");

  let tight_loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(5), ..Default::default() }).with_allowed_outbound_hosts(["http://example.com"]).unwrap();
  let (f2, h2) = mount_loaded(&ctx, &tight_loader, "method-scheme-limit", boundary_wasm).await.expect("mount tight");
  let err = h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("must hit max_host_calls");
  assert!(err.to_string().contains("host call limit exceeded"), "expected host call limit exceeded, got: {err}");
  f2.dispose().await.expect("dispose tight");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_input_stream_read_enforces_max_host_calls_buffered_and_streaming() {
  use cordis_http::{Bytes, HttpError};
  use futures_util::stream;
  let reader_wasm = compile_wasi_http_component(
    "input-stream-1b-reader",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      imports: &["fields-new", "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "resp-new", "outparam-set"],
      body: r#"(local $ibody i32) (local $istream i32) (local $resp i32)
        (call $req-consume (local.get $req) (i32.const 2048))
        (local.set $ibody (i32.load (i32.const 2052)))
        (call $in-body-stream (local.get $ibody) (i32.const 2048))
        (local.set $istream (i32.load (i32.const 2052)))
        (block $done
          (loop $drain
            (call $in-stream-read (local.get $istream) (i64.const 1) (i32.const 2048))
            (br_if $done (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)))
            (br $drain)))
        (call $in-stream-drop (local.get $istream))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(40), ..Default::default() });
  let (fiber, handle) = mount_loaded(&ctx, &loader, "in-stream-meter", reader_wasm).await.expect("mount");

  // Buffered request body: 200 x 1-byte reads exceed max_host_calls = 40.
  let mut big_buf = wasi_get_request("localhost", "/big");
  big_buf.method = "POST".into();
  big_buf.body = vec![b'x'; 200];
  let buf_err = handle.handle_wasi_http_request(big_buf).await.expect_err("buffered 1-byte read loop must hit max_host_calls");
  assert!(buf_err.to_string().contains("WASM host call limit exceeded"), "buffered read: expected host call limit exceeded, got: {buf_err}");

  // Streaming request body: 200 x 1-byte reads exceed max_host_calls = 40.
  let stream_req = wasi_streaming_request("POST", "/big-stream", Box::pin(stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from(vec![b'y'; 200]))])), 1024, None);
  let stream_res = handle.handle_wasi_http_request_streaming(stream_req).await;
  let stream_err = match stream_res {
    Err(e) => e.to_string(),
    Ok(resp) => {
      let mut err_msg = String::new();
      let mut body = resp.body;
      while let Some(chunk) = futures_util::StreamExt::next(&mut body).await {
        if let Err(e) = chunk {
          err_msg = e.to_string();
          break;
        }
      }
      err_msg
    }
  };
  assert!(stream_err.contains("WASM host call limit exceeded"), "streaming read: expected host call limit exceeded, got: {stream_err}");

  // Small 5-byte body succeeds within budget.
  let mut small_buf = wasi_get_request("localhost", "/small");
  small_buf.method = "POST".into();
  small_buf.body = b"hello".to_vec();
  let ok = handle.handle_wasi_http_request(small_buf).await.expect("small body within max_host_calls must succeed");
  assert_eq!(ok.status, 200);
  fiber.dispose().await.expect("dispose");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_local_service_chaining_depth_guard_and_outbound_hook() {
  use cordis_package_wasm::{WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest, WasiHttpOutboundHookResponse};
  let ctx = Context::new();
  let limits = WasmResourceLimits { max_concurrent_instances: Some(8), max_open_http_streams: 8, ..Default::default() };

  // 1. In-process chaining svc-a -> svc-b.cordis.internal with allow_loopback = false.
  let loader = permissive_loader(limits.clone()).with_allowed_outbound_hosts(["http://svc-b.cordis.internal", "http://loop.cordis.internal"]).unwrap().with_max_http_chain_depth(3);
  let (fb, hb) = mount_loaded(&ctx, &loader, "svc-b", build_wasi_http_responder_wasm(200, "from-svc-b")).await.expect("mount svc-b");
  loader.register_local_http_service("svc-b", hb.clone()).expect("register svc-b");

  let (fa, ha) = mount_loaded(&ctx, &loader, "svc-a", build_wasi_http_outbound_client_wasm("svc-b.cordis.internal", "/hello")).await.expect("mount svc-a");
  let buf_resp = ha.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("buffered local chain ok");
  assert_eq!((buf_resp.status, buf_resp.body.as_slice()), (200, b"from-svc-b".as_slice()));

  let stream_resp = ha.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/", 4096)).await.expect("streaming local chain ok");
  assert_eq!(stream_resp.status, 200);
  assert_eq!(collect_stream_body(stream_resp.body).await, b"from-svc-b");

  // 2. Capability enforcement: without svc-b.cordis.internal in allowed_outbound_hosts, chaining is denied.
  let denied_loader = permissive_loader(limits.clone());
  denied_loader.register_local_http_service("svc-b", hb.clone()).expect("register on denied loader");
  let (fd, hd) = mount_loaded(&ctx, &denied_loader, "svc-denied", build_wasi_http_outbound_client_wasm("svc-b.cordis.internal", "/hello")).await.expect("mount denied");
  let deny_err = hd.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("unallowed local service must be denied");
  assert!(deny_err.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied, got: {deny_err}");
  fd.dispose().await.expect("dispose denied");

  // 3. Recursion depth guard: self-chaining service fails closed with LoopDetected and releases permits.
  let (fl, hl) = mount_loaded(&ctx, &loader, "svc-loop", build_wasi_http_outbound_client_wasm("loop.cordis.internal", "/hop")).await.expect("mount loop");
  loader.register_local_http_service("loop", hl.clone()).expect("register loop");
  let loop_err = hl.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("self-chaining must hit depth limit");
  assert!(loop_err.to_string().contains("LoopDetected"), "expected LoopDetected, got: {loop_err}");
  // Normal chaining still succeeds after depth-guard rejection.
  let after_loop = ha.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("chain after loop must succeed");
  assert_eq!((after_loop.status, after_loop.body.as_slice()), (200, b"from-svc-b".as_slice()));
  assert!(loader.unregister_local_http_service("loop"));
  fl.dispose().await.expect("dispose loop");

  // 4. Custom outbound hook: intercepts /hooked, falls through via Passthrough to local svc-b on /hello.
  let hook_calls = Arc::new(AtomicUsize::new(0));
  let hc = Arc::clone(&hook_calls);
  let hook: WasiHttpOutboundHook = Arc::new(move |req: WasiHttpOutboundHookRequest| {
    let hc = Arc::clone(&hc);
    Box::pin(async move {
      hc.fetch_add(1, Ordering::SeqCst);
      if req.path_with_query.as_deref() == Some("/hooked") {
        WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(201, vec![("x-hook".into(), b"yes".to_vec())], b"from-hook".to_vec())))
      } else {
        WasiHttpOutboundHookOutcome::Passthrough(req)
      }
    })
  });
  loader.set_outbound_http_hook(Some(hook));
  let (fh, hh) = mount_loaded(&ctx, &loader, "svc-hooked", build_wasi_http_outbound_client_wasm("svc-b.cordis.internal", "/hooked")).await.expect("mount hooked");
  let hooked_resp = hh.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("hooked response");
  assert_eq!((hooked_resp.status, hooked_resp.body.as_slice()), (201, b"from-hook".as_slice()));
  let passthrough_resp = ha.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("passthrough to local svc-b");
  assert_eq!((passthrough_resp.status, passthrough_resp.body.as_slice()), (200, b"from-svc-b".as_slice()));
  assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
  loader.set_outbound_http_hook(None);
  assert!(loader.unregister_local_http_service("svc-b"));

  fh.dispose().await.expect("dispose hooked");
  fa.dispose().await.expect("dispose svc-a");
  fb.dispose().await.expect("dispose svc-b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_cyclic_local_chain_returns_loop_detected_without_deadlock_and_scrubs_errors() {
  // 1. Plugin A with max_concurrent_instances = 1 calling itself via a.cordis.internal must NOT deadlock
  //    (inherited active plugin stack detects reentrancy immediately and maps it to LoopDetected).
  let limits = WasmResourceLimits { max_concurrent_instances: Some(1), ..Default::default() };
  let loader = permissive_loader(limits.clone()).with_allowed_outbound_hosts(["http://self.cordis.internal", "http://boom.cordis.internal"]).unwrap();
  let ctx = Context::new();
  let (f_self, h_self) = mount_loaded(&ctx, &loader, "svc-self", build_wasi_http_outbound_client_wasm("self.cordis.internal", "/loop")).await.expect("mount self");
  loader.register_local_http_service("self", h_self.clone()).expect("register self");

  let err = tokio::time::timeout(Duration::from_secs(3), h_self.handle_wasi_http_request(wasi_get_request("localhost", "/")))
    .await
    .expect("cyclic local HTTP chain must not deadlock")
    .expect_err("cyclic local HTTP chain must fail");
  assert!(err.to_string().contains("LoopDetected"), "expected LoopDetected without deadlock, got: {err}");

  // 2. Unrecognized internal failure in a local target plugin must be scrubbed to InternalError(None)
  //    (no internal host error details leaked to the calling plugin).
  let trapping_wasm = compile_wasi_http_component("boom-target", WasiHttpWatSpec { pages: 1, bump_start: 4096, body: r#"(unreachable)"#, ..Default::default() });
  let (f_boom, h_boom) = mount_loaded(&ctx, &loader, "svc-boom", trapping_wasm).await.expect("mount boom");
  loader.register_local_http_service("boom", h_boom).expect("register boom");
  let (f_caller, h_caller) = mount_loaded(&ctx, &loader, "svc-caller", build_wasi_http_outbound_client_wasm("boom.cordis.internal", "/boom")).await.expect("mount caller");

  let scrubbed = h_caller.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("trapping target must fail caller");
  let msg = scrubbed.to_string();
  assert!(msg.contains("InternalError(None)"), "expected scrubbed InternalError(None), got: {msg}");
  assert!(!msg.contains("unreachable") && !msg.contains("boom-target"), "internal host details must not leak: {msg}");

  loader.unregister_local_http_service("self");
  loader.unregister_local_http_service("boom");
  f_caller.dispose().await.expect("dispose caller");
  f_boom.dispose().await.expect("dispose boom");
  f_self.dispose().await.expect("dispose self");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_passthrough_hook_revalidates_mutated_url_headers_and_local_reroute() {
  use cordis_package_wasm::{WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest};
  let limits = WasmResourceLimits::default();
  let loader = permissive_loader(limits).with_allowed_outbound_hosts(["http://orig.cordis.internal", "http://target.cordis.internal"]).unwrap();
  let ctx = Context::new();
  let (f_target, h_target) = mount_loaded(&ctx, &loader, "svc-target", build_wasi_http_responder_wasm(200, "rerouted-ok")).await.expect("mount target");
  loader.register_local_http_service("target", h_target).expect("register target");
  let (f_client, h_client) = mount_loaded(&ctx, &loader, "svc-client", build_wasi_http_outbound_client_wasm("orig.cordis.internal", "/start")).await.expect("mount client");

  // 1. Passthrough re-routing from orig.cordis.internal -> target.cordis.internal with valid header succeeds.
  loader.set_outbound_http_hook(Some(Arc::new(|mut req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      req.url = "http://target.cordis.internal/rerouted".into();
      req.headers.push(("x-hook-added".into(), b"1".to_vec()));
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));
  let ok = h_client.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("passthrough reroute to allowed local service must succeed");
  assert_eq!((ok.status, ok.body.as_slice()), (200, b"rerouted-ok".as_slice()));

  // 2. Passthrough mutating URL to a disallowed host is rejected on re-validation.
  loader.set_outbound_http_hook(Some(Arc::new(|mut req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      req.url = "http://forbidden.example.com/evil".into();
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));
  let deny = h_client.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("passthrough to disallowed host must fail");
  assert!(deny.to_string().contains("HttpRequestDenied"), "expected HttpRequestDenied, got: {deny}");

  // 3. Passthrough injecting a forbidden header is rejected with HttpProtocolError.
  loader.set_outbound_http_hook(Some(Arc::new(|mut req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      req.url = "http://target.cordis.internal/ok".into();
      req.headers.push(("transfer-encoding".into(), b"chunked".to_vec()));
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));
  let bad_hdr = h_client.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("passthrough with forbidden header must fail");
  assert!(bad_hdr.to_string().contains("HttpProtocolError"), "expected HttpProtocolError, got: {bad_hdr}");

  loader.set_outbound_http_hook(None);
  loader.unregister_local_http_service("target");
  f_client.dispose().await.expect("dispose client");
  f_target.dispose().await.expect("dispose target");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_trailers_end_to_end_forbidden_rejection_server_bridge_and_external_fail_closed() {
  // 1. Guest responds with valid trailer `x-checksum: sha256=ok` on `/ok` and attempts forbidden
  //    RFC 9110 Section 6.5.1 trailer `set-cookie: a=1` on `/forbidden`.
  let trailer_wasm = compile_wasi_http_component(
    "trailer-responder",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      data: r#"(data (i32.const 1024) "x-checksum") (data (i32.const 1040) "sha256=ok") (data (i32.const 1056) "set-cookie") (data (i32.const 1072) "a=1") (data (i32.const 1088) "hello-trailers") (data (i32.const 1120) "x-forbid")"#,
      imports: &["fields-new", "fields-append", "fields-has", "req-headers", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set"],
      body: r#"(local $forbid i32) (local $resp i32) (local $obody i32) (local $ostr i32) (local $tr i32)
        (local.set $forbid (call $fields-has (call $req-headers (local.get $req)) (i32.const 1120) (i32.const 8)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $obody (i32.load (i32.const 2052)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        (call $body-write (local.get $obody) (i32.const 2048))
        (local.set $ostr (i32.load (i32.const 2052)))
        (call $stream-write (local.get $ostr) (i32.const 1088) (i32.const 14) (i32.const 2048))
        (call $stream-drop (local.get $ostr))
        (local.set $tr (call $fields-new))
        (if (local.get $forbid)
          (then (call $fields-append (local.get $tr) (i32.const 1056) (i32.const 10) (i32.const 1072) (i32.const 3) (i32.const 2048)))
          (else (call $fields-append (local.get $tr) (i32.const 1024) (i32.const 10) (i32.const 1040) (i32.const 9) (i32.const 2048))))
        (call $body-finish (local.get $obody) (i32.const 1) (local.get $tr) (i32.const 2048))
        (if (local.get $forbid)
          (then
            (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 0))
              (then (unreachable))))
          (else
            (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0))
              (then (unreachable)))))"#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let loader = default_loader();
  let (f, h) = mount_loaded(&ctx, &loader, "trailer-resp", trailer_wasm).await.expect("mount trailer-resp");

  // Buffered path returns trailers.
  let buf_resp = h.handle_wasi_http_request(wasi_get_request("localhost", "/ok")).await.expect("buffered trailer response");
  assert_eq!((buf_resp.status, buf_resp.body.as_slice()), (200, b"hello-trailers".as_slice()));
  assert_eq!(buf_resp.trailers.as_deref(), Some(&[("x-checksum".to_owned(), b"sha256=ok".to_vec())][..]));

  // Streaming path delivers trailers via trailers receiver.
  let stream_resp = h.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/ok", 64 * 1024)).await.expect("streaming trailer response");
  let trailers_rx = stream_resp.take_trailers_receiver();
  assert_eq!(collect_stream_body(stream_resp.body).await, b"hello-trailers");
  let got_trailers = trailers_rx.await.expect("oneshot").expect("trailers ok").expect("some trailers");
  assert_eq!(got_trailers, vec![("x-checksum".to_owned(), b"sha256=ok".to_vec())]);

  // Forbidden RFC 9110 §6.5.1 trailer (`set-cookie`) is rejected by OutgoingBody::finish.
  let mut forbid_req = wasi_get_request("localhost", "/forbidden");
  forbid_req.headers.push(("x-forbid".into(), b"1".to_vec()));
  let forbid_err = h.handle_wasi_http_request(forbid_req).await.expect_err("forbidden trailer set-cookie must fail finish");
  assert!(
    matches!(forbid_err, WasmHostError::Plugin { ref source, .. } if matches!(source.as_ref(), WasmHostError::GuestError(msg) if msg.contains("http-response-incomplete") || msg.contains("forbidden HTTP trailer"))),
    "expected concrete WasmHostError::GuestError on forbidden trailer finish, got: {forbid_err:?}"
  );
  let mut forbid_stream_req = wasi_empty_streaming_get("/forbidden", 64 * 1024);
  forbid_stream_req.headers.push(("x-forbid".into(), b"1".to_vec()));
  let forbid_stream_resp = h.handle_wasi_http_request_streaming(forbid_stream_req).await.expect("streaming headers flush before forbidden trailer finish");
  let forbid_trailers_rx = forbid_stream_resp.take_trailers_receiver();
  let mut forbid_body = forbid_stream_resp.body;
  let mut saw_trailer_err = None;
  while let Some(item) = futures_util::StreamExt::next(&mut forbid_body).await {
    if let Err(err) = item {
      saw_trailer_err = Some(err.to_string());
      break;
    }
  }
  assert!(saw_trailer_err.as_deref().is_some_and(|m| m.contains("forbidden HTTP trailer")), "expected streaming body error citing forbidden HTTP trailer, got: {saw_trailer_err:?}");
  let trailers_err = forbid_trailers_rx.await.expect("oneshot").expect_err("expected trailers receiver error on forbidden set-cookie trailer");
  assert!(matches!(trailers_err, cordis_package_wasm::WasiHttpErrorCode::HttpResponseIncomplete), "expected HttpResponseIncomplete on forbidden set-cookie trailer, got: {trailers_err:?}");

  // Server bridge forwards sanitized trailers into cordis_server::HttpResponseData::trailers().
  #[cfg(feature = "bridge-server")]
  {
    use cordis_package_wasm::bridges::WasmHttpBridge;
    use cordis_server::{Server, ServerConfig};
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    let bridge = WasmHttpBridge::new(server.clone());
    let _route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi-trailers", h.clone(), 64 * 1024).unwrap();
    let srv_resp = server.inject(Request::get("/wasi-trailers")).await;
    assert_eq!(srv_resp.status, 200);
    let slot = srv_resp.trailers.clone();
    let body_bytes = srv_resp.body.into_bytes().await.unwrap();
    assert_eq!(body_bytes.as_ref(), b"hello-trailers");
    let srv_trailers = slot.expect("server trailers slot").get().expect("populated server trailers");
    assert_eq!(srv_trailers.get("x-checksum"), Some("sha256=ok"));
  }
  f.dispose().await.expect("dispose trailer-resp");

  // 2. External outbound request with valid request trailers delivers them over HTTP/1.1 chunked encoding,
  //    while forbidden outbound request trailers still fail closed with HttpProtocolError.
  let (tr_tx, mut tr_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, Vec<(String, String)>)>();
  let (ok_auth, ok_task) = spawn_tcp_server(1, move |_, mut sock| {
    let tr_tx = tr_tx.clone();
    async move {
      let (raw, header_end) = read_http_headers(&mut sock).await;
      let mut rest = raw[header_end..].to_vec();
      let mut buf = [0u8; 4096];
      let mut body = Vec::new();
      let mut trailers = Vec::new();
      loop {
        let line_end = loop {
          if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            break pos;
          }
          let n = sock.read(&mut buf).await.expect("read chunk size");
          assert!(n > 0, "eof before chunk size");
          rest.extend_from_slice(&buf[..n]);
        };
        let sz = usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).expect("hex").trim(), 16).expect("hex size");
        rest.drain(..line_end + 2);
        if sz == 0 {
          break;
        }
        while rest.len() < sz + 2 {
          let n = sock.read(&mut buf).await.expect("read chunk data");
          assert!(n > 0, "eof in chunk data");
          rest.extend_from_slice(&buf[..n]);
        }
        body.extend_from_slice(&rest[..sz]);
        rest.drain(..sz + 2);
      }
      loop {
        let line_end = loop {
          if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            break pos;
          }
          let n = sock.read(&mut buf).await.expect("read trailer line");
          assert!(n > 0, "eof before trailer terminator");
          rest.extend_from_slice(&buf[..n]);
        };
        if line_end == 0 {
          rest.drain(..2);
          break;
        }
        let line = std::str::from_utf8(&rest[..line_end]).expect("utf8 trailer").to_owned();
        rest.drain(..line_end + 2);
        if let Some((k, v)) = line.split_once(':') {
          trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
      }
      tr_tx.send((body, trailers)).unwrap();
      let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
      sock.write_all(resp.as_bytes()).await.expect("write resp");
    }
  })
  .await;
  let ext_trailer_data = format!(r#"(data (i32.const 1024) "{ok_auth}") (data (i32.const 1280) "/up") (data (i32.const 1300) "x-req-tr") (data (i32.const 1320) "v1")"#);
  let mut ext_imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  ext_imports.extend(["out-req-set-method", "out-req-body", "fields-append"]);
  let ext_trailer_body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $tr i32) (local $fut i32) (local $poll i32)
        (local.set $oreq (call $out-req-new (call $fields-new)))
        (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {})))
        (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 3)))
        (call $out-req-body (local.get $oreq) (i32.const 2048))
        (local.set $req_body (i32.load (i32.const 2052)))
        (local.set $tr (call $fields-new))
        (call $fields-append (local.get $tr) (i32.const 1300) (i32.const 8) (i32.const 1320) (i32.const 2) (i32.const 2048))
        (call $body-finish (local.get $req_body) (i32.const 1) (local.get $tr) (i32.const 2048))
        (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
        (local.set $fut (i32.load (i32.const 2056)))
        (local.set $poll (call $fut-sub (local.get $fut)))
        (call $poll-block (local.get $poll))
        (call $poll-drop (local.get $poll))
        (call $fut-get (local.get $fut) (i32.const 2048))
        (if (i32.eq (i32.load8_u (i32.const 2064)) (i32.const 1))
          (then
            (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (return)))
        (call $outparam-set (local.get $out) (i32.const 0) (call $resp-new (call $fields-new)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
    ok_auth.len()
  );
  let ext_trailer_wasm = compile_wasi_http_component(
    "ext-req-trailers",
    WasiHttpWatSpec { pages: 2, bump_start: 16384, outgoing_handler: true, data: &ext_trailer_data, imports: &ext_imports, body: &ext_trailer_body, ..Default::default() },
  );
  let ext_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{ok_auth}")]);
  let (f_ext, h_ext) = mount_loaded(&ctx, &ext_loader, "ext-req-trailers", ext_trailer_wasm).await.expect("mount ext-req-trailers");
  let ext_resp = h_ext.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("external outbound request with trailers should succeed");
  assert_eq!(ext_resp.status, 200);
  let (srv_body, srv_trailers) = tr_rx.recv().await.expect("server received chunked request with trailers");
  assert!(srv_body.is_empty());
  assert_eq!(srv_trailers, vec![("x-req-tr".to_owned(), "v1".to_owned())]);
  f_ext.dispose().await.expect("dispose ext-req-trailers");
  ok_task.await.expect("ok_task");

  // 3. Forbidden outbound request trailer (set-cookie) on external call fails closed with HttpProtocolError.
  let forb_data = format!(r#"(data (i32.const 1024) "{ok_auth}") (data (i32.const 1280) "/up") (data (i32.const 1300) "set-cookie") (data (i32.const 1320) "a=1")"#);
  let forb_body = format!(
    r#"(local $oreq i32) (local $req_body i32) (local $tr i32) (local $fut i32) (local $poll i32)
        (local.set $oreq (call $out-req-new (call $fields-new)))
        (drop (call $out-req-set-method (local.get $oreq) (i32.const 2) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
        (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {})))
        (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 3)))
        (call $out-req-body (local.get $oreq) (i32.const 2048))
        (local.set $req_body (i32.load (i32.const 2052)))
        (local.set $tr (call $fields-new))
        (call $fields-append (local.get $tr) (i32.const 1300) (i32.const 10) (i32.const 1320) (i32.const 3) (i32.const 2048))
        (call $body-finish (local.get $req_body) (i32.const 1) (local.get $tr) (i32.const 2048))
        (if (i32.eq (i32.load8_u (i32.const 2048)) (i32.const 1))
          (then
            (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (return)))
        (call $outparam-set (local.get $out) (i32.const 0) (call $resp-new (call $fields-new)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
    ok_auth.len()
  );
  let forb_wasm = compile_wasi_http_component(
    "ext-forb-req-trailers",
    WasiHttpWatSpec { pages: 2, bump_start: 16384, outgoing_handler: true, data: &forb_data, imports: &ext_imports, body: &forb_body, ..Default::default() },
  );
  let (f_forb, h_forb) = mount_loaded(&ctx, &ext_loader, "ext-forb-req-trailers", forb_wasm).await.expect("mount ext-forb-req-trailers");
  let forb_err = h_forb.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("forbidden outbound request trailer must fail closed");
  assert!(forb_err.to_string().contains("HttpProtocolError"), "expected HttpProtocolError for forbidden outbound trailer, got: {forb_err}");
  f_forb.dispose().await.expect("dispose ext-forb-req-trailers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_external_inbound_trailers_sanitization_and_heap_budget() {
  let (srv_auth, srv_task) = spawn_tcp_server(2, |req_idx, mut sock| async move {
    let _ = read_http_headers(&mut sock).await;
    if req_idx == 0 {
      let body = "ext-chunked-body";
      let resp = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\nX-Up-Sig: sha256=ok\r\nSet-Cookie: evil=1\r\nHost: spoof.test\r\nX-Up-Note: kept\r\n\r\n",
        body.len()
      );
      sock.write_all(resp.as_bytes()).await.expect("write chunked resp with trailers");
    } else {
      let big_val = "v".repeat(2048);
      let body = "ok";
      let resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\nX-Huge-Trailer: {big_val}\r\n\r\n", body.len());
      sock.write_all(resp.as_bytes()).await.expect("write oversized trailer resp");
    }
  })
  .await;

  let guest_src = format!(
    r#"
use cordis_package_sdk::wasi_http::{{HttpHandler, Request, Response, Scheme, send}};

struct ExtTrailerClient;
impl HttpHandler for ExtTrailerClient {{
  type Response = Response;
  fn handle(_req: Request) -> Response {{
    let out = Request::get("/ext").scheme(Scheme::Http).authority("{srv_auth}");
    match send(&out) {{
      Ok(resp) => {{
        let sig = resp.trailers().and_then(|t| t.get("x-up-sig")).unwrap_or("<none>");
        let note = resp.trailers().and_then(|t| t.get("x-up-note")).unwrap_or("<none>");
        let cookie = resp.trailers().and_then(|t| t.get("set-cookie")).unwrap_or("<stripped>");
        let host = resp.trailers().and_then(|t| t.get("host")).unwrap_or("<stripped>");
        Response::text(format!("{{}}|sig={{sig}}|note={{note}}|cookie={{cookie}}|host={{host}}", resp.body_text().unwrap_or("")))
      }}
      Err(err) => Response::bad_gateway(format!("err:{{err}}")),
    }}
  }}
}}
cordis_package_sdk::export_http_handler!(ExtTrailerClient);
"#
  );
  let wasm = build_sdk_http_component("sdk-ext-inbound-trailers", &guest_src);
  let ctx = Context::new();

  // 1. Valid inbound trailers delivered; forbidden trailers (set-cookie, host) stripped by sanitize_inbound_trailers.
  let loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{srv_auth}")]);
  let (f1, h1) = mount_loaded(&ctx, &loader, "sdk-ext-tr-ok", wasm.clone()).await.expect("mount ok");
  let r1 = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("ext inbound trailers ok");
  assert_eq!(r1.status, 200);
  assert_eq!(std::str::from_utf8(&r1.body).unwrap(), "ext-chunked-body|sig=sha256=ok|note=kept|cookie=<stripped>|host=<stripped>");
  f1.dispose().await.expect("dispose ok");

  // 2. Oversized external inbound trailers obey HostHeapBudget and trap when budget is exceeded.
  let tight_limits = WasmResourceLimits { max_wasi_http_host_bytes: 512, ..WasmResourceLimits::default() };
  let tight_loader = outbound_loader(tight_limits, [format!("http://{srv_auth}")]);
  let (f2, h2) = mount_loaded(&ctx, &tight_loader, "sdk-ext-tr-budget", wasm).await.expect("mount budget");
  let budget_err = h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("oversized inbound trailers must exceed tight HostHeapBudget");
  assert!(budget_err.to_string().contains("WASI HTTP host heap budget exceeded"), "expected host heap budget trap, got: {budget_err}");
  f2.dispose().await.expect("dispose budget");
  srv_task.await.expect("srv_task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_sdk_buffered_response_trailers_and_outbound_trailer_error_propagation() {
  let sdk_guest_wasm = build_sdk_http_component(
    "sdk-http-trailers-guest",
    r#"
use cordis_package_sdk::wasi_http::{HttpHeaders, HttpHandler, Request, Response, Scheme, send};

struct TrailersHandler;
impl HttpHandler for TrailersHandler {
  type Response = Response;
  fn handle(req: Request) -> Response {
    match req.path() {
      "/buffered-trailers" => {
        let mut t = HttpHeaders::new();
        t.append("x-checksum", "sha256=buffered");
        t.append("x-note", "ok");
        Response::text("buffered-body").with_trailers(t)
      }
      "/empty-body-trailers" => {
        let mut t = HttpHeaders::new();
        t.append("x-empty-trailer", "yes");
        Response::ok(Vec::new()).with_trailers(t)
      }
      "/forbidden-trailer" => {
        let mut t = HttpHeaders::new();
        t.append("set-cookie", "a=1");
        Response::text("bad").with_trailers(t)
      }
      "/proxy-trailers" => {
        let mode = req.header_value("x-mode").unwrap_or("ok");
        let out = Request::get("/upstream").scheme(Scheme::Http).authority("hook.test").header("x-mode", mode);
        match send(&out) {
          Ok(resp) => {
            let tr = resp.trailers().and_then(|t| t.get("x-up-trl")).unwrap_or("<none>");
            Response::text(format!("ok:{}:{tr}", resp.body_text().unwrap_or("")))
          }
          Err(err) => Response::bad_gateway(format!("err:{err}")),
        }
      }
      "/invalid-scheme" => {
        let out = Request::get("/").scheme(Scheme::Other("1http".into())).authority("hook.test");
        match send(&out) {
          Ok(_) => Response::text("unexpected-ok"),
          Err(err) => Response::bad_request(format!("scheme-err:{err}")),
        }
      }
      _ => Response::not_found("unknown"),
    }
  }
}
cordis_package_sdk::export_http_handler!(TrailersHandler);
"#,
  );

  use cordis_package_wasm::{WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest, WasiHttpOutboundHookResponse};
  let ctx = Context::new();
  let loader = outbound_loader(WasmResourceLimits::default(), ["http://hook.test"]);
  let hook: WasiHttpOutboundHook = Arc::new(|req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      let mode = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-mode")).and_then(|(_, v)| std::str::from_utf8(v).ok()).unwrap_or("ok");
      match mode {
        "ok" => WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, Vec::new(), b"upstream-ok".to_vec()).with_trailers(vec![("x-up-trl".to_owned(), b"v1".to_vec())]))),
        "incomplete" => {
          let (tx, rx) = oneshot::channel();
          let _ = tx.send(Err(cordis_package_wasm::WasiHttpErrorCode::HttpResponseIncomplete));
          let mut resp = WasiHttpOutboundHookResponse::buffered(200, Vec::new(), b"partial".to_vec());
          resp.trailers = Some(rx);
          WasiHttpOutboundHookOutcome::Handled(Ok(resp))
        }
        "protocol-err" => {
          let (tx, rx) = oneshot::channel();
          let _ = tx.send(Err(cordis_package_wasm::WasiHttpErrorCode::HttpProtocolError));
          let mut resp = WasiHttpOutboundHookResponse::buffered(200, Vec::new(), b"partial".to_vec());
          resp.trailers = Some(rx);
          WasiHttpOutboundHookOutcome::Handled(Ok(resp))
        }
        _ => WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, Vec::new(), b"none".to_vec()))),
      }
    })
  });
  loader.set_outbound_http_hook(Some(hook));
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sdk-trailers", sdk_guest_wasm).await.expect("mount sdk-trailers");

  // 1. Buffered HttpHandler response forwards trailers via write_response_out.
  let r1 = handle.handle_wasi_http_request(wasi_get_request("localhost", "/buffered-trailers")).await.expect("buffered trailers");
  assert_eq!((r1.status, r1.body.as_slice()), (200, b"buffered-body".as_slice()));
  let t1 = r1.trailers.expect("buffered response trailers must be forwarded");
  assert!(t1.iter().any(|(k, v)| k == "x-checksum" && v == b"sha256=buffered"), "missing x-checksum in {t1:?}");
  assert!(t1.iter().any(|(k, v)| k == "x-note" && v == b"ok"), "missing x-note in {t1:?}");

  // 2. Buffered HttpHandler response with empty body still forwards trailers.
  let r2 = handle.handle_wasi_http_request(wasi_get_request("localhost", "/empty-body-trailers")).await.expect("empty body trailers");
  assert_eq!((r2.status, r2.body.as_slice()), (200, b"".as_slice()));
  assert_eq!(r2.trailers.as_deref(), Some(&[("x-empty-trailer".to_owned(), b"yes".to_vec())][..]));

  // 3. Forbidden trailer on buffered response falls back cleanly to 500 before committing headers.
  let r3 = handle.handle_wasi_http_request(wasi_get_request("localhost", "/forbidden-trailer")).await.expect("forbidden trailer fallback");
  assert_eq!(r3.status, 500);
  assert!(r3.trailers.is_none());

  // 4. Outbound send() receives valid upstream trailers.
  let mut req_ok = wasi_get_request("localhost", "/proxy-trailers");
  req_ok.headers.push(("x-mode".to_owned(), b"ok".to_vec()));
  let r4 = handle.handle_wasi_http_request(req_ok).await.expect("proxy ok trailers");
  assert_eq!((r4.status, std::str::from_utf8(&r4.body).unwrap()), (200, "ok:upstream-ok:v1"));

  // 5. Outbound send() propagates trailer read errors instead of swallowing them into None.
  for (mode, expected_substr) in [("incomplete", "incomplete"), ("protocol-err", "protocol error")] {
    let mut req_err = wasi_get_request("localhost", "/proxy-trailers");
    req_err.headers.push(("x-mode".to_owned(), mode.as_bytes().to_vec()));
    let resp = handle.handle_wasi_http_request(req_err).await.expect("proxy trailer error response");
    let body = std::str::from_utf8(&resp.body).unwrap();
    assert_eq!(resp.status, 502, "mode {mode} must propagate trailer error, got body: {body}");
    assert!(body.contains(expected_substr), "mode {mode} expected {expected_substr:?} in {body:?}");
  }

  // 6. OutgoingRequest::set_scheme rejects non-alphabetic leading byte.
  let r6 = handle.handle_wasi_http_request(wasi_get_request("localhost", "/invalid-scheme")).await.expect("invalid scheme response");
  assert_eq!(r6.status, 400);
  assert!(std::str::from_utf8(&r6.body).unwrap().contains("invalid outgoing HTTP scheme"));

  fiber.dispose().await.expect("dispose sdk-trailers");
}

#[tokio::test]
async fn wasi_http_borrowed_error_code_bounds_control_bytes_fuel_and_heap_budget() {
  let ctx = Context::new();
  // 1. Oversized control-byte InternalError(Some("\x01" * 10_000)) on both buffered & streaming paths:
  //    must be bounded to <= 4 KiB without 6x expansion or panic.
  let ctrl_err_wasm = compile_wasi_http_component(
    "ctrl-err-code",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 65536,
      imports: &["outparam-set"],
      body: r#"
        (local $i i32)
        (loop $fill
          (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 1))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $fill (i32.lt_u (local.get $i) (i32.const 10000)))
        )
        (call $outparam-set (local.get $out) (i32.const 1) (i32.const 38) (i32.const 1) (i64.const 8192) (i32.const 10000) (i32.const 0) (i32.const 0) (i32.const 0))
      "#,
      ..Default::default()
    },
  );
  let loader = permissive_loader(WasmResourceLimits::default());
  let (f1, h1) = mount_loaded(&ctx, &loader, "ctrl-err-code", ctrl_err_wasm.clone()).await.expect("mount ctrl-err-code");

  let buf_err = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("buffered InternalError must fail");
  let buf_msg = buf_err.to_string();
  assert!(buf_msg.contains("wasi:http response error: InternalError("), "unexpected buffered error: {buf_msg}");
  assert!(buf_msg.len() <= 4096 + 256, "buffered error message must stay bounded to ~4 KiB, got {} bytes", buf_msg.len());

  let stream_err = h1.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/", 1024)).await.err().expect("streaming InternalError must fail");
  let stream_msg = stream_err.to_string();
  assert!(stream_msg.contains("wasi:http response error: InternalError("), "unexpected streaming error: {stream_msg}");
  assert!(stream_msg.len() <= 4096 + 256, "streaming error message must stay bounded to ~4 KiB, got {} bytes", stream_msg.len());
  f1.dispose().await.expect("dispose ctrl-err-code");

  // 2. Host-call budget exhausted BEFORE lifting ErrorCode string.
  let tight_loader = permissive_loader(WasmResourceLimits { max_host_calls: Some(0), ..Default::default() });
  let (f2, h2) = mount_loaded(&ctx, &tight_loader, "ctrl-err-hc", ctrl_err_wasm).await.expect("mount ctrl-err-hc");
  let hc_err = h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("zero host calls must trap before lifting ErrorCode").to_string();
  assert!(hc_err.contains("host call limit"), "expected host call limit trap, got: {hc_err}");
  f2.dispose().await.expect("dispose ctrl-err-hc");

  // 3. Exhausted HostHeapBudget traps on response-outparam.set(Err(...)) on both buffered and streaming paths.
  let heap_err_wasm = compile_wasi_http_component(
    "heap-err-code",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 65536,
      data: r#"(data (i32.const 1024) "x-pad")"#,
      imports: &["fields-new", "fields-append", "outparam-set"],
      body: r#"
        (local $f i32) (local $i i32)
        (loop $fill
          (i32.store8 (i32.add (i32.const 8192) (local.get $i)) (i32.const 65))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $fill (i32.lt_u (local.get $i) (i32.const 4000)))
        )
        (local.set $f (call $fields-new))
        ;; Reserve ~4000 bytes in HostHeapBudget so little remains for the 4 KiB error message.
        (call $fields-append (local.get $f) (i32.const 1024) (i32.const 5) (i32.const 8192) (i32.const 3500) (i32.const 2048))
        (call $outparam-set (local.get $out) (i32.const 1) (i32.const 38) (i32.const 1) (i64.const 8192) (i32.const 3500) (i32.const 0) (i32.const 0) (i32.const 0))
      "#,
      ..Default::default()
    },
  );
  let heap_loader = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 5000, ..Default::default() });
  let (f3, h3) = mount_loaded(&ctx, &heap_loader, "heap-err-code", heap_err_wasm).await.expect("mount heap-err-code");

  let buf_heap_err = h3.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("buffered heap budget must trap").to_string();
  assert!(buf_heap_err.contains("WASI HTTP host heap budget exceeded"), "expected heap budget trap (buffered), got: {buf_heap_err}");

  let stream_heap_err = h3.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/", 1024)).await.err().expect("streaming heap budget must trap").to_string();
  assert!(stream_heap_err.contains("WASI HTTP host heap budget exceeded"), "expected heap budget trap (streaming), got: {stream_heap_err}");
  f3.dispose().await.expect("dispose heap-err-code");
}

#[tokio::test]
async fn wasi_http_streaming_reconciles_pending_wasi_fuel_and_reports_exact_usage() {
  let ctx = Context::new();
  // Streaming HTTP handler that calls monotonic-clock.now (burning host_call_fuel_cost),
  // runs a WASM loop, and writes a streaming response.
  let fuel_stream_wasm = compile_wasi_http_component(
    "stream-wasi-fuel",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      mono_clock: true,
      data: r#"(data (i32.const 1024) "ok")"#,
      imports: &["fields-new", "resp-new", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish", "outparam-set", "clock-sub"],
      body: r#"
        (local $resp i32) (local $body i32) (local $stream i32) (local $i i32)
        (drop (call $clock-sub (i64.const 0)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $body (i32.load (i32.const 2052)))
        (call $body-write (local.get $body) (i32.const 2048))
        (local.set $stream (i32.load (i32.const 2052)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 2) (i32.const 2048))
        (call $stream-drop (local.get $stream))
        (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
        ;; Burn additional WASM fuel AFTER response headers/body are already sent so completion reconciliation catches it.
        (loop $burn (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $burn (i32.lt_u (local.get $i) (i32.const 12000))))
      "#,
      ..Default::default()
    },
  );
  // 8 host calls * 10_000 = 80_000 + ~40_000 WASM loop > 100_000 budget -> must trap with OutOfFuel.
  let err_notify = Arc::new(Notify::new());
  let err_notify_cb = Arc::clone(&err_notify);
  let observer = WasmPluginObserver::new().with_on_error(move |_| err_notify_cb.notify_one());
  let loader = permissive_loader(WasmResourceLimits { initial_fuel: Some(100_000), host_call_fuel_cost: Some(10_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let compiled = compile_bytes(&loader, "stream-wasi-fuel", fuel_stream_wasm, CompileOptions::default()).await.unwrap();
  let comp = loader.into_component(compiled, ComponentOptions::new().with_observer(observer.clone())).unwrap();
  let fiber = ctx.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  let handle = observer.latest_handle().unwrap();

  let stream_res = handle.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/", 1024)).await;
  match stream_res {
    Err(err) => assert_eq!(err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(100_000) }), "expected OutOfFuel, got: {err}"),
    Ok(mut resp) => {
      // Headers may have been flushed before the post-body burn loop trapped; draining the stream
      // completes the background task and records the reconciled OutOfFuel telemetry.
      let mut saw_err = false;
      while let Some(chunk) = futures_util::StreamExt::next(&mut resp.body).await {
        if chunk.is_err() {
          saw_err = true;
          break;
        }
      }
      tokio::time::timeout(Duration::from_secs(5), err_notify.notified()).await.expect("observer on_error must fire after streaming OutOfFuel");
      assert!(saw_err || observer.last_fuel_consumed() == 100_000, "expected OutOfFuel on streaming completion, fuel={}", observer.last_fuel_consumed());
    }
  }
  assert_eq!(observer.last_fuel_consumed(), 100_000);
  fiber.dispose().await.expect("dispose stream-wasi-fuel");
}

#[tokio::test]
async fn wasi_http_incoming_body_stream_parent_child_lifetime_enforced() {
  let ctx = Context::new();
  let loader = default_loader();

  let build_parent_child_wat = |action: &str| -> Vec<u8> {
    let types_decl = common::WASI_HTTP_TYPES_IMPORT_DECL.replace(
      r#"(export "[method]incoming-body.stream" (func (param "self" (borrow $inc-body)) (result (result (own $is)))))"#,
      r#"(export "[method]incoming-body.stream" (func (param "self" (borrow $inc-body)) (result (result (own $is)))))
        (export "future-trailers" (type $fut-trailers (sub resource)))
        (export "[static]incoming-body.finish" (func (param "this" (own $inc-body)) (result (own $fut-trailers))))"#,
    );
    let wat = format!(
      r#"(component
        {types_decl}
        {mem}
        (alias export $io-streams "input-stream" (type $in-stream))
        (alias export $http-types "incoming-request" (type $inc-req))
        (alias export $http-types "incoming-body" (type $inc-body))
        (alias export $http-types "response-outparam" (type $resp-out))
        (alias export $http-types "[constructor]fields" (func $fields-new))
        (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
        (alias export $http-types "[method]incoming-request.consume" (func $req-consume))
        (alias export $http-types "[method]incoming-body.stream" (func $body-stream))
        (alias export $http-types "[static]incoming-body.finish" (func $body-finish))
        (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
        (core func $c-fields-new (canon lower (func $fields-new)))
        (core func $c-resp-new (canon lower (func $resp-new)))
        (core func $c-req-consume (canon lower (func $req-consume) (memory $memory)))
        (core func $c-body-stream (canon lower (func $body-stream) (memory $memory)))
        (core func $c-body-finish (canon lower (func $body-finish)))
        (core func $c-outparam-set (canon lower (func $outparam-set) (memory $memory)))
        (core func $c-drop-body (canon resource.drop $inc-body))
        (core func $c-drop-stream (canon resource.drop $in-stream))
        (core module $impl
          (import "env" "memory" (memory 1))
          (import "env" "fields-new" (func $fields-new (result i32)))
          (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
          (import "env" "req-consume" (func $req-consume (param i32 i32)))
          (import "env" "body-stream" (func $body-stream (param i32 i32)))
          (import "env" "body-finish" (func $body-finish (param i32) (result i32)))
          (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
          (import "env" "drop-body" (func $drop-body (param i32)))
          (import "env" "drop-stream" (func $drop-stream (param i32)))
          (func (export "handle") (param $req i32) (param $out i32)
            (local $body i32) (local $stream i32) (local $resp i32)
            (call $req-consume (local.get $req) (i32.const 1024))
            (local.set $body (i32.load (i32.const 1028)))
            (call $body-stream (local.get $body) (i32.const 1056))
            (local.set $stream (i32.load (i32.const 1060)))
            {action}
            (local.set $resp (call $resp-new (call $fields-new)))
            (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
          )
        )
        (core instance $impl_inst (instantiate $impl (with "env" (instance
          (export "memory" (memory $memory))
          (export "fields-new" (func $c-fields-new))
          (export "resp-new" (func $c-resp-new))
          (export "req-consume" (func $c-req-consume))
          (export "body-stream" (func $c-body-stream))
          (export "body-finish" (func $c-body-finish))
          (export "outparam-set" (func $c-outparam-set))
          (export "drop-body" (func $c-drop-body))
          (export "drop-stream" (func $c-drop-stream))
        ))))
        (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
        (instance $ih
          (export "incoming-request" (type $inc-req))
          (export "response-outparam" (type $resp-out))
          (export "handle" (func $lifted-handle))
        )
        (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
      )"#,
      mem = common::mem_mod_wat(1, 4096, ""),
    );
    wat::parse_str(&wat).expect("parse incoming-body parent-child WAT")
  };

  // 1. Dropping incoming-body while its child input-stream is still open must trap with "resource has children".
  let drop_early_wasm = build_parent_child_wat("(call $drop-body (local.get $body))");
  let (f1, h1) = mount_loaded(&ctx, &loader, "drop-body-early", drop_early_wasm).await.expect("mount drop-early");
  let err1 = h1.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("dropping body before stream must trap").to_string();
  assert!(err1.contains("resource has children"), "expected resource has children trap on early drop, got: {err1}");
  f1.dispose().await.expect("dispose drop-early");

  // 2. Finishing incoming-body while its child input-stream is still open must trap with "resource has children".
  let finish_early_wasm = build_parent_child_wat("(drop (call $body-finish (local.get $body)))");
  let (f2, h2) = mount_loaded(&ctx, &loader, "finish-body-early", finish_early_wasm).await.expect("mount finish-early");
  let err2 = h2.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("finishing body before stream drop must trap").to_string();
  assert!(err2.contains("resource has children"), "expected resource has children trap on early finish, got: {err2}");
  f2.dispose().await.expect("dispose finish-early");

  // 3. Dropping the child input-stream BEFORE calling incoming-body.finish succeeds cleanly.
  let proper_order_wasm = build_parent_child_wat("(call $drop-stream (local.get $stream)) (drop (call $body-finish (local.get $body)))");
  let (f3, h3) = mount_loaded(&ctx, &loader, "drop-stream-then-finish", proper_order_wasm).await.expect("mount proper-order");
  let resp = h3.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("dropping stream before finish must succeed");
  assert_eq!(resp.status, 200);
  f3.dispose().await.expect("dispose proper-order");
}

#[tokio::test]
async fn wasi_http_dynamic_0_2_12_export_and_fields_clone_reserves_budget_first() {
  // Component importing wasi:http/types@0.2.12 and exporting wasi:http/incoming-handler@0.2.12
  // (beyond the old hardcoded 0.2.0..=0.2.6 list) that constructs a header field near the
  // host heap budget and calls fields.clone, verifying fail-closed budget enforcement.
  let types_decl = common::WASI_HTTP_TYPES_IMPORT_DECL.replace("wasi:http/types@0.2.0", "wasi:http/types@0.2.12");
  let wat = format!(
    r#"(component
      {types_decl}
      {mem}
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (alias export $http-types "[constructor]fields" (func $new-fields))
      (alias export $http-types "[method]fields.append" (func $fields-append))
      (alias export $http-types "[method]fields.clone" (func $fields-clone))
      (alias export $http-types "[constructor]outgoing-response" (func $new-resp))
      (alias export $http-types "[static]response-outparam.set" (func $set-resp))
      (core func $c-new-fields (canon lower (func $new-fields)))
      (core func $c-append (canon lower (func $fields-append) (memory $memory)))
      (core func $c-clone (canon lower (func $fields-clone)))
      (core func $c-new-resp (canon lower (func $new-resp)))
      (core func $c-set-resp (canon lower (func $set-resp) (memory $memory)))
      (core module $impl_mod
        (import "env" "memory" (memory 1))
        (import "env" "new-fields" (func $new-fields (result i32)))
        (import "env" "append" (func $append (param i32 i32 i32 i32 i32 i32)))
        (import "env" "clone" (func $clone (param i32) (result i32)))
        (import "env" "new-resp" (func $new-resp (param i32) (result i32)))
        (import "env" "set-resp" (func $set-resp (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
        (data (i32.const 1024) "x-big")
        (func (export "handle") (param $req i32) (param $out i32)
          (local $f i32) (local $c i32) (local $resp i32) (local $i i32)
          ;; Fill 2048 bytes of 'a' at offset 2048 for header value
          (loop $fill
            (i32.store8 (i32.add (i32.const 2048) (local.get $i)) (i32.const 97))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $fill (i32.lt_u (local.get $i) (i32.const 2048)))
          )
          (local.set $f (call $new-fields))
          (call $append (local.get $f) (i32.const 1024) (i32.const 5) (i32.const 2048) (i32.const 2048) (i32.const 512))
          (local.set $c (call $clone (local.get $f)))
          (local.set $resp (call $new-resp (local.get $c)))
          (call $set-resp (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        )
      )
      (core instance $impl_inst (instantiate $impl_mod (with "env" (instance
        (export "memory" (memory $memory))
        (export "new-fields" (func $c-new-fields))
        (export "append" (func $c-append))
        (export "clone" (func $c-clone))
        (export "new-resp" (func $c-new-resp))
        (export "set-resp" (func $c-set-resp))
      ))))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih
        (export "incoming-request" (type $inc-req))
        (export "response-outparam" (type $resp-out))
        (export "handle" (func $lifted-handle))
      )
      (export "wasi:http/incoming-handler@0.2.12" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(1, 8192, ""),
  );
  let wasm = wat::parse_str(&wat).expect("parse 0.2.12 dynamic export WAT");
  let ctx = Context::new();

  // 1. With sufficient host heap budget, @0.2.12 export links and succeeds.
  let ok_loader = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 64 * 1024, ..Default::default() });
  let (f_ok, h_ok) = mount_loaded(&ctx, &ok_loader, "wasi-http-0212-ok", wasm.clone()).await.expect("mount 0.2.12");
  let resp = h_ok.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("0.2.12 handler must succeed");
  assert_eq!(resp.status, 200);
  f_ok.dispose().await.expect("dispose ok");

  // 2. With tight host heap budget (enough for one 2053-byte fields object, not two), fields.clone fails closed.
  let tight_loader = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 3000, ..Default::default() });
  let (f_tight, h_tight) = mount_loaded(&ctx, &tight_loader, "wasi-http-0212-tight", wasm).await.expect("mount tight 0.2.12");
  let err = h_tight.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect_err("fields.clone above budget must fail closed").to_string();
  assert!(err.contains("host heap budget exceeded"), "expected host heap budget error, got: {err}");
  f_tight.dispose().await.expect("dispose tight");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_outbound_hook_passthrough_preserves_bodyless_framing_streams_and_local_chaining() {
  use cordis_package_wasm::{WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest};
  let ctx = Context::new();

  // 1. Bodyless GET and HEAD passthrough to a real TCP server must omit `Transfer-Encoding: chunked` and `0\r\n\r\n`.
  let captured_wire = Arc::new(Mutex::new(Vec::new()));
  let captured_ref = Arc::clone(&captured_wire);
  let (wire_auth, wire_task) = spawn_tcp_server(2, move |_, mut sock| {
    let captured = Arc::clone(&captured_ref);
    async move {
      let (raw, header_end) = read_http_headers(&mut sock).await;
      let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
      let is_head = head.to_ascii_lowercase().starts_with("head ");
      captured.lock().unwrap().push((head, raw[header_end..].to_vec()));
      let resp: &[u8] = if is_head { b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" } else { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok" };
      sock.write_all(resp).await.expect("write wire response");
    }
  })
  .await;

  let head_data = format!(r#"(data (i32.const 1024) "{wire_auth}") (data (i32.const 1280) "/ping")"#);
  let mut head_imports = OUTBOUND_FORWARD_IMPORTS.to_vec();
  head_imports.push("out-req-set-method");
  let head_body = format!(
    r#"(local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32)
      (local.set $oreq (call $out-req-new (call $fields-new)))
      (drop (call $out-req-set-method (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {})))
      (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 5)))
      (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
      (local.set $fut (i32.load (i32.const 2056)))
      (local.set $poll (call $fut-sub (local.get $fut)))
      (call $poll-block (local.get $poll))
      (call $poll-drop (local.get $poll))
      (call $fut-get (local.get $fut) (i32.const 2048))
      {FORWARD_UPSTREAM_BODY_WAT}"#,
    wire_auth.len()
  );
  let head_wasm = compile_wasi_http_component(
    "outbound-head-client",
    WasiHttpWatSpec { pages: 2, bump_start: 8192, outgoing_handler: true, data: &head_data, imports: &head_imports, body: &head_body, ..Default::default() },
  );

  let wire_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{wire_auth}")]);
  let bodyless_seen = Arc::new(AtomicUsize::new(0));
  let bodyless_ref = Arc::clone(&bodyless_seen);
  wire_loader.set_outbound_http_hook(Some(Arc::new(move |mut req: WasiHttpOutboundHookRequest| {
    let seen = Arc::clone(&bodyless_ref);
    Box::pin(async move {
      assert!(req.body.is_none(), "bodyless guest {} request must pass body: None to outbound hook", req.method);
      seen.fetch_add(1, Ordering::SeqCst);
      req.headers.push(("x-hook-pass".into(), b"1".to_vec()));
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));

  let (f_get, h_get) = mount_loaded(&ctx, &wire_loader, "pass-get", build_wasi_http_outbound_client_wasm(&wire_auth, "/ping")).await.expect("mount pass-get");
  let get_resp = h_get.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("bodyless GET passthrough ok");
  assert_eq!((get_resp.status, get_resp.body.as_slice()), (200, b"ok".as_slice()));

  let (f_head, h_head) = mount_loaded(&ctx, &wire_loader, "pass-head", head_wasm).await.expect("mount pass-head");
  let head_resp = h_head.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("bodyless HEAD passthrough ok");
  assert_eq!((head_resp.status, head_resp.body.as_slice()), (200, b"".as_slice()));
  let _ = wire_task.await;
  assert_eq!(bodyless_seen.load(Ordering::SeqCst), 2);
  let wire_entries = captured_wire.lock().unwrap().clone();
  assert_eq!(wire_entries.len(), 2);
  for (expected_prefix, (head, tail)) in ["get /ping http/1.1", "head /ping http/1.1"].into_iter().zip(wire_entries.iter()) {
    let lower = head.to_ascii_lowercase();
    assert!(lower.starts_with(expected_prefix), "expected {expected_prefix:?}, got head: {head:?}");
    assert!(lower.contains("x-hook-pass: 1"), "missing hook header in {head:?}");
    assert!(!lower.contains("transfer-encoding"), "bodyless passthrough must omit Transfer-Encoding, got: {head:?}");
    assert!(!tail.windows(5).any(|w| w == b"0\r\n\r\n"), "bodyless passthrough must not send 0\\r\\n\\r\\n, got: {tail:?}");
    assert!(tail.is_empty(), "bodyless passthrough must send no body bytes, got: {tail:?}");
  }
  f_head.dispose().await.expect("dispose pass-head");
  f_get.dispose().await.expect("dispose pass-get");

  // 2. POST with guest body and hook-injected Some(stream) both stream payload intact on passthrough.
  let (echo_auth, echo_task) = spawn_tcp_server(2, |_, mut sock| async move {
    let (raw, header_end) = read_http_headers(&mut sock).await;
    let head = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let mut body = raw[header_end..].to_vec();
    let mut buf = [0u8; 4096];
    let decoded = if head.contains("transfer-encoding: chunked") {
      while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
        let n = sock.read(&mut buf).await.expect("read chunked post");
        if n == 0 {
          break;
        }
        body.extend_from_slice(&buf[..n]);
      }
      let mut out = Vec::new();
      let mut cur = body.as_slice();
      while let Some(pos) = cur.windows(2).position(|w| w == b"\r\n") {
        let sz = usize::from_str_radix(std::str::from_utf8(&cur[..pos]).expect("hex").trim(), 16).expect("hex size");
        cur = &cur[pos + 2..];
        if sz == 0 {
          break;
        }
        out.extend_from_slice(&cur[..sz]);
        cur = &cur[sz + 2..];
      }
      out
    } else {
      let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
      while body.len() < cl {
        let n = sock.read(&mut buf).await.expect("read cl post");
        if n == 0 {
          break;
        }
        body.extend_from_slice(&buf[..n]);
      }
      body.truncate(cl);
      body
    };
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", decoded.len());
    sock.write_all(resp.as_bytes()).await.expect("write echo headers");
    sock.write_all(&decoded).await.expect("write echo body");
  })
  .await;

  let post_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{echo_auth}")]);
  post_loader.set_outbound_http_hook(Some(Arc::new(|mut req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      if req.path_with_query.as_deref() == Some("/inject") {
        assert!(req.body.is_none(), "bodyless guest request before hook injection must have body: None");
        req.method = "POST".into();
        req.body = Some(Box::pin(futures_util::stream::once(async { Ok(cordis_http::Bytes::from_static(b"hook-injected-payload")) })));
      } else {
        assert!(req.body.is_some(), "streaming guest POST must pass body: Some(...) to outbound hook");
      }
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));

  let (f_post, h_post) = mount_loaded(&ctx, &post_loader, "pass-post", build_wasi_http_streaming_post_wasm(&echo_auth, "/upload", "guest-stream-payload")).await.expect("mount pass-post");
  let post_resp = h_post.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("guest POST passthrough ok");
  assert_eq!((post_resp.status, post_resp.body.as_slice()), (200, b"guest-stream-payload".as_slice()));

  let (f_inj, h_inj) = mount_loaded(&ctx, &post_loader, "pass-inject", build_wasi_http_outbound_client_wasm(&echo_auth, "/inject")).await.expect("mount pass-inject");
  let inj_resp = h_inj.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("hook-injected stream passthrough ok");
  assert_eq!((inj_resp.status, inj_resp.body.as_slice()), (200, b"hook-injected-payload".as_slice()));
  let _ = echo_task.await;
  f_inj.dispose().await.expect("dispose pass-inject");
  f_post.dispose().await.expect("dispose pass-post");

  // 3. Local plugin chaining (`t.local_target`) succeeds for bodyless, guest-streaming, and hook-injected passthrough requests.
  let echo_local_wasm = compile_wasi_http_component(
    "local-body-echo",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 16384,
      imports: &[
        "req-consume", "in-body-stream", "in-stream-read", "in-stream-drop", "fields-new", "resp-new", "resp-set-status", "resp-body", "body-write", "stream-write", "stream-drop", "body-finish",
        "outparam-set",
      ],
      body: r#"(local $ibody i32) (local $is i32) (local $resp i32) (local $obody i32) (local $os i32) (local $ptr i32) (local $len i32)
        (call $req-consume (local.get $req) (i32.const 2048))
        (local.set $ibody (i32.load (i32.const 2052)))
        (call $in-body-stream (local.get $ibody) (i32.const 2048))
        (local.set $is (i32.load (i32.const 2052)))
        (local.set $resp (call $resp-new (call $fields-new)))
        (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
        (call $resp-body (local.get $resp) (i32.const 2048))
        (local.set $obody (i32.load (i32.const 2052)))
        (call $body-write (local.get $obody) (i32.const 2048))
        (local.set $os (i32.load (i32.const 2052)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        (block $eof (loop $rd
          (call $in-stream-read (local.get $is) (i64.const 4096) (i32.const 2048))
          (br_if $eof (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)))
          (local.set $ptr (i32.load (i32.const 2052)))
          (local.set $len (i32.load (i32.const 2056)))
          (if (i32.gt_u (local.get $len) (i32.const 0)) (then
            (call $stream-write (local.get $os) (local.get $ptr) (local.get $len) (i32.const 2100))
          ))
          (br $rd)
        ))
        (call $in-stream-drop (local.get $is))
        (call $stream-drop (local.get $os))
        (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2048))"#,
      ..Default::default()
    },
  );
  let local_loader = permissive_loader(WasmResourceLimits::default()).with_allowed_outbound_hosts(["http://echo.cordis.internal"]).unwrap();
  let (f_local_svc, h_local_svc) = mount_loaded(&ctx, &local_loader, "local-echo-svc", echo_local_wasm).await.expect("mount local-echo-svc");
  local_loader.register_local_http_service("echo", h_local_svc).expect("register local echo");
  local_loader.set_outbound_http_hook(Some(Arc::new(|mut req: WasiHttpOutboundHookRequest| {
    Box::pin(async move {
      match req.path_with_query.as_deref() {
        Some("/empty") => assert!(req.body.is_none(), "bodyless local passthrough must have body: None"),
        Some("/inject-local") => {
          assert!(req.body.is_none(), "hook-injected local passthrough starts with body: None");
          req.method = "POST".into();
          req.body = Some(Box::pin(futures_util::stream::once(async { Ok(cordis_http::Bytes::from_static(b"local-hook-stream")) })));
        }
        _ => assert!(req.body.is_some(), "streaming local passthrough must have body: Some(...)"),
      }
      WasiHttpOutboundHookOutcome::Passthrough(req)
    })
  })));

  let (f_lget, h_lget) = mount_loaded(&ctx, &local_loader, "local-pass-get", build_wasi_http_outbound_client_wasm("echo.cordis.internal", "/empty")).await.expect("mount local-pass-get");
  let lget_resp = h_lget.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("bodyless local chain passthrough ok");
  assert_eq!((lget_resp.status, lget_resp.body.as_slice()), (200, b"".as_slice()));

  let (f_lpost, h_lpost) =
    mount_loaded(&ctx, &local_loader, "local-pass-post", build_wasi_http_streaming_post_wasm("echo.cordis.internal", "/echo", "local-guest-stream")).await.expect("mount local-pass-post");
  let lpost_resp = h_lpost.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("streaming local chain passthrough ok");
  assert_eq!((lpost_resp.status, lpost_resp.body.as_slice()), (200, b"local-guest-stream".as_slice()));

  let (f_linj, h_linj) = mount_loaded(&ctx, &local_loader, "local-pass-inj", build_wasi_http_outbound_client_wasm("echo.cordis.internal", "/inject-local")).await.expect("mount local-pass-inj");
  let linj_resp = h_linj.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.expect("hook-injected local chain passthrough ok");
  assert_eq!((linj_resp.status, linj_resp.body.as_slice()), (200, b"local-hook-stream".as_slice()));

  local_loader.set_outbound_http_hook(None);
  local_loader.unregister_local_http_service("echo");
  for f in [f_linj, f_lpost, f_lget, f_local_svc] {
    f.dispose().await.expect("dispose local chain");
  }
}

#[tokio::test]
async fn wasi_http_fields_pre_budget_and_http_handle_cap() {
  // 0. Limit validation and clamping for max_wasi_http_resources.
  let zero_http_res = WasmResourceLimits { max_wasi_http_resources: 0, ..WasmResourceLimits::default() };
  let zero_err = zero_http_res.validate().unwrap_err().to_string();
  assert!(zero_err.contains("max_wasi_http_resources"), "expected max_wasi_http_resources validation error, got: {zero_err}");
  let high = WasmResourceLimits { max_wasi_http_resources: 512, ..WasmResourceLimits::default() };
  let low = WasmResourceLimits { max_wasi_http_resources: 32, ..WasmResourceLimits::default() };
  assert_eq!(high.clamp_to(&low).max_wasi_http_resources, 32);

  let ctx = Context::new();

  // 1. 256 x 8 KiB fields.set under Minimal 4 MiB profile must fail closed in Pass 1 before allocating Vec<u8>.
  let set_256x8k_wat = format!(
    r#"(component
      (import "wasi:http/types@0.2.0" (instance $http-types
        (type $hdr-err-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
        (export "header-error" (type $hdr-err (eq $hdr-err-def)))
        (export "fields" (type $fields (sub resource)))
        (export "incoming-request" (type $inc-req (sub resource)))
        (export "response-outparam" (type $resp-out (sub resource)))
        (export "[constructor]fields" (func (result (own $fields))))
        (export "[method]fields.set" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list (list u8))) (result (result (error $hdr-err)))))
      ))
      {mem}
      (alias export $http-types "[constructor]fields" (func $fields-new))
      (alias export $http-types "[method]fields.set" (func $fields-set))
      (core func $c-fields-new (canon lower (func $fields-new)))
      (core func $c-fields-set (canon lower (func $fields-set) (memory $memory)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "fields-new" (func $fields-new (result i32)))
        (import "env" "fields-set" (func $fields-set (param i32 i32 i32 i32 i32 i32)))
        (func (export "handle") (param $req i32) (param $out i32)
          (local $f i32) (local $i i32) (local $off i32)
          (memory.fill (i32.const 16384) (i32.const 97) (i32.const 8192))
          (local.set $f (call $fields-new))
          (loop $fill
            (local.set $off (i32.add (i32.const 4096) (i32.mul (local.get $i) (i32.const 8))))
            (i32.store (local.get $off) (i32.const 16384))
            (i32.store (i32.add (local.get $off) (i32.const 4)) (i32.const 8192))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $fill (i32.lt_u (local.get $i) (i32.const 256)))
          )
          (call $fields-set (local.get $f) (i32.const 1024) (i32.const 6) (i32.const 4096) (i32.const 256) (i32.const 2048))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "fields-new" (func $c-fields-new))
        (export "fields-set" (func $c-fields-set))
      ))))
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
      (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(2, 32768, r#"(data (i32.const 1024) "x-bulk")"#),
  );
  let minimal_loader = permissive_loader(WasmResourceLimits::default());
  let (f_set, h_set) = mount_loaded(&ctx, &minimal_loader, "fields-set-256x8k", wat::parse_str(&set_256x8k_wat).unwrap()).await.unwrap();
  let set_err = h_set.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err().to_string();
  assert!(set_err.contains("header section exceeds limit") || set_err.contains("host heap budget exceeded"), "unexpected fields.set error: {set_err}");
  f_set.dispose().await.unwrap();

  // 2. fields.append and fields.entries fail closed when HostHeapBudget is exhausted.
  let append_entries_wat = format!(
    r#"(component
      (import "wasi:http/types@0.2.0" (instance $http-types
        (type $hdr-err-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
        (export "header-error" (type $hdr-err (eq $hdr-err-def)))
        (export "fields" (type $fields (sub resource)))
        (export "incoming-request" (type $inc-req (sub resource)))
        (export "response-outparam" (type $resp-out (sub resource)))
        (export "[constructor]fields" (func (result (own $fields))))
        (export "[method]fields.append" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list u8)) (result (result (error $hdr-err)))))
        (export "[method]fields.entries" (func (param "self" (borrow $fields)) (result (list (tuple string (list u8))))))
      ))
      {mem}
      (alias export $http-types "[constructor]fields" (func $fields-new))
      (alias export $http-types "[method]fields.append" (func $fields-append))
      (alias export $http-types "[method]fields.entries" (func $fields-entries))
      (core func $c-fields-new (canon lower (func $fields-new)))
      (core func $c-fields-append (canon lower (func $fields-append) (memory $memory)))
      (core func $c-fields-entries (canon lower (func $fields-entries) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "fields-new" (func $fields-new (result i32)))
        (import "env" "fields-append" (func $fields-append (param i32 i32 i32 i32 i32 i32)))
        (import "env" "fields-entries" (func $fields-entries (param i32 i32)))
        (func (export "handle") (param $req i32) (param $out i32)
          (local $f i32)
          (memory.fill (i32.const 4096) (i32.const 120) (i32.const 2048))
          (local.set $f (call $fields-new))
          (call $fields-append (local.get $f) (i32.const 1024) (i32.const 5) (i32.const 4096) (i32.const 2048) (i32.const 2048))
          (call $fields-entries (local.get $f) (i32.const 2048))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "fields-new" (func $c-fields-new))
        (export "fields-append" (func $c-fields-append))
        (export "fields-entries" (func $c-fields-entries))
      ))))
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
      (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(2, 16384, r#"(data (i32.const 1024) "x-val")"#),
  );
  let ae_wasm = wat::parse_str(&append_entries_wat).unwrap();
  // Budget too small for fields.append (2053 bytes + handle metadata): append traps.
  let append_tight = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 1500, ..Default::default() });
  let (f_ap, h_ap) = mount_loaded(&ctx, &append_tight, "fields-append-tight", ae_wasm.clone()).await.unwrap();
  let ap_err = h_ap.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err().to_string();
  assert!(ap_err.contains("host heap budget exceeded"), "expected append budget trap, got: {ap_err}");
  f_ap.dispose().await.unwrap();

  // Budget fits one 2053-byte header + handle metadata, but NOT the snapshot clone in fields.entries: entries traps.
  let entries_tight = permissive_loader(WasmResourceLimits { max_wasi_http_host_bytes: 3000, ..Default::default() });
  let (f_en, h_en) = mount_loaded(&ctx, &entries_tight, "fields-entries-tight", ae_wasm).await.unwrap();
  let en_err = h_en.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err().to_string();
  assert!(en_err.contains("host heap budget exceeded"), "expected entries budget trap, got: {en_err}");
  f_en.dispose().await.unwrap();

  // 3. Empty HTTP handles (fields, request-options, shared headers) hit max_wasi_http_resources before wasi_table starvation.
  let handle_flood_wat = format!(
    r#"(component
      (import "wasi:http/types@0.2.0" (instance $http-types
        (export "fields" (type $fields (sub resource)))
        (export "request-options" (type $req-opts (sub resource)))
        (export "incoming-request" (type $inc-req (sub resource)))
        (export "response-outparam" (type $resp-out (sub resource)))
        (export "[constructor]fields" (func (result (own $fields))))
        (export "[constructor]request-options" (func (result (own $req-opts))))
        (export "[method]incoming-request.headers" (func (param "self" (borrow $inc-req)) (result (own $fields))))
      ))
      {mem}
      (alias export $http-types "[constructor]fields" (func $fields-new))
      (alias export $http-types "[constructor]request-options" (func $opts-new))
      (alias export $http-types "[method]incoming-request.headers" (func $req-hdrs))
      (core func $c-fields-new (canon lower (func $fields-new)))
      (core func $c-opts-new (canon lower (func $opts-new)))
      (core func $c-req-hdrs (canon lower (func $req-hdrs)))
      (core module $impl
        (import "env" "memory" (memory 1))
        (import "env" "fields-new" (func $fields-new (result i32)))
        (import "env" "opts-new" (func $opts-new (result i32)))
        (import "env" "req-hdrs" (func $req-hdrs (param i32) (result i32)))
        (func (export "handle") (param $req i32) (param $out i32)
          (local $i i32)
          (loop $flood
            (drop (call $fields-new))
            (drop (call $opts-new))
            (drop (call $req-hdrs (local.get $req)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $flood (i32.lt_u (local.get $i) (i32.const 40)))
          )
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "fields-new" (func $c-fields-new))
        (export "opts-new" (func $c-opts-new))
        (export "req-hdrs" (func $c-req-hdrs))
      ))))
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
      (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(1, 8192, ""),
  );
  let cap_loader = permissive_loader(WasmResourceLimits { max_wasi_resources: 256, max_wasi_http_resources: 16, ..Default::default() });
  let (f_cap, h_cap) = mount_loaded(&ctx, &cap_loader, "http-handle-cap", wat::parse_str(&handle_flood_wat).unwrap()).await.unwrap();
  let cap_err = h_cap.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap_err().to_string();
  assert!(cap_err.contains("WASI HTTP resource limit exceeded"), "expected HTTP resource cap trap before wasi_table exhaustion, got: {cap_err}");
  f_cap.dispose().await.unwrap();
}

fn build_wasi_http_outbound_with_options_wasm(authority: &str, path: &str, first_byte_ns: u64, between_bytes_ns: u64) -> Vec<u8> {
  let types_decl = common::WASI_HTTP_TYPES_IMPORT_DECL;
  let wat = format!(
    r#"(component
      {types_decl}
      (alias export $io-streams "output-stream" (type $out-s))
      (alias export $http-types "outgoing-request" (type $out-req-t))
      (alias export $http-types "request-options" (type $req-opts-t))
      (alias export $http-types "future-incoming-response" (type $fut-resp-t))
      (alias export $http-types "error-code" (type $err-code-t))
      (import "wasi:http/outgoing-handler@0.2.0" (instance $out-handler
        (alias outer 1 $out-req-t (type $or-o))
        (export "outgoing-request" (type $or (eq $or-o)))
        (alias outer 1 $req-opts-t (type $ro-o))
        (export "request-options" (type $ro (eq $ro-o)))
        (alias outer 1 $fut-resp-t (type $fr-o))
        (export "future-incoming-response" (type $fr (eq $fr-o)))
        (alias outer 1 $err-code-t (type $ec-o))
        (export "error-code" (type $ec (eq $ec-o)))
        (export "handle" (func (param "request" (own $or)) (param "options" (option (own $ro))) (result (result (own $fr) (error $ec)))))
      ))
      {mem}
      (alias export $io-poll "[method]pollable.block" (func $poll-block))
      (alias export $io-streams "[method]input-stream.blocking-read" (func $in-read))
      (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $out-write))
      (alias export $http-types "[constructor]fields" (func $fields-new))
      (alias export $http-types "[constructor]outgoing-request" (func $oreq-new))
      (alias export $http-types "[method]outgoing-request.set-scheme" (func $oreq-scheme))
      (alias export $http-types "[method]outgoing-request.set-authority" (func $oreq-auth))
      (alias export $http-types "[method]outgoing-request.set-path-with-query" (func $oreq-path))
      (alias export $http-types "[constructor]request-options" (func $opts-new))
      (alias export $http-types "[method]request-options.set-first-byte-timeout" (func $opts-fb))
      (alias export $http-types "[method]request-options.set-between-bytes-timeout" (func $opts-bb))
      (alias export $http-types "[method]future-incoming-response.subscribe" (func $fut-sub))
      (alias export $http-types "[method]future-incoming-response.get" (func $fut-get))
      (alias export $http-types "[method]incoming-response.status" (func $ir-status))
      (alias export $http-types "[method]incoming-response.consume" (func $ir-consume))
      (alias export $http-types "[method]incoming-body.stream" (func $ib-stream))
      (alias export $http-types "[constructor]outgoing-response" (func $resp-new))
      (alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-status))
      (alias export $http-types "[method]outgoing-response.body" (func $resp-body))
      (alias export $http-types "[method]outgoing-body.write" (func $body-write))
      (alias export $http-types "[static]outgoing-body.finish" (func $body-finish))
      (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
      (alias export $out-handler "handle" (func $oh-handle))
      (core func $c-poll-block (canon lower (func $poll-block)))
      (core func $c-poll-drop (canon resource.drop $pollable))
      (core func $c-in-read (canon lower (func $in-read) (memory $memory) (realloc $realloc)))
      (core func $c-out-write (canon lower (func $out-write) (memory $memory)))
      (core func $c-out-drop (canon resource.drop $out-s))
      (core func $c-fields-new (canon lower (func $fields-new)))
      (core func $c-oreq-new (canon lower (func $oreq-new)))
      (core func $c-oreq-scheme (canon lower (func $oreq-scheme) (memory $memory)))
      (core func $c-oreq-auth (canon lower (func $oreq-auth) (memory $memory)))
      (core func $c-oreq-path (canon lower (func $oreq-path) (memory $memory)))
      (core func $c-opts-new (canon lower (func $opts-new)))
      (core func $c-opts-fb (canon lower (func $opts-fb)))
      (core func $c-opts-bb (canon lower (func $opts-bb)))
      (core func $c-fut-sub (canon lower (func $fut-sub)))
      (core func $c-fut-get (canon lower (func $fut-get) (memory $memory) (realloc $realloc)))
      (core func $c-ir-status (canon lower (func $ir-status)))
      (core func $c-ir-consume (canon lower (func $ir-consume) (memory $memory)))
      (core func $c-ib-stream (canon lower (func $ib-stream) (memory $memory)))
      (core func $c-resp-new (canon lower (func $resp-new)))
      (core func $c-resp-status (canon lower (func $resp-status)))
      (core func $c-resp-body (canon lower (func $resp-body) (memory $memory)))
      (core func $c-body-write (canon lower (func $body-write) (memory $memory)))
      (core func $c-body-finish (canon lower (func $body-finish) (memory $memory) (realloc $realloc)))
      (core func $c-outparam-set (canon lower (func $outparam-set) (memory $memory)))
      (core func $c-oh-handle (canon lower (func $oh-handle) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 2))
        (import "env" "poll-block" (func $poll-block (param i32)))
        (import "env" "poll-drop" (func $poll-drop (param i32)))
        (import "env" "in-stream-read" (func $in-stream-read (param i32 i64 i32)))
        (import "env" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
        (import "env" "stream-drop" (func $stream-drop (param i32)))
        (import "env" "fields-new" (func $fields-new (result i32)))
        (import "env" "out-req-new" (func $out-req-new (param i32) (result i32)))
        (import "env" "out-req-set-scheme" (func $out-req-set-scheme (param i32 i32 i32 i32 i32) (result i32)))
        (import "env" "out-req-set-authority" (func $out-req-set-authority (param i32 i32 i32 i32) (result i32)))
        (import "env" "out-req-set-path" (func $out-req-set-path (param i32 i32 i32 i32) (result i32)))
        (import "env" "opts-new" (func $opts-new (result i32)))
        (import "env" "opts-fb" (func $opts-fb (param i32 i32 i64) (result i32)))
        (import "env" "opts-bb" (func $opts-bb (param i32 i32 i64) (result i32)))
        (import "env" "fut-sub" (func $fut-sub (param i32) (result i32)))
        (import "env" "fut-get" (func $fut-get (param i32 i32)))
        (import "env" "in-resp-status" (func $in-resp-status (param i32) (result i32)))
        (import "env" "in-resp-consume" (func $in-resp-consume (param i32 i32)))
        (import "env" "in-body-stream" (func $in-body-stream (param i32 i32)))
        (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
        (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32)))
        (import "env" "resp-body" (func $resp-body (param i32 i32)))
        (import "env" "body-write" (func $body-write (param i32 i32)))
        (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
        (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
        (import "env" "oh-handle" (func $oh-handle (param i32 i32 i32 i32)))
        (func (export "handle") (param $req i32) (param $out i32)
          (local $hdrs i32) (local $oreq i32) (local $opts i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $status i32) (local $ibody i32) (local $istream i32) (local $chunk_ptr i32) (local $chunk_len i32) (local $resp i32) (local $obody i32) (local $ostream i32)
          (local.set $hdrs (call $fields-new))
          (local.set $oreq (call $out-req-new (local.get $hdrs)))
          (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
          (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
          (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const {path_len})))
          (local.set $opts (call $opts-new))
          (drop (call $opts-fb (local.get $opts) (i32.const 1) (i64.const {first_byte_ns})))
          (drop (call $opts-bb (local.get $opts) (i32.const 1) (i64.const {between_bytes_ns})))
          (call $oh-handle (local.get $oreq) (i32.const 1) (local.get $opts) (i32.const 2048))
          (if (i32.ne (i32.load8_u (i32.const 2048)) (i32.const 0)) (then
            (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2056)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (return)
          ))
          (local.set $fut (i32.load (i32.const 2056)))
          (local.set $poll (call $fut-sub (local.get $fut)))
          (call $poll-block (local.get $poll))
          (call $poll-drop (local.get $poll))
          (call $fut-get (local.get $fut) (i32.const 2048))
          (if (i32.ne (i32.load8_u (i32.const 2064)) (i32.const 0)) (then
            (call $outparam-set (local.get $out) (i32.const 1) (i32.load8_u (i32.const 2072)) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (return)
          ))
          {forward}
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "poll-block" (func $c-poll-block))
        (export "poll-drop" (func $c-poll-drop))
        (export "in-stream-read" (func $c-in-read))
        (export "stream-write" (func $c-out-write))
        (export "stream-drop" (func $c-out-drop))
        (export "fields-new" (func $c-fields-new))
        (export "out-req-new" (func $c-oreq-new))
        (export "out-req-set-scheme" (func $c-oreq-scheme))
        (export "out-req-set-authority" (func $c-oreq-auth))
        (export "out-req-set-path" (func $c-oreq-path))
        (export "opts-new" (func $c-opts-new))
        (export "opts-fb" (func $c-opts-fb))
        (export "opts-bb" (func $c-opts-bb))
        (export "fut-sub" (func $c-fut-sub))
        (export "fut-get" (func $c-fut-get))
        (export "in-resp-status" (func $c-ir-status))
        (export "in-resp-consume" (func $c-ir-consume))
        (export "in-body-stream" (func $c-ib-stream))
        (export "resp-new" (func $c-resp-new))
        (export "resp-set-status" (func $c-resp-status))
        (export "resp-body" (func $c-resp-body))
        (export "body-write" (func $c-body-write))
        (export "body-finish" (func $c-body-finish))
        (export "outparam-set" (func $c-outparam-set))
        (export "oh-handle" (func $c-oh-handle))
      ))))
      (alias export $http-types "incoming-request" (type $inc-req))
      (alias export $http-types "response-outparam" (type $resp-out))
      (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl_inst "handle")))
      (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
      (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
    )"#,
    mem = common::mem_mod_wat(2, 8192, &format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "{path}")"#)),
    auth_len = authority.len(),
    path_len = path.len(),
    first_byte_ns = first_byte_ns,
    between_bytes_ns = between_bytes_ns,
    forward = FORWARD_UPSTREAM_BODY_WAT,
  );
  wat::parse_str(&wat).expect("parse outbound-with-options WAT")
}

#[tokio::test]
async fn wasi_http_outbound_enforces_wasm_http_policy_timeout_limits() {
  use cordis_package_wasm::{WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest, WasiHttpOutboundHookResponse, WasmHttpPolicy};

  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<(Duration, Duration)>::new()));
  let seen_c = Arc::clone(&seen);
  let hook: WasiHttpOutboundHook = Arc::new(move |req: WasiHttpOutboundHookRequest| {
    let seen_c = Arc::clone(&seen_c);
    Box::pin(async move {
      seen_c.lock().unwrap().push((req.timeout, req.between_bytes_timeout));
      WasiHttpOutboundHookOutcome::Handled(Ok(WasiHttpOutboundHookResponse::buffered(200, Vec::new(), b"ok".to_vec())))
    })
  });

  // 1. Policy default_timeout_ms=1500, max_timeout_ms=3000 with permissive resource limits (60s).
  let policy = WasmHttpPolicy::default().with_default_timeout_ms(1_500).with_max_timeout_ms(3_000);
  let loader = permissive_loader(WasmResourceLimits { max_outbound_http_timeout_ms: 60_000, ..Default::default() })
    .with_allowed_outbound_hosts(["http://timeout.example"])
    .unwrap()
    .with_http_policy(&policy)
    .with_outbound_http_hook(Arc::clone(&hook));

  // Guest without request-options receives policy.default_timeout_ms (1500ms).
  let (f_def, h_def) = mount_loaded(&ctx, &loader, "to-def", build_wasi_http_outbound_client_wasm("timeout.example", "/def")).await.unwrap();
  let r_def = h_def.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap();
  assert_eq!((r_def.status, r_def.body.as_slice()), (200, b"ok".as_slice()));

  // Guest requesting 60s first-byte and 45s between-bytes is clamped to policy.max_timeout_ms (3000ms).
  let (f_cap, h_cap) = mount_loaded(&ctx, &loader, "to-cap", build_wasi_http_outbound_with_options_wasm("timeout.example", "/cap", 60_000_000_000, 45_000_000_000)).await.unwrap();
  let r_cap = h_cap.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap();
  assert_eq!((r_cap.status, r_cap.body.as_slice()), (200, b"ok".as_slice()));

  // 2. When WasmResourceLimits.max_outbound_http_timeout_ms (1200ms) is tighter than policy.max_timeout_ms (10000ms),
  //    the tighter resource limit caps both default and guest-requested timeouts.
  let tight_policy = WasmHttpPolicy::default().with_default_timeout_ms(5_000).with_max_timeout_ms(10_000);
  let tight_loader = permissive_loader(WasmResourceLimits { max_outbound_http_timeout_ms: 1_200, ..Default::default() })
    .with_allowed_outbound_hosts(["http://timeout.example"])
    .unwrap()
    .with_http_policy(&tight_policy)
    .with_outbound_http_hook(hook);
  let (f_tight, h_tight) = mount_loaded(&ctx, &tight_loader, "to-tight", build_wasi_http_outbound_with_options_wasm("timeout.example", "/tight", 30_000_000_000, 30_000_000_000)).await.unwrap();
  let r_tight = h_tight.handle_wasi_http_request(wasi_get_request("localhost", "/")).await.unwrap();
  assert_eq!((r_tight.status, r_tight.body.as_slice()), (200, b"ok".as_slice()));

  let recorded = seen.lock().unwrap().clone();
  assert_eq!(recorded.len(), 3);
  assert_eq!(recorded[0], (Duration::from_millis(1_500), Duration::from_millis(1_500)), "default timeout must follow WasmHttpPolicy.default_timeout_ms");
  assert_eq!(recorded[1], (Duration::from_millis(3_000), Duration::from_millis(3_000)), "guest timeouts must be clamped to WasmHttpPolicy.max_timeout_ms");
  assert_eq!(recorded[2], (Duration::from_millis(1_200), Duration::from_millis(1_200)), "tighter WasmResourceLimits.max_outbound_http_timeout_ms must cap policy");

  f_def.dispose().await.unwrap();
  f_cap.dispose().await.unwrap();
  f_tight.dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn wasi_http_outbound_times_out_at_wasm_http_policy_cap() {
  use cordis_package_wasm::{WasiHttpOutboundHook, WasmHttpPolicy};

  let ctx = Context::new();
  let hook: WasiHttpOutboundHook = Arc::new(|_req| Box::pin(futures_util::future::pending()));
  let policy = WasmHttpPolicy::default().with_default_timeout_ms(200).with_max_timeout_ms(400);
  let loader = permissive_loader(WasmResourceLimits { max_outbound_http_timeout_ms: 60_000, ..Default::default() })
    .with_allowed_outbound_hosts(["http://stall.example"])
    .unwrap()
    .with_http_policy(&policy)
    .with_outbound_http_hook(hook);

  // Guest asks for 30s, but WasmHttpPolicy caps it at 400ms.
  let (fiber, handle) = mount_loaded(&ctx, &loader, "to-stall", build_wasi_http_outbound_with_options_wasm("stall.example", "/hang", 30_000_000_000, 30_000_000_000)).await.unwrap();
  let req_fut = handle.handle_wasi_http_request(wasi_get_request("localhost", "/"));
  tokio::pin!(req_fut);
  let err = tokio::select! {
    res = &mut req_fut => res.unwrap_err().to_string(),
    _ = async {
      tokio::task::yield_now().await;
      tokio::time::advance(Duration::from_millis(450)).await;
      futures_util::future::pending::<()>().await;
    } => unreachable!(),
  };
  assert!(err.contains("HttpResponseTimeout"), "expected HttpResponseTimeout at policy cap, got: {err}");
  fiber.dispose().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasi_http_external_streaming_unpolled_trailers_drops_upstream_connection_immediately() {
  let closed = Arc::new(Notify::new());
  let closed_srv = Arc::clone(&closed);
  let (authority, server_task) = spawn_tcp_server(1, move |_, mut sock| {
    let closed_srv = Arc::clone(&closed_srv);
    async move {
      let _ = read_http_headers(&mut sock).await;
      // Send a chunked response whose body is unfinished and trailers never arrive.
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await;
      let mut buf = [0u8; 64];
      loop {
        match sock.read(&mut buf).await {
          Ok(0) | Err(_) => break,
          Ok(_) => {}
        }
      }
      closed_srv.notify_one();
    }
  })
  .await;

  // Guest issues outbound request, waits for response head, reads one chunk, and returns 200 OK
  // without ever finishing the body or polling future-trailers.
  let data = format!(r#"(data (i32.const 1024) "{authority}") (data (i32.const 1280) "/unpolled-trailers") (data (i32.const 1320) "ok")"#);
  let body = format!(
    r#"(local $oreq i32) (local $fut i32) (local $poll i32) (local $iresp i32) (local $ibody i32) (local $istream i32) (local $resp i32) (local $obody i32) (local $ostream i32)
       (local.set $oreq (call $out-req-new (call $fields-new)))
       (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
       (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
       (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1280) (i32.const 18)))
       (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2048))
       (local.set $fut (i32.load (i32.const 2056)))
       (local.set $poll (call $fut-sub (local.get $fut)))
       (call $poll-block (local.get $poll))
       (call $poll-drop (local.get $poll))
       (call $fut-get (local.get $fut) (i32.const 2304))
       (local.set $iresp (i32.load (i32.const 2328)))
       (call $in-resp-consume (local.get $iresp) (i32.const 2560))
       (local.set $ibody (i32.load (i32.const 2564)))
       (call $in-body-stream (local.get $ibody) (i32.const 2600))
       (local.set $istream (i32.load (i32.const 2604)))
       (call $in-stream-read (local.get $istream) (i64.const 4) (i32.const 2700))
       (call $in-stream-drop (local.get $istream))
       (local.set $resp (call $resp-new (call $fields-new)))
       (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
       (call $resp-body (local.get $resp) (i32.const 3100))
       (local.set $obody (i32.load (i32.const 3104)))
       (call $body-write (local.get $obody) (i32.const 3100))
       (local.set $ostream (i32.load (i32.const 3104)))
       (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
       (call $stream-write (local.get $ostream) (i32.const 1320) (i32.const 2) (i32.const 3200))
       (call $stream-drop (local.get $ostream))
       (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 3200))"#,
    auth_len = authority.len()
  );
  let wasm = compile_wasi_http_component(
    "unpolled-ext-trailers",
    WasiHttpWatSpec {
      pages: 2,
      bump_start: 8192,
      outgoing_handler: true,
      data: &data,
      imports: &[
        "fields-new", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-drop", "fut-get", "in-resp-consume",
        "in-body-stream", "in-stream-read", "in-stream-drop", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
      ],
      body: &body,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{authority}")]);
  let (fiber, handle) = mount_loaded(&ctx, &loader, "unpolled-ext-trailers", wasm).await.expect("mount");
  let resp = tokio::time::timeout(Duration::from_secs(5), handle.handle_wasi_http_request(wasi_get_request("localhost", "/"))).await.expect("request must complete").expect("200 ok");
  assert_eq!((resp.status, resp.body.as_slice()), (200, b"ok".as_slice()));
  // Because TrailersFuture is polled directly without tokio::spawn, dropping the response/body on
  // store reset must drop the upstream connection immediately instead of leaking a background task.
  tokio::time::timeout(Duration::from_secs(2), closed.notified()).await.expect("upstream connection must close immediately when unpolled external TrailersFuture is dropped");
  server_task.await.expect("server done");
  fiber.dispose().await.expect("dispose");
}

#[tokio::test]
async fn wasi_http_streaming_error_spans_and_outbound_traceparent_and_non_utf8_headers() {
  use cordis_core::Inject;
  use cordis_package_wasm::{WasmPluginConfig, WasmPluginObserver, WasmSpanRecord, WasmTraceContext, with_trace_context};
  use std::sync::{Arc, Mutex};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let ctx = Context::new();

  // 1. Streaming WASI HTTP guest trap must record an error span (is_error == true), NEVER a success span.
  let trap_wasm = compile_wasi_http_component("stream-trap-span", WasiHttpWatSpec { body: "(unreachable)", ..Default::default() });
  let spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let spans_cb = Arc::clone(&spans);
  let obs = WasmPluginObserver::new().with_on_span(move |s| spans_cb.lock().unwrap().push(s.clone()));
  let loader = permissive_loader(WasmResourceLimits::default());
  let compiled = compile_bytes(&loader, "stream-trap-span", trap_wasm, CompileOptions::default()).await.unwrap();
  let (f_trap, h_trap, _) = common::mount_compiled(&ctx, &loader, compiled, Inject::default(), None, WasmPluginConfig::default(), Some(obs.clone())).await;
  let err = h_trap.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/trap", 1024)).await.err().expect("trap must fail");
  assert!(err.to_string().contains("trap") || err.to_string().contains("unreachable"), "unexpected error: {err}");
  {
    let recorded = spans.lock().unwrap();
    assert_eq!(recorded.len(), 1, "expected exactly one span for failed streaming request, got: {recorded:?}");
    assert!(recorded[0].is_error, "failed streaming request must emit error span (is_error=true)");
  }
  assert_eq!(obs.snapshot().error_count, 1);
  f_trap.dispose().await.unwrap();

  // 2. Streaming WASI HTTP timeout must record an error span (is_error == true) and account for fuel with on_timeout=true.
  let spin_wasm = compile_wasi_http_component(
    "stream-timeout-span",
    WasiHttpWatSpec { pages: 1, body: "(loop $l (i32.store (i32.const 0) (i32.add (i32.load (i32.const 0)) (i32.const 1))) (br $l))", ..Default::default() },
  );
  let to_spans: Arc<Mutex<Vec<WasmSpanRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let to_spans_cb = Arc::clone(&to_spans);
  let to_obs = WasmPluginObserver::new().with_on_span(move |s| to_spans_cb.lock().unwrap().push(s.clone()));
  let to_loader = permissive_loader(WasmResourceLimits {
    initial_fuel: Some(10_000_000_000),
    max_call_duration: Some(Duration::from_millis(50)),
    epoch_tick_interval: Some(Duration::from_millis(5)),
    epoch_deadline: Some(100),
    ..Default::default()
  });
  let compiled_to = compile_bytes(&to_loader, "stream-timeout-span", spin_wasm, CompileOptions::default()).await.unwrap();
  let (f_to, h_to, _) = common::mount_compiled(&ctx, &to_loader, compiled_to, Inject::default(), None, WasmPluginConfig::default(), Some(to_obs.clone())).await;
  let to_err = h_to.handle_wasi_http_request_streaming(wasi_empty_streaming_get("/spin", 1024)).await.err().expect("spin must time out");
  assert!(to_err.to_string().contains("timed out") || to_err.to_string().contains("timeout"), "unexpected timeout err: {to_err}");
  {
    let recorded = to_spans.lock().unwrap();
    assert_eq!(recorded.len(), 1, "expected 1 error span on streaming timeout, got: {recorded:?}");
    assert!(recorded[0].is_error, "streaming timeout must emit error span");
  }
  assert_eq!(to_obs.snapshot().error_count, 1, "streaming timeout must record error");
  let to_snap = to_obs.snapshot();
  assert!(to_snap.total_fuel_consumed > 0, "streaming timeout must account for consumed fuel, err={to_err:?}, snap={to_snap:?}");
  f_to.dispose().await.unwrap();

  // 3. Outgoing WASI HTTP traceparent/tracestate propagation & non-UTF-8 header value rejection.
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let authority = listener.local_addr().unwrap().to_string();
  let captured_reqs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let captured_cb = Arc::clone(&captured_reqs);
  let srv = tokio::spawn(async move {
    for _ in 0..2 {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let mut buf = vec![0u8; 4096];
      let n = sock.read(&mut buf).await.unwrap_or(0);
      captured_cb.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  });

  let guest_tp = "00-11111111111111111111111111111111-2222222222222222-01";
  let data = format!(
    r#"(data (i32.const 1024) "{authority}")
       (data (i32.const 1100) "/")
       (data (i32.const 1120) "traceparent")
       (data (i32.const 1140) "{guest_tp}")
       (data (i32.const 1220) "x-bin")
       (data (i32.const 1240) "\ff\fe")
       (data (i32.const 1260) "ok")
       (data (i32.const 1270) "err")"#
  );
  let build_outbound_guest = |label: &str, hdr_wat: &str| {
    let body = format!(
      r#"(local $hdrs i32) (local $oreq i32) (local $fut i32) (local $resp i32) (local $obody i32) (local $ostream i32) (local $pptr i32) (local $tag i32)
         (local.set $hdrs (call $fields-new))
         {hdr_wat}
         (local.set $oreq (call $out-req-new (local.get $hdrs)))
         (drop (call $out-req-set-scheme (local.get $oreq) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
         (drop (call $out-req-set-authority (local.get $oreq) (i32.const 1) (i32.const 1024) (i32.const {auth_len})))
         (drop (call $out-req-set-path (local.get $oreq) (i32.const 1) (i32.const 1100) (i32.const 1)))
         (call $oh-handle (local.get $oreq) (i32.const 0) (i32.const 0) (i32.const 2104))
         (local.set $tag (i32.load8_u (i32.const 2104)))
         (local.set $resp (call $resp-new (call $fields-new)))
         (if (i32.eqz (local.get $tag))
           (then
             (local.set $fut (i32.load (i32.const 2112)))
             (local.set $pptr (call $fut-sub (local.get $fut)))
             (call $poll-block (local.get $pptr))
             (call $poll-drop (local.get $pptr))
             (drop (call $resp-set-status (local.get $resp) (i32.const 200))))
           (else
             (drop (call $resp-set-status (local.get $resp) (i32.const 400)))))
         (call $resp-body (local.get $resp) (i32.const 2200))
         (local.set $obody (i32.load (i32.const 2204)))
         (call $body-write (local.get $obody) (i32.const 2200))
         (local.set $ostream (i32.load (i32.const 2204)))
         (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
         (if (i32.eqz (local.get $tag))
           (then (call $stream-write (local.get $ostream) (i32.const 1260) (i32.const 2) (i32.const 2304)))
           (else (call $stream-write (local.get $ostream) (i32.const 1270) (i32.const 3) (i32.const 2304))))
         (call $stream-drop (local.get $ostream))
         (call $body-finish (local.get $obody) (i32.const 0) (i32.const 0) (i32.const 2304))"#,
      auth_len = authority.len()
    );
    compile_wasi_http_component(
      label,
      WasiHttpWatSpec {
        pages: 2,
        bump_start: 8192,
        outgoing_handler: true,
        data: &data,
        imports: &[
          "fields-new", "fields-append", "out-req-new", "out-req-set-scheme", "out-req-set-authority", "out-req-set-path", "oh-handle", "fut-sub", "poll-block", "poll-drop", "resp-new",
          "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop",
        ],
        body: &body,
        ..Default::default()
      },
    )
  };
  let out_loader = outbound_loader(WasmResourceLimits::default(), [format!("http://{authority}")]);
  let mut host_tc = WasmTraceContext::parse_traceparent("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01").unwrap();
  host_tc.tracestate = Some("vendor=host-state".to_owned());

  // 3a. Guest sets traceparent -> host MUST NOT inject host tracestate.
  let (f_c, h_c) = mount_loaded(
    &ctx,
    &out_loader,
    "outbound-custom-tp",
    build_outbound_guest("outbound-custom-tp", "(call $fields-append (local.get $hdrs) (i32.const 1120) (i32.const 11) (i32.const 1140) (i32.const 55) (i32.const 2048))"),
  )
  .await
  .expect("mount custom-tp");
  let mut req_custom = wasi_get_request("localhost", "/custom-tp");
  req_custom.headers.push(("traceparent".into(), host_tc.to_traceparent().into_bytes()));
  req_custom.headers.push(("tracestate".into(), b"vendor=host-state".to_vec()));
  let r_custom = with_trace_context(host_tc.clone(), h_c.handle_wasi_http_request(req_custom)).await.unwrap();
  assert_eq!((r_custom.status, r_custom.body.as_slice()), (200, b"ok".as_slice()));
  f_c.dispose().await.unwrap();

  // 3b. Guest omits traceparent -> host injects both traceparent and tracestate.
  let (f_d, h_d) = mount_loaded(&ctx, &out_loader, "outbound-default-tp", build_outbound_guest("outbound-default-tp", "")).await.expect("mount default-tp");
  let mut req_default = wasi_get_request("localhost", "/default-tp");
  req_default.headers.push(("traceparent".into(), host_tc.to_traceparent().into_bytes()));
  req_default.headers.push(("tracestate".into(), b"vendor=host-state".to_vec()));
  let r_default = with_trace_context(host_tc.clone(), h_d.handle_wasi_http_request(req_default)).await.unwrap();
  assert_eq!((r_default.status, r_default.body.as_slice()), (200, b"ok".as_slice()));
  f_d.dispose().await.unwrap();

  // 3c. Guest sets non-UTF-8 header value -> outgoing-handler rejects with error (guest maps to 400 "err").
  let (f_n, h_n) = mount_loaded(
    &ctx,
    &out_loader,
    "outbound-non-utf8",
    build_outbound_guest("outbound-non-utf8", "(call $fields-append (local.get $hdrs) (i32.const 1220) (i32.const 5) (i32.const 1240) (i32.const 2) (i32.const 2048))"),
  )
  .await
  .expect("mount non-utf8");
  let r_bad = h_n.handle_wasi_http_request(wasi_get_request("localhost", "/non-utf8")).await.unwrap();
  assert_eq!((r_bad.status, r_bad.body.as_slice()), (400, b"err".as_slice()));
  f_n.dispose().await.unwrap();

  srv.await.expect("server done");
  let reqs = captured_reqs.lock().unwrap();
  assert_eq!(reqs.len(), 2);
  assert!(reqs[0].contains(&format!("traceparent: {guest_tp}")), "guest traceparent must be forwarded: {}", reqs[0]);
  assert!(!reqs[0].contains("vendor=host-state"), "host tracestate must NOT be injected when guest sets traceparent: {}", reqs[0]);
  assert!(reqs[1].contains("traceparent: 00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-"), "host traceparent must be injected when guest omits it: {}", reqs[1]);
  assert!(reqs[1].contains("tracestate: vendor=host-state"), "host tracestate must be injected when guest omits traceparent: {}", reqs[1]);
}
