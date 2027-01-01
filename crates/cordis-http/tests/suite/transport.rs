#[cfg(feature = "tls")]
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::{Context, EventOptions};
use cordis_http::{
  AbortController, DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, DnsCacheConfig, FetchInit, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpFetchEvent,
  HttpResponse, HttpTransport, HttpVersion, IpClass, NtexHttpTransport, NtexTransportConfig, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResolvedProxy, RetryBudgetConfig, RetryConfig,
  RetryDecision, SsrfDnsCache, classify_ip, decode_percent_strict, from_postcard_bytes, to_postcard_bytes, validate_http_config,
};
#[cfg(feature = "tls")]
use cordis_http::{
  ClientIdentity, DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, build_rustls_client_config, cached_http_rustls_client_config, pq_crypto_provider, validated_tls_cache_builds,
  validated_tls_cache_hits, validated_tls_cache_len,
};
#[cfg(feature = "compression")]
use cordis_http::{DEFAULT_MAX_DECOMPRESSION_RATIO, FetchFuture, HttpHeaders};
use futures_util::future::BoxFuture;
use futures_util::{FutureExt, StreamExt, stream};
use ntex::SharedCfg;
#[cfg(feature = "tls")]
use ntex::{
  http::{HttpServiceConfig, StatusCode, Version},
  tls::{Rustls, server::TlsServerConfig, x509::Identity},
  util::Bytes as NtexBytes,
  web::{self, App, HttpRequest, HttpResponse as NtexHttpResponse},
};
#[cfg(feature = "tls")]
use rustls::{
  NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
  crypto::aws_lc_rs::{self, kx_group},
  pki_types::CertificateDer,
  server::WebPkiClientVerifier,
};
#[cfg(all(feature = "compression", feature = "json"))]
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};
use url::Url;

#[cfg(feature = "compression")]
use crate::common::compression::{brotli_bytes, gzip_bytes, raw_deflate_bytes, zlib_bytes, zstd_bytes};
#[cfg(feature = "tls")]
use crate::common::tls_pki::{
  TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, build_default_tls_server_config, pem_certs, pem_key, probe_tls_handshake, serve_tls_tcp, spawn_tls_raw_server, test_tls_config,
};
use crate::common::*;

#[test]
fn transport_unit_config_ip_percent_proxy_and_connect_deadlines() {
  let valid_cfg = HttpConfig {
    base_url: Some("https://api.example.com".into()),
    timeout: Some(3000),
    keep_alive: Some(true),
    retry: Some(RetryConfig {
      max_retries: Some(2),
      delay: Some(100),
      backoff_factor: Some(2.0),
      max_delay: Some(1000),
      jitter: Some(true),
      status_codes: Some(vec![429, 503]),
      methods: Some(vec!["GET".into(), "HEAD".into()]),
      ..RetryConfig::default()
    }),
    headers: HeaderPatch::new().set("x-token", "abc").omit("x-drop"),
    ..HttpConfig::default()
  };
  validate_http_config(&valid_cfg).unwrap();
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&valid_cfg).unwrap()).unwrap(), valid_cfg);
  let err_meta = HttpErrorMeta { code: Some(HttpErrorCode::StatusError), method: Some("GET".into()), url: Some("https://api.example.com/v1".into()), status: Some(503), timeout_ms: None };
  assert_eq!(from_postcard_bytes::<HttpErrorMeta>(&to_postcard_bytes(&err_meta).unwrap()).unwrap(), err_meta);
  assert!(RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"hello"))]), None).try_clone_replayable().is_none());

  for (ip, expected) in [
    (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpClass::Public),
    (IpAddr::V4(Ipv4Addr::LOCALHOST), IpClass::Loopback),
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), IpClass::Private),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), IpClass::LinkLocal),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), IpClass::CarrierGradeNat),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), IpClass::Loopback),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), IpClass::Private),
    (IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1)), IpClass::Public),
    (IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), IpClass::Loopback),
    (IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped()), IpClass::Private),
  ] {
    assert_eq!(classify_ip(ip), expected, "ip={ip}");
  }

  for (input, expected) in [
    ("hello%20world%21", Ok("hello world!")),
    ("caf%C3%A9", Ok("café")),
    ("plain+text", Ok("plain+text")),
    ("bad%2", Err("malformed percent-encoding")),
    ("bad%ZZ", Err("malformed percent-encoding")),
    ("%FF%FE", Err("invalid UTF-8")),
    ("%FF%2", Err("malformed percent-encoding")),
  ] {
    assert_eq!(decode_percent_strict(input).as_deref(), expected.as_deref(), "input={input}");
  }

  for (raw, expected_msg) in [
    ("http://user%2:pass@127.0.0.1:8080", "invalid proxy username encoding: malformed percent-encoding"),
    ("http://user:pass%ZZ@127.0.0.1:8080", "invalid proxy password encoding: malformed percent-encoding"),
    ("http://user%FF:pass@127.0.0.1:8080", "invalid proxy username encoding: invalid UTF-8"),
    ("http://user:pass%FF@127.0.0.1:8080", "invalid proxy password encoding: invalid UTF-8"),
  ] {
    let err = ResolvedProxy::from_url(raw).expect_err(raw);
    assert_eq!((err.code(), err.message()), (Some(HttpErrorCode::ConfigError), expected_msg));
  }

  #[cfg(feature = "compression")]
  {
    let default_cfg = HttpConfig::default();
    assert!(default_cfg.effective_auto_decompress());
    assert_eq!(default_cfg.effective_max_decompression_ratio(), Some(DEFAULT_MAX_DECOMPRESSION_RATIO));
    let base = HttpConfig { auto_decompress: Some(false), max_decompression_ratio: Some(25), ..HttpConfig::default() };
    let ov = HttpConfig { auto_decompress: Some(true), max_decompression_ratio: Some(0), ..HttpConfig::default() };
    let merged = HttpConfig::merge_all([&base, &ov]);
    assert!(merged.effective_auto_decompress() && merged.effective_max_decompression_ratio().is_none());
    assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&base).unwrap()).unwrap(), base);
  }
}

http_test!(signals_aborts_and_streaming_cancellation_leave_zero_listeners, {
  let retry_hits = Arc::new(AtomicUsize::new(0));
  let hits_s = Arc::clone(&retry_hits);
  let server = RouteServer::new()
    .route("/ok", |_| RouteAction::ok_typed("text/plain", b"ok", true))
    .route("/retry", move |_| if hits_s.fetch_add(1, Ordering::SeqCst) < 2 { RouteAction::status(503, b"retry", true) } else { RouteAction::ok(b"recovered") })
    .route("/stream", |_| RouteAction::chunked("text/plain", &[b"part1", b"part2"], false))
    .route("/sse", |_| RouteAction::stall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nchunk-1\r\n", None))
    .spawn()
    .await;
  let (_ctx, http) = http_default();
  let shared_sig = AbortController::new().signal();
  for timeout in [None, Some(5_000)] {
    for _ in 0..20 {
      let mut cfg = req().signal(shared_sig.clone());
      if let Some(ms) = timeout {
        cfg = cfg.timeout(ms);
      }
      assert_eq!((req_text(&http, &server.url_for("/ok"), cfg).await.as_str(), shared_sig.listener_count()), ("ok", 0));
    }
  }
  let retry_cfg = RetryConfig::new().max_retries(3).delay(1).max_delay(5).backoff_factor(1.0).jitter(false);
  let retry_resp = http.request(&server.url_for("/retry"), req().signal(shared_sig.clone()).timeout(5_000).retry(retry_cfg)).await.unwrap();
  assert_eq!((retry_resp.text().await.unwrap().as_str(), retry_hits.load(Ordering::SeqCst), shared_sig.listener_count()), ("recovered", 3, 0));
  let stream_resp = http.request(&server.url_for("/stream"), req().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!((shared_sig.listener_count(), stream_resp.text().await.unwrap().as_str(), shared_sig.listener_count()), (0, "part1part2", 0));
  let dropped_resp = http.request(&server.url_for("/stream"), req().signal(shared_sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!(shared_sig.listener_count(), 0);
  dropped_resp.cancel();
  assert_eq!(shared_sig.listener_count(), 0);

  // Active streaming body abort
  for timeout in [None, Some(10_000)] {
    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let resp = http.request(&server.url_for("/sse"), RequestConfig { signal: Some(sig.clone()), config: HttpConfig { timeout, ..HttpConfig::default() }, ..RequestConfig::default() }).await.unwrap();
    assert_eq!(sig.listener_count(), 0);
    let mut stream = resp.stream();
    assert_eq!(&stream.next().await.unwrap().unwrap()[..], b"chunk-1");
    let mut next_fut = stream.next();
    assert!((&mut next_fut).now_or_never().is_none());
    ctrl.abort_with_reason("stream-cancelled");
    assert_err_code(&timed(next_fut, "streaming abort").await.unwrap().unwrap_err(), HttpErrorCode::Aborted);
    drop(stream);
    assert_eq!(sig.listener_count(), 0);
  }

  // Preflight aborts preserve user reason and fallback message
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let user_ctrl = AbortController::new();
  user_ctrl.abort_with_reason("caller cancelled");
  let user_err = expect_err_code(
    transport
      .fetch(
        Url::parse("http://127.0.0.1:9/user-abort").unwrap(),
        make_fetch_init(|i| {
          i.method = "POST".into();
          i.signal = Some(user_ctrl.signal());
        }),
      )
      .await,
    HttpErrorCode::Aborted,
  );
  assert!(user_err.is_aborted() && !user_err.is_retryable() && user_err.message().contains("caller cancelled"));
  let bare_ctrl = AbortController::new();
  bare_ctrl.abort();
  let bare_err = expect_err_code(
    transport
      .fetch(
        Url::parse("http://127.0.0.1:9/bare-abort").unwrap(),
        make_fetch_init(|i| {
          i.method = "DELETE".into();
          i.signal = Some(bare_ctrl.signal());
        }),
      )
      .await,
    HttpErrorCode::Aborted,
  );
  assert!(bare_err.message().contains("request aborted"));
  transport.close();
});

http_test!(inline_buffered_fast_path_handles_empty_small_boundary_timeout_abort_and_limits, {
  let abort_ready = Arc::new(Notify::new());
  let abort_s = Arc::clone(&abort_ready);
  let stall_prefix = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello";
  let server = RouteServer::new()
    .reply("/empty-204", b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n".to_vec(), true)
    .ok("/empty-cl0", b"")
    .on("HEAD", "/head", |_| RouteAction::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n", true))
    .route("/small-json", |_| RouteAction::ok_typed("application/json", br#"{"ok":true,"n":42}"#, true))
    .route("/exact-64k", |_| {
      let body = vec![b'a'; 64 * 1024];
      let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len()).into_bytes();
      RouteAction::parts(vec![head, body[..16 * 1024].to_vec(), body[16 * 1024..].to_vec()], true)
    })
    .route("/large-96k", |_| RouteAction::ok_typed("application/octet-stream", vec![b'z'; 96 * 1024], true))
    .route("/stall-bounded", move |_| RouteAction::stall(stall_prefix, None))
    .route("/stall-bounded-abort", move |_| RouteAction::stall(stall_prefix, Some(Arc::clone(&abort_s))))
    .route("/sse-small", |_| RouteAction::ok_typed("text/event-stream", b"event: ping\ndata: hi\n\n", false))
    .spawn()
    .await;
  let (_ctx, http) = http_with_base(server.url());
  for (method, path, st) in [("GET", "/empty-204", 204), ("GET", "/empty-cl0", 200), ("HEAD", "/head", 200)] {
    let resp = http.request(path, req().method(method)).await.unwrap();
    assert_eq!((resp.status, resp.bytes().await.unwrap().is_empty()), (st, true));
  }
  #[cfg(feature = "json")]
  {
    let rjson: serde_json::Value = http.request("/small-json", req()).await.unwrap().json().await.unwrap();
    assert_eq!((&rjson["ok"], &rjson["n"]), (&serde_json::json!(true), &serde_json::json!(42)));
  }
  for (path, len) in [("/exact-64k", 64 * 1024), ("/large-96k", 96 * 1024)] {
    assert_eq!(http.request(path, req()).await.unwrap().bytes().await.unwrap().len(), len);
  }
  expect_err_code(http.request("/exact-64k", req().max_body_bytes(1024)).await.unwrap().bytes().await, HttpErrorCode::ResponseBodyTooLarge);
  let err_timeout = timed(
    async {
      let r = http.request("/stall-bounded", req().body_timeout(80)).await.unwrap();
      assert_eq!(r.status, 200);
      r.text().await.unwrap_err()
    },
    "body_timeout",
  )
  .await;
  assert_timeout(&err_timeout, 80);
  let ctrl = AbortController::new();
  let ctrl_bg = ctrl.clone();
  let aborter = tokio::spawn(async move {
    timed(abort_ready.notified(), "abort_ready").await;
    ctrl_bg.abort_with_reason("inline-body-abort");
  });
  let err_abort = match http.request("/stall-bounded-abort", req().signal(ctrl.signal())).await {
    Ok(r) => r.text().await.unwrap_err(),
    Err(e) => e,
  };
  aborter.await.unwrap();
  assert_err_code_msg(&err_abort, HttpErrorCode::Aborted, "inline-body-abort");
  let sse = http.request("/sse-small", req()).await.unwrap().text().await.unwrap();
  assert!(sse.contains("event: ping") && sse.contains("data: hi"));
});

http_test!(http_fetch_hooks_fast_path_schemes_and_init_mutations, {
  let origin = RouteServer::new()
    .route("/echo", |r| RouteAction::ok_typed("text/plain", format!("default={},hook={}", r.has_header("x-client-default", "preserved"), r.has_header("x-hook-injected", "yes")).as_bytes(), false))
    .route("/hop1", |_| RouteAction::redirect(302, "/hop2"))
    .route("/hop2", |_| RouteAction::redirect(302, "/final"))
    .route("/final", |_| RouteAction::ok_typed("text/plain", b"0123456789", false))
    .route("/redir", |_| RouteAction::redirect(302, "/echo"))
    .spawn()
    .await;
  let proxy = spawn_raw_reply_server(|req_line, _, _| http_ok_response(format!("via-proxy:{req_line}").as_bytes(), false)).await;
  let (ctx, http) = http_client(HttpConfig { base_url: Some(origin.url()), headers: HeaderPatch::new().set("X-Client-Default", "preserved"), ..HttpConfig::default() });

  // Non-HTTP schemes rejected
  for raw in ["file:///hello.txt", "data:text/plain,hello"] {
    assert_err_code_msg(&http.get(raw).send().await.unwrap_err(), HttpErrorCode::ConfigError, "unsupported URL scheme");
  }
  // Fast path without external listeners
  assert_eq!(get_text(&http, "/echo").await, "default=true,hook=false");
  expect_err_code(http.request("/redir", req().redirect(RedirectMode::Follow).max_redirects(0)).await, HttpErrorCode::RedirectError);
  assert_eq!(get_text(&http, "/redir").await, "default=true,hook=false");

  // External http/fetch listener engages cascade semantics + short-circuit
  let hook_calls = Arc::new(AtomicUsize::new(0));
  let hc = Arc::clone(&hook_calls);
  let guard = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |p, next| {
        let calls = Arc::clone(&hc);
        Box::pin(async move {
          calls.fetch_add(1, Ordering::SeqCst);
          if p.url.path() == "/short-circuit" {
            return Ok(Ok(HttpResponse::new(200, "OK", b"from-hook".as_slice()).with_header("content-type", "text/plain")));
          }
          p.init.lock().unwrap().headers.set("X-Hook-Injected", "yes");
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!((get_text(&http, "/echo").await.as_str(), hook_calls.load(Ordering::SeqCst)), ("default=true,hook=true", 1));
  assert_eq!((get_text(&http, "/short-circuit").await.as_str(), hook_calls.load(Ordering::SeqCst)), ("from-hook", 2));
  guard.dispose().await.unwrap();
  assert_eq!((get_text(&http, "/echo").await.as_str(), hook_calls.load(Ordering::SeqCst)), ("default=true,hook=false", 2));

  // Prepend interceptor short-circuit
  let g_pre = ctx
    .on_cascade_async::<HttpFetchEvent, _>(|_, _| Box::pin(async { Ok(Ok(HttpResponse::new(200, "OK", b"21".as_slice()).with_header("content-type", "text/plain"))) }), EventOptions::prepend())
    .unwrap();
  assert_eq!(get_text(&http, "http://intercepted.local/num").await, "21");
  g_pre.dispose().await.unwrap();

  // Init mutations: redirect mode, max_redirects, max_body_bytes, proxy, signal
  macro_rules! with_init {
    ($f:expr, $body:block) => {{
      let g = ctx.on_cascade_async::<HttpFetchEvent, _>(move |p, next| { ($f)(&mut *p.init.lock().unwrap()); next() }, Default::default()).unwrap();
      $body
      g.dispose().await.unwrap();
    }};
  }
  with_init!(|i: &mut FetchInit| i.redirect = RedirectMode::Manual, {
    let r = http.get("/hop1").send().await.unwrap();
    assert_eq!((r.status, r.headers.get("location")), (302, Some("/hop2")));
  });
  with_init!(|i: &mut FetchInit| i.redirect = RedirectMode::Error, {
    expect_err_code(http.get("/hop1").send().await, HttpErrorCode::RedirectError);
  });
  with_init!(|i: &mut FetchInit| i.max_redirects = Some(0), {
    expect_err_code(http.get("/hop1").send().await, HttpErrorCode::RedirectError);
  });
  with_init!(|i: &mut FetchInit| i.max_redirects = Some(2), {
    assert_eq!(http.get("/hop1").max_redirects(0).send().await.unwrap().text().await.unwrap(), "0123456789");
  });
  with_init!(|i: &mut FetchInit| i.max_body_bytes = Some(4), {
    let tight_err = match http.get("/final").send().await {
      Ok(r) => r.bytes().await.unwrap_err(),
      Err(e) => e,
    };
    assert_err_code(&tight_err, HttpErrorCode::ResponseBodyTooLarge);
  });
  with_init!(|i: &mut FetchInit| i.max_body_bytes = Some(16), {
    assert_eq!(http.get("/final").max_body_bytes(4).send().await.unwrap().text().await.unwrap(), "0123456789");
  });
  let custom_proxy = ResolvedProxy::from_url(&proxy.url()).unwrap();
  with_init!(|i: &mut FetchInit| i.proxy = Some(custom_proxy.clone()), {
    assert!(get_text(&http, "http://example.invalid/hook-proxied").await.starts_with("via-proxy:GET http://example.invalid/hook-proxied HTTP/1.1"));
  });
  let ctrl = AbortController::new();
  ctrl.abort_with_reason("hook-cancelled");
  let hook_sig = ctrl.signal();
  with_init!(|i: &mut FetchInit| i.signal = Some(hook_sig.clone()), {
    expect_err_code(http.get("/final").send().await, HttpErrorCode::Aborted);
  });

  // Credential redaction in response URLs
  let direct_url_with_creds = origin.url().replace("http://", "http://alice:direct_secret@") + "/final";
  let resp = http.request(&direct_url_with_creds, RequestConfig::default()).await.unwrap();
  assert_eq!((resp.status, resp.url.as_str()), (200, origin.url_for("/final").as_str()));
  assert!(!resp.url.contains("alice") && !resp.url.contains("direct_secret"));
  ctx.fiber().dispose().await.unwrap();
});

http_test!(overall_timeout_enforced_across_redirect_hops_and_cancelled_on_guard_drop, {
  let (hops_seen, stall_hop3) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(true)));
  let (h1, h2, h3, s3) = (Arc::clone(&hops_seen), Arc::clone(&hops_seen), Arc::clone(&hops_seen), Arc::clone(&stall_hop3));
  let server = RouteServer::new()
    .route("/hop1", move |_| {
      h1.fetch_add(1, Ordering::SeqCst);
      RouteAction::redirect(302, "/hop2")
    })
    .route("/hop2", move |_| {
      h2.fetch_add(1, Ordering::SeqCst);
      RouteAction::redirect(302, "/hop3")
    })
    .route("/hop3", move |_| {
      h3.fetch_add(1, Ordering::SeqCst);
      if s3.load(Ordering::SeqCst) { RouteAction::stall(b"", None) } else { RouteAction::ok_close(b"done") }
    })
    .route("/fast-stream", |_| RouteAction::chunked("text/plain", &[b"hi"], false))
    .spawn()
    .await;
  let (_ctx, http) = http_default();
  assert_timeout(&timed(http.request(&server.url_for("/hop1"), req().timeout(160)), "redirect timeout").await.unwrap_err(), 160);
  assert!(hops_seen.load(Ordering::SeqCst) >= 2);
  stall_hop3.store(false, Ordering::SeqCst);
  assert_eq!(req_text(&http, &server.url_for("/hop1"), req().timeout(1_500)).await, "done");
  let sig = AbortController::new().signal();
  let resp = http.request(&server.url_for("/fast-stream"), req().signal(sig.clone()).timeout(80)).await.unwrap();
  assert_eq!(sig.listener_count(), 0);
  resp.cancel();
  assert!(sig.listener_count() == 0 && !sig.is_aborted());
});

http_test!(slow_drip_drop_and_backpressured_streaming_body_timeouts_and_aborts, {
  // 1. Slow drip body exceeding overall body_timeout
  let chunk_read = Arc::new(Notify::new());
  let cr_srv = Arc::clone(&chunk_read);
  let drip_srv = spawn_raw_server(move |mut sock| {
    let chunk_read = Arc::clone(&cr_srv);
    async move {
      let Some(_) = read_http_request_head(&mut sock).await else { return };
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
      let _ = sock.flush().await;
      for i in 0..2u8 {
        let frame = format!("2\r\nc{i}\r\n");
        if sock.write_all(frame.as_bytes()).await.is_err() {
          return;
        }
        let _ = sock.flush().await;
        if i == 0 {
          timed(chunk_read.notified(), "drip chunk 0").await;
        }
      }
      std::future::pending::<()>().await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let (chunks_read, final_err) = timed(
    async {
      let mut st = http.request(&drip_srv.url_for("/drip"), req().body_timeout(150)).await.unwrap().stream();
      let (mut n, mut err) = (0usize, None);
      while let Some(item) = st.next().await {
        match item {
          Ok(_) => {
            n += 1;
            if n == 1 {
              chunk_read.notify_one();
            }
          }
          Err(e) => {
            err = Some(e);
            break;
          }
        }
      }
      (n, err)
    },
    "slow-drip",
  )
  .await;
  assert_timeout(&final_err.expect("drip timeout"), 150);
  assert!((1..12).contains(&chunks_read));

  // 2. Dropping streaming response without body_timeout closes upstream promptly
  let eof = Arc::new(Notify::new());
  let eof_s = Arc::clone(&eof);
  let hold_srv = RouteServer::new()
    .fallback(move |_| RouteAction::wait_close(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", Arc::clone(&eof_s)))
    .spawn()
    .await;
  let resp = http.request(&hold_srv.url_for("/hold"), req()).await.unwrap();
  assert_eq!(resp.status, 200);
  drop(resp);
  timed(eof.notified(), "drop must close upstream").await;

  // 3. Backpressured streaming body respects body_timeout and AbortSignal
  let spawn_flood = || async {
    let ((f_tx, f_rx), (c_tx, c_rx)) = (oneshot::channel::<()>(), oneshot::channel::<()>());
    let (f_tx, c_tx) = (Arc::new(tokio::sync::Mutex::new(Some(f_tx))), Arc::new(tokio::sync::Mutex::new(Some(c_tx))));
    let srv = spawn_raw_server(move |mut sock| {
      let (f_tx, c_tx) = (Arc::clone(&f_tx), Arc::clone(&c_tx));
      async move {
        let Some(_) = read_http_request_head(&mut sock).await else { return };
        if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.is_err() {
          return;
        }
        let chunk = vec![b'x'; 8 * 1024];
        let fh = format!("{:x}\r\n", chunk.len());
        for i in 0..64 {
          if sock.write_all(fh.as_bytes()).await.is_err() || sock.write_all(&chunk).await.is_err() || sock.write_all(b"\r\n").await.is_err() {
            break;
          }
          if i == 32
            && let Some(tx) = f_tx.lock().await.take()
          {
            let _ = tx.send(());
          }
        }
        if let Some(tx) = f_tx.lock().await.take() {
          let _ = tx.send(());
        }
        let mut buf = [0u8; 64];
        while let Ok(n) = sock.read(&mut buf).await {
          if n == 0 {
            break;
          }
        }
        if let Some(tx) = c_tx.lock().await.take() {
          let _ = tx.send(());
        }
      }
    })
    .await;
    (srv, f_rx, c_rx)
  };
  let (srv_to, _f_to, closed_to) = spawn_flood().await;
  let resp_to = http.get(srv_to.url_for("/flood-to")).body_timeout(80).send().await.unwrap();
  timed(closed_to, "backpressure timeout close").await.unwrap();
  assert_timeout(&resp_to.bytes().await.unwrap_err(), 80);

  let (srv_ab, filled_ab, closed_ab) = spawn_flood().await;
  let ctrl = AbortController::new();
  let resp_ab = http.get(srv_ab.url_for("/flood-ab")).signal(ctrl.signal()).send().await.unwrap();
  let _ = timed(filled_ab, "flood fill").await;
  ctrl.abort_with_reason("backpressure-abort");
  timed(closed_ab, "backpressure abort close").await.unwrap();
  assert_err_code(&resp_ab.bytes().await.unwrap_err(), HttpErrorCode::Aborted);
});

http_test!(ntex_transport_spawns_fallback_workers_lazily, {
  let srv = spawn_ok_server(b"lazy-ok").await;
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
  assert_eq!(transport.thread_count(), 0);
  let t_ntex = Arc::clone(&transport);
  let url_ntex = Url::parse(&srv.url_for("/in-ntex")).unwrap();
  let body_ntex = tokio::task::spawn_blocking(move || {
    ntex::rt::System::new("test-lazy-local", ntex::rt::DefaultRuntime)
      .block_on(async move { HttpTransport::fetch(&*t_ntex, url_ntex, direct_fetch_init(None, false, false, Some(false))).await.unwrap().text().await.unwrap() })
  })
  .await
  .unwrap();
  assert_eq!((body_ntex.as_str(), transport.thread_count()), ("lazy-ok", 2));
  assert_eq!(fetch_text(&transport, Url::parse(&srv.url_for("/in-tokio")).unwrap(), direct_fetch_init(None, false, false, Some(false))).await, "lazy-ok");
  assert_eq!(transport.thread_count(), 2);
  transport.close();
});

http_test!(retry_after_clamping_overall_timeout_and_deterministic_zero_retries, {
  let always_attempts = Arc::new(AtomicUsize::new(0));
  let aa = Arc::clone(&always_attempts);
  let server = RouteServer::new()
    .route("/always-503", move |_| {
      aa.fetch_add(1, Ordering::SeqCst);
      RouteAction::raw(http_raw_response(503, &[("Retry-After", "86400"), ("Content-Length", "0"), ("Connection", "close")], b""), false)
    })
    .fallback(|r| {
      if r.hit.is_multiple_of(2) {
        let ra = match r.path.as_str() {
          "/u64-max" => "18446744073709551615",
          "/far-future" => "Wed, 21 Oct 2099 07:28:00 GMT",
          "/zero" => "0",
          "/past-date" => "Wed, 21 Oct 2015 07:28:00 GMT",
          _ => "86400",
        };
        RouteAction::raw(http_raw_response(503, &[("Retry-After", ra), ("Content-Length", "0"), ("Connection", "close")], b""), false)
      } else {
        RouteAction::ok_close(b"ok")
      }
    })
    .spawn()
    .await;
  let (_ctx, http) = http_client(HttpConfig {
    timeout: Some(500),
    allow_loopback: Some(true),
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(60), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  for path in ["/huge-secs", "/u64-max", "/far-future", "/zero", "/past-date"] {
    let resp = timed(http.get(server.url_for(path)).send(), "clamped retry").await.unwrap();
    assert_eq!((resp.status, resp.text().await.unwrap().as_str()), (200, "ok"));
  }
  let zero_max = http.extend(HttpConfig {
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(0), max_delay: Some(0), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  assert_eq!(timed(zero_max.get(server.url_for("/huge-secs")).send(), "zero max_delay").await.unwrap().text().await.unwrap(), "ok");

  // Overall timeout across retry backoff sleep
  let (_ctx2, http2) = http_client(HttpConfig {
    timeout: Some(150),
    allow_loopback: Some(true),
    retry: Some(RetryConfig { max_retries: Some(3), delay: Some(120), max_delay: Some(2_000), backoff_factor: Some(1.0), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  assert_timeout(&timed(http2.get(server.url_for("/always-503")).send(), "retry deadline").await.unwrap_err(), 150);
  assert_eq!(always_attempts.load(Ordering::SeqCst), 1);

  // Deterministic config/decode/redirect errors perform 0 retries
  let det_hits = Arc::new(AtomicUsize::new(0));
  let dh = Arc::clone(&det_hits);
  let det_srv = spawn_http_sync(move |req| {
    dh.fetch_add(1, Ordering::SeqCst);
    match req.path.as_str() {
      "/redirect-creds" => (302, vec![("Location".into(), "http://redir_user:redir_pass@example.com:8080/next".into())], Vec::new()),
      "/redirect-invalid" => (302, vec![("Location".into(), "http://bad_user:bad_pass@bad host:99999/next".into())], Vec::new()),
      _ => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
    }
  })
  .await;
  let (ctx3, http3) = http_default();
  let retry_cfg = RetryConfig::new().max_retries(3).delay(10).backoff_factor(1.0).max_delay(50);
  let fetch_attempts = Arc::new(AtomicUsize::new(0));
  let fa = Arc::clone(&fetch_attempts);
  let _hook = ctx3
    .on_cascade_async::<HttpFetchEvent, _>(
      move |_, next| {
        let a = Arc::clone(&fa);
        Box::pin(async move {
          a.fetch_add(1, Ordering::SeqCst);
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
  for (path, cfg, code, hits, forbidden, required) in [
    ("/ok", RequestConfig::default().method("BAD METHOD").retry(retry_cfg.clone()), HttpErrorCode::ConfigError, None, &[][..], None),
    (
      "/redirect-creds",
      RequestConfig::default().retry(retry_cfg.clone()).redirect(RedirectMode::Error),
      HttpErrorCode::RedirectError,
      Some(1),
      &["redir_user", "redir_pass"][..],
      Some("http://example.com:8080/next"),
    ),
    ("/redirect-invalid", RequestConfig::default().retry(retry_cfg.clone()), HttpErrorCode::RedirectError, Some(1), &["bad_user", "bad_pass"][..], Some("http://bad host:99999/next")),
  ] {
    fetch_attempts.store(0, Ordering::SeqCst);
    det_hits.store(0, Ordering::SeqCst);
    let err = http3.request(&det_srv.url_for(path), cfg).await.unwrap_err();
    assert_eq!((err.code(), fetch_attempts.load(Ordering::SeqCst)), (Some(code), 1));
    if let Some(h) = hits {
      assert_eq!(det_hits.load(Ordering::SeqCst), h);
    }
    let msg = err.to_string();
    for s in forbidden {
      assert!(!msg.contains(s), "leaked {s} in {msg}");
    }
    if let Some(r) = required {
      assert!(msg.contains(r), "missing {r} in {msg}");
    }
  }
  #[cfg(feature = "json")]
  {
    fetch_attempts.store(0, Ordering::SeqCst);
    det_hits.store(0, Ordering::SeqCst);
    let err = http3.get(det_srv.url_for("/bad-json")).retry(retry_cfg).send().await.unwrap().json::<serde_json::Value>().await.unwrap_err();
    assert_eq!((err.code(), fetch_attempts.load(Ordering::SeqCst), det_hits.load(Ordering::SeqCst)), (Some(HttpErrorCode::DecodeError), 1, 1));
  }
});

http_test!(body_headers_and_connect_timeouts_enforce_independently, {
  let (a_sent, a_rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (s_sent, s_rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (h_rx, h_rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (a_s, a_r, s_s, s_r, hr_s, hl_s) = (Arc::clone(&a_sent), Arc::clone(&a_rel), Arc::clone(&s_sent), Arc::clone(&s_rel), Arc::clone(&h_rx), Arc::clone(&h_rel));
  let ch = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  let server = RouteServer::new()
    .route("/stall-body", move |_| RouteAction::stall([ch.as_slice(), b"5\r\nhello\r\n"].concat(), None))
    .route("/active-chunks-timeout", move |_| RouteAction::stall([ch.as_slice(), b"1\r\na\r\n1\r\nb\r\n"].concat(), None))
    .route("/active-chunks-ok", move |_| RouteAction::gated([ch.as_slice(), b"1\r\na\r\n"].concat(), Some(Arc::clone(&a_s)), Some(Arc::clone(&a_r)), b"1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n", false))
    .route("/slow-once", move |_| RouteAction::gated(ch, Some(Arc::clone(&s_s)), Some(Arc::clone(&s_r)), b"2\r\nok\r\n0\r\n\r\n", false))
    .route("/slow-headers", move |_| RouteAction::gated(b"", Some(Arc::clone(&hr_s)), Some(Arc::clone(&hl_s)), http_ok_typed("text/plain", b"ok", false), false))
    .route("/stall-headers", |_| RouteAction::stall(b"", None))
    .spawn()
    .await;
  let (_ctx, http) = http_default();

  // Body timeouts on text(), bytes(), active chunks, stream()
  let err_text = timed(
    async {
      let r = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap();
      assert_eq!(r.status, 200);
      r.text().await.unwrap_err()
    },
    "body_timeout",
  )
  .await;
  let err_bytes = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap().bytes().await.unwrap_err();
  let err_active = http.request(&server.url_for("/active-chunks-timeout"), req().body_timeout(80)).await.unwrap().text().await.unwrap_err();
  let mut st = http.request(&server.url_for("/stall-body"), req().body_timeout(80)).await.unwrap().stream();
  assert_eq!(st.next().await.unwrap().unwrap().as_ref(), b"hello");
  let err_stream = st.next().await.unwrap().unwrap_err();
  for err in [err_text, err_bytes, err_active, err_stream] {
    assert_timeout(&err, 80);
  }
  let resp_ok = http.request(&server.url_for("/active-chunks-ok"), req().body_timeout(1_000)).await.unwrap();
  timed(a_sent.notified(), "active-chunks-ok").await;
  let t = tokio::spawn(async move { resp_ok.text().await });
  a_rel.notify_one();
  assert_eq!(t.await.unwrap().unwrap(), "abcd");

  for (to, expect_to) in [(Some(40), true), (Some(0), false), (None, false)] {
    let cfg = to.map_or_else(RequestConfig::new, |ms| req().body_timeout(ms));
    let resp = http.request(&server.url_for("/slow-once"), cfg).await.unwrap();
    timed(s_sent.notified(), "slow-once").await;
    if expect_to {
      let err = timed(tokio::spawn(async move { resp.text().await }), "control body_timeout").await.unwrap().unwrap_err();
      assert_eq!((err.code(), err.timeout_ms()), (Some(HttpErrorCode::Timeout), to));
      s_rel.notify_one();
    } else {
      let bf = resp.text();
      tokio::pin!(bf);
      assert!((&mut bf).now_or_never().is_none());
      s_rel.notify_one();
      assert_eq!(timed(bf, "disabled body_timeout").await.unwrap(), "ok");
    }
  }

  // Headers timeout & connect_timeout independence
  assert_timeout(&timed(http.request(&server.url_for("/stall-headers"), req().connect_timeout(1000).headers_timeout(80)), "headers_timeout").await.unwrap_err(), 80);
  let (slow_url, stall_url) = (server.url_for("/slow-headers"), server.url_for("/stall-headers"));
  for cfg in [req().connect_timeout(50).headers_timeout(5000), req().connect_timeout(50)] {
    let rf = http.request(&slow_url, cfg);
    tokio::pin!(rf);
    tokio::select! { res = &mut rf => panic!("early: {res:?}"), () = timed(h_rx.notified(), "slow-headers") => {} }
    let canary = tokio::select! {
      res = &mut rf => panic!("connect_timeout aborted headers: {res:?}"),
      res = timed(http.request(&stall_url, req().connect_timeout(1000).headers_timeout(80)), "canary") => res.unwrap_err(),
    };
    assert_timeout(&canary, 80);
    h_rel.notify_one();
    let r = rf.await.unwrap();
    assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "ok"));
  }

  // Stalled TLS connect_timeout independence
  #[cfg(feature = "tls")]
  {
    let stalled_tls = spawn_accept_stall_server().await;
    let https_url = format!("https://127.0.0.1:{}/stall-tls", stalled_tls.port());
    for cfg in [req().connect_timeout(80).timeout(5_000), req().connect_timeout(80).headers_timeout(5_000), req().timeout(80)] {
      assert_timeout(&timed(http.request(&https_url, cfg), "tls connect_timeout").await.unwrap_err(), 80);
    }
  }
});

http_test!(redirects_modes_pinning_hooks_loops_and_headers, {
  // 1. RedirectMode & max_redirects including 0
  let srv = spawn_http_sync(|req| match req.path.as_str() {
    "/hop0" => redirect_resp(302, "/hop1"),
    "/hop1" => redirect_resp(302, "/hop2"),
    "/hop2" => redirect_resp(302, "/final"),
    "/final" => ok_text(b"reached-final".to_vec()),
    "/blocked" => redirect_resp(302, "/forbidden"),
    "/stop1" => redirect_resp(307, "/stop2"),
    "/stop2" => (302, vec![("Location".into(), "/stop3".into()), ("X-Stop-Here".into(), "yes".into())], b"stop-body".to_vec()),
    "/scheme1" => redirect_resp(302, "/scheme2"),
    "/scheme2" => (302, vec![("Location".into(), "myapp://callback?code=123".into())], b"oauth-callback".to_vec()),
    "/loop-a" => redirect_resp(302, "/loop-b"),
    "/loop-b" => redirect_resp(302, "/loop-c"),
    "/loop-c" => (302, vec![("Location".into(), "/loop-a".into())], b"loop-stop".to_vec()),
    "/hdrs" => (301, vec![("Location".into(), "/final".into()), ("X-Redirect-Token".into(), "tok-123".into()), ("Set-Cookie".into(), "sid=abc".into())], vec![]),
    _ => status_resp(404, b"not found".to_vec()),
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(srv.url()), redirect: Some(RedirectMode::Manual), max_redirects: Some(2), ..HttpConfig::default() });
  let r = http.request("/hop0", req()).await.unwrap();
  assert_eq!((r.status, r.headers.get("location")), (302, Some("/hop1")));
  expect_err_code(http.request("/hop0", req().redirect(RedirectMode::Follow)).await, HttpErrorCode::RedirectError);
  assert_eq!(req_text(&http, "/hop1", req().redirect(RedirectMode::Follow)).await, "reached-final");
  assert_eq!(req_text(&http, "/hop0", req().redirect(RedirectMode::Follow).max_redirects(3)).await, "reached-final");
  expect_err_code(http.request("/hop2", req().redirect(RedirectMode::Follow).max_redirects(0)).await, HttpErrorCode::RedirectError);
  expect_err_code(http.request("/hop0", req().redirect(RedirectMode::Error)).await, HttpErrorCode::RedirectError);

  // 2. on_redirect: observe, pin, block, stop, custom scheme, loop history, 3xx headers
  let addr = srv.addr();
  let seen = Arc::new(AtomicUsize::new(0));
  let s1 = Arc::clone(&seen);
  let r = http
    .get("/hop2")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |hop| {
      let s = Arc::clone(&s1);
      Box::pin(async move {
        s.fetch_add(1, Ordering::SeqCst);
        assert_eq!((hop.status, hop.to.path()), (302, "/final"));
        Ok(RedirectAction::follow_pinned(vec![addr]))
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!((r.status, r.text().await.unwrap().as_str(), seen.load(Ordering::SeqCst)), (200, "reached-final", 1));
  let err = http
    .get("/blocked")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|h| Box::pin(async move { if h.to.path() == "/forbidden" { Err(HttpError::config_error("redirect blocked by hook")) } else { Ok(RedirectAction::follow()) } })))
    .send()
    .await
    .unwrap_err();
  assert_err_code_msg(&err, HttpErrorCode::ConfigError, "redirect blocked by hook");

  let r_stop = http
    .post("/stop1")
    .body("payload")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(|h| Box::pin(async move { Ok(if h.hop == 2 { RedirectAction::stop() } else { RedirectAction::follow() }) })))
    .send()
    .await
    .unwrap();
  assert_eq!((r_stop.status, r_stop.headers.get("location"), r_stop.headers.get("x-stop-here")), (302, Some("/stop3"), Some("yes")));
  let me = r_stop.error_for_status_ref().unwrap_err();
  assert_eq!((me.meta().method.as_deref(), me.meta().url.as_deref()), (Some("POST"), Some(format!("{}/stop2", srv.url()).as_str())));
  assert_eq!(r_stop.text().await.unwrap(), "stop-body");

  let scheme_hops = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&scheme_hops);
  let se = http
    .get("/scheme1")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |h| {
      let s = Arc::clone(&sh);
      Box::pin(async move {
        s.fetch_add(1, Ordering::SeqCst);
        Ok(if matches!(h.to.scheme(), "http" | "https") { RedirectAction::follow() } else { RedirectAction::stop() })
      })
    }))
    .send()
    .await
    .unwrap_err();
  assert_err_code_msg(&se, HttpErrorCode::RedirectError, "disallowed redirect scheme");
  assert_eq!(scheme_hops.load(Ordering::SeqCst), 1);
  assert_err_code_msg(
    &http.get("/scheme1").redirect(RedirectMode::Follow).on_redirect(Arc::new(|_| Box::pin(async { Ok(RedirectAction::follow()) }))).send().await.unwrap_err(),
    HttpErrorCode::RedirectError,
    "disallowed redirect scheme",
  );
  assert_err_code_msg(&http.get("/scheme1").redirect(RedirectMode::Follow).send().await.unwrap_err(), HttpErrorCode::RedirectError, "disallowed redirect scheme");
  let man = http.get("/scheme2").redirect(RedirectMode::Manual).send().await.unwrap();
  assert_eq!((man.status, man.headers.get("location"), man.text().await.unwrap().as_str()), (302, Some("myapp://callback?code=123"), "oauth-callback"));

  let history = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
  let hh = Arc::clone(&history);
  let r_loop = http
    .get("/loop-a")
    .redirect(RedirectMode::Follow)
    .max_redirects(10)
    .on_redirect(Arc::new(move |h| {
      let hh = Arc::clone(&hh);
      Box::pin(async move {
        hh.lock().unwrap().push(h.previous.iter().map(|u| u.path().to_owned()).collect());
        Ok(if h.previous.contains(&h.to) { RedirectAction::stop() } else { RedirectAction::follow() })
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!((r_loop.status, r_loop.headers.get("location"), r_loop.text().await.unwrap().as_str()), (302, Some("/loop-a"), "loop-stop"));
  assert_eq!(*history.lock().unwrap(), vec![vec!["/loop-a"], vec!["/loop-a", "/loop-b"], vec!["/loop-a", "/loop-b", "/loop-c"]]);
  let loop_err = http
    .get("/loop-a")
    .redirect(RedirectMode::Follow)
    .max_redirects(10)
    .on_redirect(Arc::new(|h| Box::pin(async move { if h.previous.contains(&h.to) { Err(HttpError::config_error("redirect loop detected")) } else { Ok(RedirectAction::follow()) } })))
    .send()
    .await
    .unwrap_err();
  assert_err_code_msg(&loop_err, HttpErrorCode::ConfigError, "redirect loop detected");

  let hdr_seen = Arc::new(AtomicUsize::new(0));
  let hs = Arc::clone(&hdr_seen);
  let r_hdr = http
    .get("/hdrs")
    .redirect(RedirectMode::Follow)
    .on_redirect(Arc::new(move |h| {
      let s = Arc::clone(&hs);
      Box::pin(async move {
        s.fetch_add(1, Ordering::SeqCst);
        assert_eq!((h.status, h.headers.get("location"), h.headers.get("x-redirect-token"), h.headers.get("set-cookie")), (301, Some("/final"), Some("tok-123"), Some("sid=abc")));
        Ok(RedirectAction::follow())
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!((r_hdr.status, r_hdr.text().await.unwrap().as_str(), hdr_seen.load(Ordering::SeqCst)), (200, "reached-final", 1));

  // 3. Cascade redirect clears pinned_addrs on port change and keeps on same host+port
  let target_hits = Arc::new(AtomicUsize::new(0));
  let th = Arc::clone(&target_hits);
  let target_srv = spawn_http_sync(move |r| {
    th.fetch_add(1, Ordering::SeqCst);
    if r.path == "/target" { ok_text(b"from-target".to_vec()) } else { status_resp(404, vec![]) }
  })
  .await;
  let origin_final = Arc::new(AtomicUsize::new(0));
  let of = Arc::clone(&origin_final);
  let turl = target_srv.url_for("/target");
  let origin_srv = spawn_http_sync(move |r| match r.path.as_str() {
    "/to-target" => redirect_resp(302, turl.clone()),
    "/same-origin" => (302, vec![("Location".into(), "/final".into())], vec![]),
    "/final" => {
      of.fetch_add(1, Ordering::SeqCst);
      ok_text(b"from-origin-final".to_vec())
    }
    "/target" => ok_text(b"stale-origin-target".to_vec()),
    _ => status_resp(404, vec![]),
  })
  .await;
  let (ctx2, http2) = http_default();
  let cascade_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&cascade_hits);
  let _hk = ctx2
    .on_cascade_async::<HttpFetchEvent, _>(
      move |_, next| {
        let c = Arc::clone(&ch);
        Box::pin(async move {
          c.fetch_add(1, Ordering::SeqCst);
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
  let r1 = http2.request(&origin_srv.url_for("/to-target"), req().pinned_addrs(vec![origin_srv.addr()])).await.unwrap();
  assert_eq!((r1.status, r1.url.as_str(), r1.text().await.unwrap().as_str(), target_hits.load(Ordering::SeqCst)), (200, target_srv.url_for("/target").as_str(), "from-target", 1));
  let same_url = format!("http://pinned-origin.invalid:{}/same-origin", origin_srv.addr().port());
  let r2 = http2.request(&same_url, req().pinned_addrs(vec![origin_srv.addr()])).await.unwrap();
  assert_eq!(
    (r2.status, r2.url.as_str(), r2.text().await.unwrap().as_str(), origin_final.load(Ordering::SeqCst), cascade_hits.load(Ordering::SeqCst)),
    (200, format!("http://pinned-origin.invalid:{}/final", origin_srv.addr().port()).as_str(), "from-origin-final", 1, 2)
  );
});

http_test!(streaming_body_redirect_follow_stop_manual_and_downgrade_boundaries, {
  let target_hits = Arc::new(AtomicUsize::new(0));
  let th = Arc::clone(&target_hits);
  let first_hop = Arc::new(std::sync::Mutex::new(Vec::<(String, String, Vec<u8>)>::new()));
  let fh = Arc::clone(&first_hop);
  let downgraded = Arc::new(std::sync::Mutex::new(Vec::<(String, bool, bool, bool, usize)>::new()));
  let dg = Arc::clone(&downgraded);
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    p @ ("/r307" | "/r308") => {
      let (st, s) = if p == "/r307" { (307, "307") } else { (308, "308") };
      (st, vec![("Location".into(), "/never".into()), ("X-Hop".into(), s.into())], format!("stop-{s}").into_bytes())
    }
    p @ ("/r301" | "/r302") => {
      fh.lock().unwrap().push((req.method.clone(), req.path.clone(), req.body.clone()));
      let (st, s) = if p == "/r301" { (301, "301") } else { (302, "302") };
      (st, vec![("Location".into(), "/never".into()), ("X-Hop".into(), s.into())], format!("stop-{s}").into_bytes())
    }
    p @ ("/p301" | "/p302" | "/r303") => {
      assert_eq!(req.body, b"stream-payload");
      redirect_resp(
        if p == "/p301" {
          301
        } else if p == "/p302" {
          302
        } else {
          303
        },
        "/downgraded",
      )
    }
    "/never" => {
      th.fetch_add(1, Ordering::SeqCst);
      status_resp(200, b"unreachable".to_vec())
    }
    "/downgraded" => {
      dg.lock().unwrap().push((req.method.clone(), req.header("content-length").is_some(), req.header("content-type").is_some(), req.header("transfer-encoding").is_some(), req.body.len()));
      status_resp(200, b"reached-get".to_vec())
    }
    _ => status_resp(404, vec![]),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let mk = || RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload"))]), Some("text/plain".into()));

  // Non-downgrading redirects cannot replay streaming body
  for (method, path) in [("POST", "/r307"), ("POST", "/r308"), ("PUT", "/r301"), ("PUT", "/r302"), ("PATCH", "/r301"), ("PATCH", "/r302")] {
    let err = http.request_builder(method, path).body(mk()).redirect(RedirectMode::Follow).send().await.unwrap_err();
    assert_err_code_msg(&err, HttpErrorCode::RedirectError, "cannot replay streaming body across redirect");
  }
  // on_redirect::stop() returns 3xx intact with preserved method & url metadata
  for (method, path, st, hdr, body) in [
    ("POST", "/r307", 307, "307", "stop-307"),
    ("POST", "/r308", 308, "308", "stop-308"),
    ("PUT", "/r301", 301, "301", "stop-301"),
    ("PUT", "/r302", 302, "302", "stop-302"),
    ("PATCH", "/r301", 301, "301", "stop-301"),
    ("PATCH", "/r302", 302, "302", "stop-302"),
  ] {
    let resp = http.request_builder(method, path).body(mk()).redirect(RedirectMode::Follow).on_redirect(Arc::new(|_| Box::pin(async { Ok(RedirectAction::stop()) }))).send().await.unwrap();
    assert_eq!((resp.status, resp.headers.get("location"), resp.headers.get("x-hop")), (st, Some("/never"), Some(hdr)));
    let me = resp.error_for_status_ref().unwrap_err();
    assert_eq!((me.meta().method.as_deref(), me.meta().url.as_deref()), (Some(method), Some(format!("{}{path}", server.url()).as_str())));
    assert_eq!(resp.text().await.unwrap(), body);
  }
  // RedirectMode::Manual for PUT/PATCH 301/302
  for method in ["PUT", "PATCH"] {
    for (path, st) in [("/r301", 301), ("/r302", 302)] {
      let resp = http.request_builder(method, path).body(mk()).redirect(RedirectMode::Manual).send().await.unwrap();
      assert_eq!((resp.status, resp.headers.get("location")), (st, Some("/never")));
    }
  }
  assert_eq!(target_hits.load(Ordering::SeqCst), 0);
  {
    let seen = first_hop.lock().unwrap();
    assert!(seen.len() == 12 && seen.iter().all(|(_, _, b)| b == b"stream-payload"));
  }
  // Downgrading redirects (POST 301/302/303, PUT/PATCH 303) -> GET with stripped entity headers
  for (method, path) in [("POST", "/r303"), ("POST", "/p301"), ("POST", "/p302"), ("PUT", "/r303"), ("PATCH", "/r303")] {
    let r = http.request_builder(method, path).body(mk()).redirect(RedirectMode::Follow).send().await.unwrap();
    assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "reached-get"));
  }
  let dg = downgraded.lock().unwrap();
  assert!(dg.len() == 5 && dg.iter().all(|t| t == &("GET".into(), false, false, false, 0)));
});

http_test!(direct_streaming_upload_delivers_first_chunk_before_stream_ends, {
  let (seen_tx, seen_rx) = oneshot::channel::<()>();
  let seen_tx = Arc::new(std::sync::Mutex::new(Some(seen_tx)));
  let recv_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
  let (bs, gs) = (Arc::clone(&recv_body), Arc::clone(&seen_tx));
  let server = spawn_raw_server(move |mut sock| {
    let (bs, gs) = (Arc::clone(&bs), Arc::clone(&gs));
    async move {
      let mut leftover = Vec::new();
      if read_http_head(&mut sock, &mut leftover).await.is_none() {
        return;
      }
      let mut decoded = Vec::new();
      while let Some(Some(chunk)) = read_chunked_wire_step(&mut sock, &mut leftover).await {
        decoded.extend_from_slice(&chunk);
        if let Some(tx) = gs.lock().unwrap().take() {
          let _ = tx.send(());
        }
      }
      *bs.lock().unwrap() = decoded.clone();
      let _ = sock.write_all(&http_ok_typed("text/plain", format!("direct:{}", decoded.len()).as_bytes(), false)).await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, HttpError>>(4);
  tokio::spawn(async move {
    tx.send(Ok(Bytes::from_static(b"first-direct-"))).await.unwrap();
    timed(seen_rx, "first chunk").await.unwrap();
    tx.send(Ok(Bytes::from_static(b"second-direct"))).await.unwrap();
  });
  let body_stream = stream::unfold(rx, |mut r| async move { r.recv().await.map(|item| (item, r)) });
  assert_eq!(http.post(server.url_for("/stream-upload")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap(), "direct:26");
  assert_eq!(*recv_body.lock().unwrap(), b"first-direct-second-direct");
});

struct AsyncYieldTransport {
  close_started: Arc<Notify>,
  allow_finish: Arc<Notify>,
  close_async_calls: Arc<AtomicUsize>,
  sync_close_calls: Arc<AtomicUsize>,
}

impl HttpTransport for AsyncYieldTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "test", None)) })
  }
  fn close(&self) {
    self.sync_close_calls.fetch_add(1, Ordering::SeqCst);
  }
  fn close_async(&self) -> BoxFuture<'static, ()> {
    self.close_async_calls.fetch_add(1, Ordering::SeqCst);
    let (s, f) = (Arc::clone(&self.close_started), Arc::clone(&self.allow_finish));
    Box::pin(async move {
      s.notify_one();
      timed(f.notified(), "release close_async").await;
    })
  }
}

http_test!(current_thread fiber_disposal_and_drop_do_not_stall_current_thread_runtime, {
  // 1. Custom AsyncYieldTransport uses close_async without stalling concurrent tasks
  let ctx = Context::new();
  let (cs, af, ac, sc) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let _h = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::new(AsyncYieldTransport { close_started: Arc::clone(&cs), allow_finish: Arc::clone(&af), close_async_calls: Arc::clone(&ac), sync_close_calls: Arc::clone(&sc) })).unwrap();
  let progressed = Arc::new(AtomicBool::new(false));
  let pi = Arc::clone(&progressed);
  let ((ping_tx, ping_rx), (pong_tx, pong_rx)) = (oneshot::channel::<()>(), oneshot::channel::<()>());
  let peer = tokio::spawn(async move { timed(ping_rx, "ping").await.unwrap(); let _ = pong_tx.send(()); });
  let helper = tokio::spawn(async move { timed(cs.notified(), "close_async start").await; let _ = ping_tx.send(()); timed(pong_rx, "pong").await.unwrap(); pi.store(true, Ordering::SeqCst); af.notify_one(); });
  timed(ctx.fiber().dispose(), "async dispose").await.unwrap();
  helper.await.unwrap();
  peer.await.unwrap();
  assert!(progressed.load(Ordering::SeqCst) && ac.load(Ordering::SeqCst) == 1 && sc.load(Ordering::SeqCst) == 0);

  // 2. Real NtexHttpTransport disposal completes alongside concurrent task & closes transport
  let server = spawn_http_server(|_| async { ok_text(b"ok".to_vec()) }).await;
  let (ctx2, http2) = http_default();
  let url = server.url_for("/ping");
  assert_eq!((get_text(&http2, &url).await.as_str(), server.accepted_conns()), ("ok", 1));
  let (ptx, mut prx) = oneshot::channel::<()>();
  let probe = tokio::spawn(async move { let _ = ptx.send(()); });
  timed(ctx2.fiber().dispose(), "ntex dispose").await.unwrap();
  assert!(prx.try_recv().is_ok());
  probe.await.unwrap();
  assert_err_code_msg(&http2.get(&url).send().await.unwrap_err(), HttpErrorCode::NetworkError, "transport closed");
  assert_eq!(server.accepted_conns(), 1);

  // 3. Dropping unclosed NtexHttpTransport on current_thread does not block
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap();
  let (started, proceed, done) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
  let (si, pi, di) = (Arc::clone(&started), Arc::clone(&proceed), Arc::clone(&done));
  let concurrent = tokio::spawn(async move { si.notify_one(); timed(pi.notified(), "proceed").await; di.store(true, Ordering::SeqCst); });
  drop(transport);
  timed(started.notified(), "started").await;
  proceed.notify_one();
  timed(concurrent, "concurrent").await.unwrap();
  assert!(done.load(Ordering::SeqCst));
});

#[test]
fn sync_close_and_sync_drop_work_outside_tokio_runtime() {
  let _tls_guard = tls_cache_read_guard_blocking();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!transport.is_closed());
  transport.close();
  assert!(transport.is_closed());
  transport.close();
  assert!(transport.is_closed());
  let err = transport.fetch(Url::parse("http://127.0.0.1:9/after-close").unwrap(), FetchInit::default()).now_or_never().unwrap().unwrap_err();
  assert_err_code_msg(&err, HttpErrorCode::NetworkError, "transport closed");
  drop(transport);
  let unclosed = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  assert!(!unclosed.is_closed());
  drop(unclosed);
}

#[cfg(all(feature = "compression", feature = "json"))]
#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Payload {
  codec: String,
  ok: bool,
}

#[cfg(feature = "compression")]
http_test!(direct_transport_decompression_opt_out_bombs_and_edge_cases, {
  let raw_gz = gzip_bytes(b"raw-compressed-payload");
  let raw_gz_s = raw_gz.clone();
  let plain_1b = b"streaming raw-deflate payload with 1-byte first chunk fallback verification".repeat(8);
  let raw_1b = raw_deflate_bytes(&plain_1b);
  let server = spawn_http_sync(move |req| {
    let path = req.path.split_once("://").and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..])).unwrap_or(&req.path);
    let ae = req.header("accept-encoding").unwrap_or_default();
    let mk = |ct: &str, ce: &str, body: Vec<u8>| (200, vec![("Content-Type".into(), ct.into()), ("Content-Encoding".into(), ce.into())], body);
    match (req.method.as_str(), path) {
      ("GET", "/gzip") => {
        assert_eq!(ae, "gzip, deflate, br, zstd");
        mk("application/json", "gzip", gzip_bytes(br#"{"codec":"gzip","ok":true}"#))
      }
      ("GET", "/x-gzip") => mk("text/plain", "x-gzip", gzip_bytes(b"hello x-gzip")),
      ("GET", "/deflate-zlib") => mk("application/json", "deflate", zlib_bytes(br#"{"codec":"deflate-zlib","ok":true}"#)),
      ("GET", "/deflate-raw") => mk("application/json", "deflate", raw_deflate_bytes(br#"{"codec":"deflate-raw","ok":true}"#)),
      ("GET", "/br") => mk("application/json", "br", brotli_bytes(br#"{"codec":"br","ok":true}"#)),
      ("GET", "/zstd") => mk("application/json", "zstd", zstd_bytes(br#"{"codec":"zstd","ok":true}"#)),
      ("GET", "/zstd-multiframe") => mk("text/plain", "zstd", [zstd_bytes(b"frame-one:"), zstd_bytes(b"frame-two")].concat()),
      ("GET", "/stacked") => mk("application/json", "gzip, br", brotli_bytes(&gzip_bytes(br#"{"codec":"gzip+br","ok":true}"#))),
      ("GET", "/stacked-zstd") => mk("application/json", "gzip, zstd", zstd_bytes(&gzip_bytes(br#"{"codec":"gzip+zstd","ok":true}"#))),
      ("GET", "/too-deep") => (200, vec![("Content-Encoding".into(), "gzip, deflate, br, gzip, br".into())], gzip_bytes(b"deep")),
      ("GET", "/multi-stacked") => (
        200,
        vec![("Content-Type".into(), "application/json".into()), ("Content-Encoding".into(), "gzip".into()), ("Content-Encoding".into(), "br".into())],
        brotli_bytes(&gzip_bytes(br#"{"codec":"multi-gzip+br","ok":true}"#)),
      ),
      ("GET", "/multi-identity-gzip") => {
        (200, vec![("Content-Type".into(), "text/plain".into()), ("Content-Encoding".into(), "identity".into()), ("Content-Encoding".into(), "gzip".into())], gzip_bytes(b"identity-then-gzip"))
      }
      ("GET", "/multi-trailing-unknown") => {
        (200, vec![("Content-Type".into(), "application/octet-stream".into()), ("Content-Encoding".into(), "gzip".into()), ("Content-Encoding".into(), "lz4".into())], b"raw-unknown-body".to_vec())
      }
      ("GET", "/multi-too-deep") => (200, ["gzip", "deflate", "br", "gzip", "br"].into_iter().map(|e| ("Content-Encoding".into(), e.into())).collect(), gzip_bytes(b"deep")),
      ("GET", "/opt-out") | ("GET", "/range") => {
        assert!(ae.is_empty());
        (200, vec![("Content-Encoding".into(), "gzip".into())], raw_gz_s.clone())
      }
      ("GET", "/explicit-ae") => {
        assert_eq!(ae, "gzip");
        (200, vec![("Content-Encoding".into(), "gzip".into())], raw_gz_s.clone())
      }
      ("HEAD", "/head") => (200, vec![("Content-Encoding".into(), "gzip".into()), ("Content-Length".into(), raw_gz_s.len().to_string())], vec![]),
      ("GET", "/204") => (204, vec![("Content-Encoding".into(), "gzip".into())], vec![]),
      ("GET", "/304") => (304, vec![("Content-Encoding".into(), "gzip".into())], vec![]),
      ("GET", "/empty") => (200, vec![("Content-Encoding".into(), "gzip".into()), ("Content-Length".into(), "0".into())], vec![]),
      ("GET", "/identity") => (200, vec![("Content-Encoding".into(), "identity".into())], b"plain-identity".to_vec()),
      _ => status_resp(404, vec![]),
    }
  })
  .await;
  let (_ctx, http) = http_default();
  for (path, codec) in [("/gzip", "gzip"), ("/deflate-raw", "deflate-raw"), ("/zstd", "zstd"), ("/stacked-zstd", "gzip+zstd")] {
    let resp = http.request(&server.url_for(path), req()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding") && (path != "/gzip" || !resp.headers.contains("content-length")));
    #[cfg(feature = "json")]
    assert_eq!(resp.json::<Payload>().await.unwrap(), Payload { codec: codec.into(), ok: true });
    #[cfg(not(feature = "json"))]
    assert_eq!(resp.text().await.unwrap(), format!(r#"{{"codec":"{codec}","ok":true}}"#));
  }
  for (path, exp) in [
    ("/x-gzip", "hello x-gzip"),
    ("/zstd-multiframe", "frame-one:frame-two"),
    ("/stacked", r#"{"codec":"gzip+br","ok":true}"#),
    ("/multi-stacked", r#"{"codec":"multi-gzip+br","ok":true}"#),
    ("/multi-identity-gzip", "identity-then-gzip"),
  ] {
    let resp = http.request(&server.url_for(path), req()).await.unwrap();
    assert!(!resp.headers.contains("content-encoding") && resp.text().await.unwrap() == exp);
  }
  let r_dz = http.request(&server.url_for("/deflate-zlib"), req()).await.unwrap();
  #[cfg(feature = "json")]
  assert!(!r_dz.headers.contains("content-encoding") && r_dz.json_bytes().await.unwrap().as_ref() == br#"{"codec":"deflate-zlib","ok":true}"#);
  #[cfg(not(feature = "json"))]
  assert!(!r_dz.headers.contains("content-encoding") && r_dz.bytes().await.unwrap().as_ref() == br#"{"codec":"deflate-zlib","ok":true}"#);
  let r_br = http.request(&server.url_for("/br"), req()).await.unwrap();
  assert!(!r_br.headers.contains("content-encoding"));
  let mut collected = Vec::new();
  let mut s = r_br.stream();
  while let Some(c) = s.next().await {
    collected.extend_from_slice(&c.unwrap());
  }
  assert_eq!(collected, br#"{"codec":"br","ok":true}"#);
  let r_unk = http.request(&server.url_for("/multi-trailing-unknown"), req()).await.unwrap();
  assert_eq!((r_unk.headers.get_joined("content-encoding").as_deref(), r_unk.bytes().await.unwrap().as_ref()), (Some("gzip, lz4"), b"raw-unknown-body".as_slice()));
  for path in ["/too-deep", "/multi-too-deep"] {
    expect_err_code(http.request(&server.url_for(path), req()).await, HttpErrorCode::DecodeError);
  }

  // Opt-out / explicit AE / Range / HEAD / 204 / 304 / empty / identity
  for (path, cfg) in [("/opt-out", req().auto_decompress(false)), ("/explicit-ae", req().header("Accept-Encoding", "gzip")), ("/range", req().header("Range", "bytes=0-15"))] {
    let r = http.request(&server.url_for(path), cfg).await.unwrap();
    assert_eq!((r.headers.get("content-encoding"), r.bytes().await.unwrap().as_ref()), (Some("gzip"), raw_gz.as_slice()));
  }
  for (method, path, st) in [("HEAD", "/head", 200), ("GET", "/204", 204), ("GET", "/304", 304), ("GET", "/empty", 200)] {
    let r = http.request(&server.url_for(path), req().method(method)).await.unwrap();
    assert_eq!((r.status, r.headers.get("content-encoding"), r.bytes().await.unwrap().is_empty()), (st, Some("gzip"), true));
  }
  let r_id = http.request(&server.url_for("/identity"), req()).await.unwrap();
  assert_eq!((r_id.headers.get("content-encoding"), r_id.text().await.unwrap().as_str()), (Some("identity"), "plain-identity"));

  // Streaming raw deflate with 1-byte first chunk fallback
  let p1 = [b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\n".as_slice(), &raw_1b[..1], b"\r\n"].concat();
  let p2 = [format!("{:x}\r\n", raw_1b.len() - 1).as_bytes(), &raw_1b[1..], b"\r\n0\r\n\r\n"].concat();
  let raw_srv = RouteServer::new().fallback(move |_| RouteAction::parts(vec![p1.clone(), p2.clone()], false)).spawn().await;
  let r1b = http.get(raw_srv.url_for("/raw-1b")).send().await.unwrap();
  assert!(!r1b.headers.contains("content-encoding") && r1b.bytes().await.unwrap().as_ref() == plain_1b.as_slice());

  // Chunked compressed response with Content-Length: 0 still decompresses
  struct ChunkedZeroClTransport(Vec<u8>);
  impl HttpTransport for ChunkedZeroClTransport {
    fn fetch(&self, url: Url, _: FetchInit) -> FetchFuture {
      let gz = self.0.clone();
      Box::pin(async move {
        let mut h = HttpHeaders::new();
        for (k, v) in [("content-encoding", "gzip"), ("content-length", "0"), ("transfer-encoding", "chunked")] {
          h.set(k, v);
        }
        Ok(HttpResponse::new(200, "OK", gz).with_url(url.to_string()).with_headers(h))
      })
    }
  }
  let (ctx_cl0, http_cl0) = http_with_transport(HttpConfig::default(), Arc::new(ChunkedZeroClTransport(gzip_bytes(b"chunked-despite-zero-content-length"))));
  assert_eq!(get_text(&http_cl0, "http://example.invalid/cl0-chunked").await, "chunked-despite-zero-content-length");
  ctx_cl0.fiber().dispose().await.unwrap();
});

#[cfg(feature = "compression")]
http_test!(decompression_bombs_ratios_zstd_window_and_concatenated_frames, {
  use cordis_http::{
    CompressionEncoding,
    codec::{compress_bytes, decompress_bytes},
  };

  // 1. Zstd bomb + truncated frame (direct + live HTTP)
  let bomb_zstd = zstd_bytes(&vec![b'A'; 512 * 1024]);
  assert!(bomb_zstd.len() < 4096);
  let trunc_zstd = bomb_zstd[..bomb_zstd.len() / 2].to_vec();
  expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &bomb_zstd, Some(16 * 1024), None), HttpErrorCode::ResponseBodyTooLarge);
  expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &bomb_zstd, None, Some(10)), HttpErrorCode::DecodeError);
  expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &trunc_zstd, None, None), HttpErrorCode::DecodeError);

  // 2. Zstd window bomb (windowLog=27) & concatenated zstd/gzip frames
  let window_bomb: [u8; 9] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x01, 0x00, 0x00];
  assert_err_code_msg(&decompress_bytes(CompressionEncoding::Zstd, &window_bomb, Some(64 * 1024 * 1024), Some(100)).unwrap_err(), HttpErrorCode::DecodeError, "decompress:");
  let (f1, f2, f3) = (
    compress_bytes(CompressionEncoding::Zstd, b"alpha-frame-1;").unwrap(),
    compress_bytes(CompressionEncoding::Zstd, b"beta-frame-2;").unwrap(),
    compress_bytes(CompressionEncoding::Zstd, b"gamma-frame-3").unwrap(),
  );
  let concat_zstd = [f1.as_slice(), f2.as_slice(), f3.as_slice()].concat();
  assert_eq!(decompress_bytes(CompressionEncoding::Zstd, &concat_zstd, Some(1024), Some(100)).unwrap(), b"alpha-frame-1;beta-frame-2;gamma-frame-3");
  expect_err_code(decompress_bytes(CompressionEncoding::Zstd, &concat_zstd, Some(20), Some(100)), HttpErrorCode::ResponseBodyTooLarge);

  let (g1, g2) = (compress_bytes(CompressionEncoding::Gzip, b"gz-part-1:").unwrap(), compress_bytes(CompressionEncoding::Gzip, b"gz-part-2").unwrap());
  let concat_gz = [g1.as_slice(), g2.as_slice()].concat();
  assert_eq!(decompress_bytes(CompressionEncoding::Gzip, &concat_gz, Some(1024), Some(100)).unwrap(), b"gz-part-1:gz-part-2");
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &concat_gz, Some(12), Some(100)), HttpErrorCode::ResponseBodyTooLarge);
  let mut corrupt_gz = g1.clone();
  *corrupt_gz.last_mut().unwrap() ^= 0xFF;
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &corrupt_gz, Some(1024), Some(100)), HttpErrorCode::DecodeError);
  expect_err_code(decompress_bytes(CompressionEncoding::Gzip, &[g1.as_slice(), b"not-gzip"].concat(), Some(1024), Some(100)), HttpErrorCode::DecodeError);

  // 3. 32 MiB zero bombs across all codecs + 64 KiB boundary + live window bomb & concat zstd
  let zeros = vec![0u8; 32 * 1024 * 1024];
  let (gz_b, zl_b, raw_b, br_b) = (gzip_bytes(&zeros), zlib_bytes(&zeros), raw_deflate_bytes(&zeros), brotli_bytes(&zeros));
  let stacked_b = gzip_bytes(&gz_b);
  drop(zeros);
  let (exact_64k, over_64k) = (gzip_bytes(&vec![b'a'; 64 * 1024]), gzip_bytes(&vec![b'a'; 64 * 1024 + 1]));
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/gz" => (200, vec![("Content-Encoding".into(), "gzip".into())], gz_b.clone()),
    "/zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], zl_b.clone()),
    "/raw-deflate" => (200, vec![("Content-Encoding".into(), "deflate".into())], raw_b.clone()),
    "/br" => (200, vec![("Content-Encoding".into(), "br".into())], br_b.clone()),
    "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, gzip".into())], stacked_b.clone()),
    "/exact-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], exact_64k.clone()),
    "/over-64k" => (200, vec![("Content-Encoding".into(), "gzip".into())], over_64k.clone()),
    "/zstd-bomb" => (200, vec![("Content-Encoding".into(), "zstd".into())], bomb_zstd.clone()),
    "/zstd-trunc" => (200, vec![("Content-Encoding".into(), "zstd".into())], trunc_zstd.clone()),
    "/zstd-win" => (200, vec![("Content-Encoding".into(), "zstd".into())], window_bomb.to_vec()),
    "/zstd-concat" => (200, vec![("Content-Encoding".into(), "zstd".into())], concat_zstd.clone()),
    _ => status_resp(404, vec![]),
  })
  .await;
  let (_ctx, http) = http_default();
  for path in ["/gz", "/zlib", "/raw-deflate", "/br", "/stacked"] {
    assert_err_code_msg(
      &http.request(&server.url_for(path), req().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap().bytes().await.unwrap_err(),
      HttpErrorCode::ResponseBodyTooLarge,
      "max_body_bytes",
    );
    assert_err_code_msg(
      &http.request(&server.url_for(path), req().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(10)).await.unwrap().bytes().await.unwrap_err(),
      HttpErrorCode::DecodeError,
      "safety ratio",
    );
  }
  let mut s = http.request(&server.url_for("/gz"), req().max_body_bytes(64 * 1024 * 1024).max_decompression_ratio(50)).await.unwrap().stream();
  let mut s_err = None;
  while let Some(item) = s.next().await {
    if let Err(e) = item {
      s_err = Some(e);
      break;
    }
  }
  assert_eq!(s_err.unwrap().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(http.request(&server.url_for("/exact-64k"), req().max_body_bytes(64 * 1024).max_decompression_ratio(2)).await.unwrap().bytes().await.unwrap().len(), 64 * 1024);
  assert_err_code_msg(
    &http.request(&server.url_for("/over-64k"), req().max_body_bytes(64 * 1024).max_decompression_ratio(0)).await.unwrap().bytes().await.unwrap_err(),
    HttpErrorCode::ResponseBodyTooLarge,
    "max_body_bytes",
  );
  for path in ["/zstd-bomb", "/zstd-trunc", "/zstd-win"] {
    expect_err_code(http.request(&server.url_for(path), req().max_body_bytes(128 * 1024).max_decompression_ratio(10)).await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  }
  assert_eq!(get_text(&http, &server.url_for("/zstd-concat")).await, "alpha-frame-1;beta-frame-2;gamma-frame-3");
});

#[cfg(feature = "compression")]
http_test!(compressed_sse_and_stream_limit_drop_cleanup, {
  // 1. Incremental compressed SSE
  let rel2 = Arc::new(Notify::new());
  let rel2_s = Arc::clone(&rel2);
  let sse_srv = spawn_raw_server(move |mut sock| {
    let rel = Arc::clone(&rel2_s);
    async move {
      let _ = read_http_request_head(&mut sock).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
      let c1 = gzip_bytes(b"data: first-event\n\n");
      let _ = sock.write_all(&[format!("{:x}\r\n", c1.len()).as_bytes(), &c1, b"\r\n"].concat()).await;
      let _ = sock.flush().await;
      timed(rel.notified(), "release sse 2").await;
      let c2 = gzip_bytes(b"data: second-event\n\n");
      let _ = sock.write_all(&[format!("{:x}\r\n", c2.len()).as_bytes(), &c2, b"\r\n0\r\n\r\n"].concat()).await;
      let _ = sock.flush().await;
    }
  })
  .await;
  let (_ctx, http) = http_default();
  let resp = http.request(&sse_srv.url_for("/events"), req()).await.unwrap();
  assert!(!resp.headers.contains("content-encoding"));
  let mut st = resp.stream();
  assert_eq!(timed(st.next(), "sse chunk 1").await.unwrap().unwrap().as_ref(), b"data: first-event\n\n");
  rel2.notify_one();
  let mut rest = Vec::new();
  while let Some(item) = timed(st.next(), "sse chunk 2").await {
    rest.extend_from_slice(&item.unwrap());
  }
  assert_eq!(rest.as_slice(), b"data: second-event\n\n");

  // 2. Compressed stream drops upstream & abort guard on limit error
  let gz = gzip_bytes(&vec![b'A'; 4096]);
  let closed = Arc::new(Notify::new());
  let closed_s = Arc::clone(&closed);
  let prefix = [b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".as_slice(), format!("{:x}\r\n", gz.len()).as_bytes(), &gz, b"\r\n"].concat();
  let lim_srv = RouteServer::new().fallback(move |_| RouteAction::wait_close(prefix.clone(), Arc::clone(&closed_s))).spawn().await;
  let sig = AbortController::new().signal();
  let mut s = http.request(&lim_srv.url_for("/gz-over"), req().max_body_bytes(256).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
  let mut err = None;
  while let Some(item) = s.next().await {
    if let Err(e) = item {
      err = Some(e);
      break;
    }
  }
  assert_eq!((err.unwrap().code(), sig.listener_count()), (Some(HttpErrorCode::ResponseBodyTooLarge), 0));
  assert!(s.next().await.is_none());
  timed(closed.notified(), "upstream close").await;
});

#[cfg(feature = "compression")]
http_test!(current_thread streaming_decompression_offload_coalescing_and_high_expansion, {
  use cordis_http::{CompressionEncoding, codec::compress_bytes};
  // 1. Large-chunk & stacked blocking offload
  let plain = prng_bytes(0x9E37_79B9_7F4A_7C15, 48 * 1024, 0xFF);
  let (gz, zl, raw, br) = (gzip_bytes(&plain), zlib_bytes(&plain), raw_deflate_bytes(&plain), brotli_bytes(&plain));
  let stacked = brotli_bytes(&gz);
  assert!(gz.len() > 16 * 1024 && br.len() > 16 * 1024 && stacked.len() > 16 * 1024);
  let bomb = gzip_bytes(&vec![b'Z'; 512 * 1024]);
  let (gz_s, zl_s, raw_s, br_s, st_s, b_s) = (Arc::new(gz), Arc::new(zl), Arc::new(raw), Arc::new(br), Arc::new(stacked), Arc::new(bomb));
  let srv = spawn_http_sync(move |req| match req.path.as_str() {
    "/gzip" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*gz_s).clone()),
    "/deflate-zlib" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*zl_s).clone()),
    "/deflate-raw" => (200, vec![("Content-Encoding".into(), "deflate".into())], (*raw_s).clone()),
    "/br" => (200, vec![("Content-Encoding".into(), "br".into())], (*br_s).clone()),
    "/stacked" => (200, vec![("Content-Encoding".into(), "gzip, br".into())], (*st_s).clone()),
    "/bomb" => (200, vec![("Content-Encoding".into(), "gzip".into())], (*b_s).clone()),
    _ => status_resp(404, vec![]),
  }).await;
  let (_ctx, http) = http_default();
  let (ptx, mut prx) = oneshot::channel::<()>();
  let probe = tokio::spawn(async move { let _ = ptx.send(()); });
  for path in ["/gzip", "/deflate-zlib", "/deflate-raw", "/br", "/stacked"] {
    assert_eq!(http.request(&srv.url_for(path), req()).await.unwrap().bytes().await.unwrap().as_ref(), plain.as_slice());
  }
  assert!(prx.try_recv().is_ok());
  probe.await.unwrap();
  expect_err_code(http.request(&srv.url_for("/bomb"), req().max_decompression_ratio(10)).await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  let mut st = http.request(&srv.url_for("/stacked"), req()).await.unwrap().stream();
  assert!(!st.next().await.unwrap().unwrap().is_empty());
  drop(st);

  // 2. Coalesced small chunks (512B) across all codecs + 2 MiB non-blocking progress
  let payload = prng_bytes(0xd1b5_4a32_d192_ed03, 256 * 1024, 0x7f);
  let gz2 = gzip_bytes(&payload);
  let fixtures: Arc<[(&'static str, &'static str, Vec<u8>)]> = Arc::from([
    ("/br", "br", brotli_bytes(&payload)),
    ("/zl", "deflate", zlib_bytes(&payload)),
    ("/raw", "deflate", raw_deflate_bytes(&payload)),
    ("/zstd", "zstd", zstd_bytes(&payload)),
    ("/stacked", "gzip, br", brotli_bytes(&gz2)),
    ("/bomb", "gzip", gzip_bytes(&vec![b'0'; 2 * 1024 * 1024])),
    ("/gzip", "gzip", gz2),
  ]);
  let fs = Arc::clone(&fixtures);
  let coal_srv = spawn_raw_reply_server(move |req_line, _, _| {
    let (_, enc, data) = fs.iter().find(|(p, _, _)| req_line.contains(p)).unwrap_or_else(|| fs.last().unwrap());
    http_chunked_encoded(enc, &data.chunks(512).collect::<Vec<_>>())
  }).await;
  for path in ["/gzip", "/br", "/zl", "/raw", "/zstd", "/stacked"] {
    assert_eq!(http.get(coal_srv.url_for(path)).send().await.unwrap().bytes().await.unwrap().as_ref(), payload.as_slice());
  }
  expect_err_code(http.request(&coal_srv.url_for("/bomb"), req().max_decompression_ratio(10)).await.unwrap().bytes().await, HttpErrorCode::DecodeError);

  // 3. Small-wire stacked & high-expansion offload
  let raw_hi = vec![b'A'; 512 * 1024];
  let z_once = compress_bytes(CompressionEncoding::Zstd, &raw_hi).unwrap();
  let z_stack = compress_bytes(CompressionEncoding::Gzip, &z_once).unwrap();
  assert!(z_once.len() < 8 * 1024 && z_stack.len() < 8 * 1024);
  let (zs, z1) = (z_stack.clone(), z_once.clone());
  let hi_srv = RouteServer::new()
    .route("/stacked", move |_| RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "zstd, gzip"), ("Content-Length", &zs.len().to_string())], &zs), false))
    .route("/high-exp", move |_| RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "zstd"), ("Content-Length", &z1.len().to_string())], &z1), false))
    .spawn()
    .await;
  let ticks = Arc::new(AtomicUsize::new(0));
  let tb = Arc::clone(&ticks);
  let ticker = tokio::spawn(async move { for _ in 0..8 { tb.fetch_add(1, Ordering::SeqCst); tokio::task::yield_now().await; } });
  assert_eq!(http.get(hi_srv.url_for("/stacked")).max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap().len(), raw_hi.len());
  assert_eq!(http.get(hi_srv.url_for("/high-exp")).max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap().len(), raw_hi.len());
  ticker.await.unwrap();
  assert_eq!(ticks.load(Ordering::SeqCst), 8);
  expect_err_code(http.get(hi_srv.url_for("/stacked")).max_decompression_ratio(10).send().await.unwrap().bytes().await, HttpErrorCode::DecodeError);
});

http_test!(response_content_length_status_ref_chunk_version_and_options_end_to_end, {
  let server = RouteServer::new()
    .on("HEAD", "/head", |_| RouteAction::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n", false))
    .on("OPTIONS", "/cors", |_| RouteAction::raw(b"HTTP/1.1 204 No Content\r\nAllow: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n", false))
    .reply("/no-content", b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(), false)
    .route("/fixed", |_| RouteAction::ok_close(b"hello world"))
    .route("/chunked", |_| {
      RouteAction::parts(vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nalpha\r\n".to_vec(), b"4\r\nbeta\r\n5\r\ngamma\r\n0\r\n\r\n".to_vec()], false)
    })
    .route("/err-404", |_| RouteAction::status(404, b"not-found-body", false))
    .route("/err-503", |_| RouteAction::status(503, b"unavailable-body", false))
    .spawn()
    .await;
  let expected_addr = SocketAddr::from(([127, 0, 0, 1], server.port()));
  let (_ctx, http) = http_with_base(server.url());

  let opt = http.options("/cors").send().await.unwrap();
  assert_eq!((opt.status, opt.headers.get("allow"), opt.version(), opt.remote_addr()), (204, Some("GET, POST, OPTIONS"), Some(HttpVersion::Http11), Some(expected_addr)));
  for (method, path, cl) in [("HEAD", "/head", Some(1234)), ("GET", "/no-content", None)] {
    let mut r = http.request(path, req().method(method)).await.unwrap();
    assert_eq!((r.content_length(), r.is_success(), r.chunk().await.unwrap()), (cl, true, None));
  }
  let fixed = http.request("/fixed", req()).await.unwrap();
  assert_eq!((fixed.content_length(), fixed.version(), fixed.remote_addr(), fixed.text().await.unwrap().as_str()), (Some(11), Some(HttpVersion::Http11), Some(expected_addr), "hello world"));

  let sig = AbortController::new().signal();
  let mut chunked = http.request("/chunked", req().signal(sig.clone()).timeout(5_000)).await.unwrap();
  assert_eq!((chunked.content_length(), sig.listener_count()), (None, 0));
  let mut collected = Vec::new();
  while let Some(c) = chunked.chunk().await.unwrap() {
    collected.extend_from_slice(&c);
  }
  assert_eq!((collected.as_slice(), sig.listener_count()), (b"alphabetagamma".as_slice(), 0));

  let mut limited = http.request("/chunked", req().max_body_bytes(6)).await.unwrap();
  let mut lim_err = None;
  while let Some(res) = limited.chunk().await.transpose() {
    if let Err(e) = res {
      lim_err = Some(e);
      break;
    }
  }
  assert_eq!(lim_err.unwrap().code(), Some(HttpErrorCode::ResponseBodyTooLarge));

  let mut fs = http.request("/fixed", req().max_body_bytes(5).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
  assert_eq!(fs.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert!(fs.next().await.is_none() && sig.listener_count() == 0);

  let mut cs = http.request("/chunked", req().max_body_bytes(6).signal(sig.clone()).timeout(5_000)).await.unwrap().stream();
  let mut sl_err = None;
  while let Some(item) = cs.next().await {
    if let Err(e) = item {
      sl_err = Some(e);
      break;
    }
  }
  assert_eq!((sl_err.unwrap().code(), sig.listener_count()), (Some(HttpErrorCode::ResponseBodyTooLarge), 0));
  assert!(cs.next().await.is_none());

  let mut to_cancel = http.request("/chunked", req().signal(sig.clone()).timeout(5_000)).await.unwrap();
  assert!(sig.listener_count() == 0 && to_cancel.chunk().await.unwrap().is_some());
  to_cancel.cancel();
  assert_eq!((sig.listener_count(), to_cancel.chunk().await.unwrap()), (0, None));

  for (path, st, is_c, is_s, body) in [("/err-404", 404, true, false, "not-found-body"), ("/err-503", 503, false, true, "unavailable-body")] {
    let r = http.request(path, req()).await.unwrap();
    assert_eq!((r.is_client_error(), r.is_server_error()), (is_c, is_s));
    let e = r.error_for_status_ref().unwrap_err();
    assert_eq!((e.code(), e.status(), e.response().is_none(), r.text().await.unwrap().as_str()), (Some(HttpErrorCode::StatusError), Some(st), true, body));
  }

  #[cfg(feature = "compression")]
  {
    let csrv = spawn_http_sync(|req| match req.path.as_str() {
      "/gz" => (200, vec![("Content-Encoding".into(), "gzip".into())], gzip_bytes(b"hello-gzip")),
      "/zstd" => (200, vec![("Content-Encoding".into(), "zstd".into())], zstd_bytes(b"hello-zstd")),
      _ => status_resp(404, vec![]),
    })
    .await;
    let caddr = SocketAddr::from(([127, 0, 0, 1], csrv.port()));
    for (p, exp) in [("/gz", "hello-gzip"), ("/zstd", "hello-zstd")] {
      let r = http.get(csrv.url_for(p)).send().await.unwrap();
      assert_eq!((r.version(), r.remote_addr(), r.text().await.unwrap().as_str()), (Some(HttpVersion::Http11), Some(caddr), exp));
    }
  }
});

// ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
#[cfg(feature = "tls")]
pub(crate) const PROP_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBpzCCAU2gAwIBAgICEAAwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz\nIFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw\nMTAxMDAwMDAwWjApMScwJQYDVQQDDB5Db3JkaXMgVExTIFByb3BhZ2F0aW9uIFRl\nc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARkCdkSxR0x6pBAaVged9M4\n7vN6U+RFubBV/FMJpebBpW3sQYdcDAe1RGt9+oU0F6IA3cEVDpcODeiqygjXv1Qh\no2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU\n1Dmu1AE4ar6fLC5GEEAb4cyFOUQwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb\n4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhALl9VJPglpxxd4wz8s4V9phlPB151ggC\n8EFj6MVIfIibAiAk/f15I5cxHcuywBUoUijnQkzpHLGcg54yf7W8VjLPQw==\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
const PROP_SERVER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBwDCCAWWgAwIBAgICEAEwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz\nIFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw\nMTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggq\nhkjOPQMBBwNCAATQ96d0daOogeofcQf+N27Prj4cnpAeU9KSZbQ/PQI6gE/TQpLF\nRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFlo4GPMIGMMAkGA1UdEwQCMAAwDgYD\nVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxv\nY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUXlTMi82Pjsg30kk+nN4qaLMPjTAwHwYD\nVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIh\nAMONEsRhBzNJK99j5/Rs0q6HAKchfftJ4q2gJRL8KH0qAiEAwYSmWqtY3cicJ2DR\nrY8rvfVPeoBrtDYESeCRGmZNGS4=\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
const PROP_SERVER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqk511j6LItg8FgRN\nQMp3qN+uZws0wHRs8BsfGLwpF4+hRANCAATQ96d0daOogeofcQf+N27Prj4cnpAe\nU9KSZbQ/PQI6gE/TQpLFRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFl\n-----END PRIVATE KEY-----\n";
#[cfg(feature = "tls")]
pub(crate) const TEST_CLIENT_A_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBpzCCAU2gAwIBAgICEAIwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz\nIFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw\nMTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWEwWTATBgcqhkjO\nPQIBBggqhkjOPQMBBwNCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+QAyacerU/H8m\n0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSycoo3IwcDAJBgNVHRMEAjAA\nMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU\nve3gYgVv7I6pyS7Zp8w8TGgxfUUwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb\n4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhANdiVRr6HmYKkj7+9lE52dUeKgETxm+T\ntshlGEZ2NYkjAiB0OtKd6NkEkUuzDYNRQ9o5FwgS56mFy/9olkjEcRGkfQ==\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
pub(crate) const TEST_CLIENT_A_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcfkOmEp1Tzp3D3lA\nHaa1KtrJD1q4u8R+BL5pbP8u526hRANCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+\nQAyacerU/H8m0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSyco\n-----END PRIVATE KEY-----\n";
#[cfg(feature = "tls")]
pub(crate) const TEST_CLIENT_B_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU2gAwIBAgICEAMwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz\nIFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw\nMTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWIwWTATBgcqhkjO\nPQIBBggqhkjOPQMBBwNCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav833JB+TiTKhkKd\n9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyMo3IwcDAJBgNVHRMEAjAA\nMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU\nowohjGt/778VoW0APR/fg+W8Rx8wHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb\n4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIhAMl9lYDvPhNwIv9VgrFa2+yJHZv03XSz\nPhWrRJw4yrtPAiEAkK7IKg2UPsc9n6GsSznuPZ+lKL+ecTdmbqEL9H/WyWQ=\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
pub(crate) const TEST_CLIENT_B_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob+nsfuGik50Essh\n9SJM75M/CPFR1nf+HNlyChh5RaahRANCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav83\n3JB+TiTKhkKd9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyM\n-----END PRIVATE KEY-----\n";
#[cfg(feature = "tls")]
const TEST_CLIENT_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBnzCCAUWgAwIBAgICEAIwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz\nIFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow\nHTEbMBkGA1UEAwwSY29yZGlzLW10bHMtY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZI\nzj0DAQcDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q\nsq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+KNyMHAwCQYDVR0TBAIwADAOBgNVHQ8B\nAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFLvd5u099Jpe\nRZr8nPtleqqhAb3SMB8GA1UdIwQYMBaAFJI+nS8OFEC2ZM7P8OTHQRrSw8OyMAoG\nCCqGSM49BAMCA0gAMEUCIQCpjXYc5Rt9K3B7lpYIQHVqMLlVJEZ7yBh5p6/ryKAV\nPQIgAnRUDPYiLIvvFKTZZ+ljj9uwjSH7exunGe69KYgKgAw=\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
const TEST_CLIENT_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo\nnGmZiEJoGx6gIwZ8chNFe3+3uDmhRANCAAS+QoozAEkgcOqLix34I9Mjy6WZr4V5\nbwnMdMX2KuGPBB9WdU2379CyrcWdManEjodK7c3xACaVveQZ0QpcTcP4\n-----END PRIVATE KEY-----\n";
#[cfg(feature = "tls")]
const TEST_CLIENT_SEC1_KEY_PEM: &str = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIAtcF2IW5+4nfl8L6JxpmYhCaBseoCMGfHITRXt/t7g5oAoGCCqGSM49\nAwEHoUQDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q\nsq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+A==\n-----END EC PRIVATE KEY-----\n";
#[cfg(feature = "tls")]
const TEST_UNTRUSTED_CLIENT_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBpDCCAUqgAwIBAgICIAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz\nIFVudHJ1c3RlZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow\nIjEgMB4GA1UEAwwXY29yZGlzLXVudHJ1c3RlZC1jbGllbnQwWTATBgcqhkjOPQIB\nBggqhkjOPQMBBwNCAARmPhegqCUOoswgywfMrk9HkCoM8Am9sxlsHs7YUQ7B/KwU\niydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9oo3IwcDAJBgNVHRMEAjAAMA4G\nA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUGGua\nGr1z3kycQ7awpFdxFs7qWFgwHwYDVR0jBBgwFoAUGB6rt1Zc4+6+sqmFXgBgtfLL\nW3YwCgYIKoZIzj0EAwIDSAAwRQIgNJknesUsNkUY9DFfgOvUQIvlF3lT9FWbYIrH\nQEs4qDkCIQDYlvRzg/Jk/1z3BoL/0ug0R9Hz8BlusM8Bx5zW4xvFJA==\n-----END CERTIFICATE-----\n";
#[cfg(feature = "tls")]
const TEST_UNTRUSTED_CLIENT_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdcC5e1rsj83QSA8q\nmoNEHtqgT2KACeEmmu5NmSgVbTKhRANCAARmPhegqCUOoswgywfMrk9HkCoM8Am9\nsxlsHs7YUQ7B/KwUiydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9o\n-----END PRIVATE KEY-----\n";

#[cfg(feature = "tls")]
pub(crate) fn cert_der(pem: &str) -> Vec<u8> {
  pem_certs(pem)[0].as_ref().to_vec()
}
#[cfg(feature = "tls")]
pub(crate) fn mtls_config_a() -> HttpTlsConfig {
  HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_A_KEY_PEM.as_bytes())
}
#[cfg(feature = "tls")]
pub(crate) fn mtls_config_b() -> HttpTlsConfig {
  HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_B_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())
}
#[cfg(feature = "tls")]
#[derive(Clone, Copy)]
pub(crate) enum ServerKexMode {
  Hybrid,
  PqOnly,
  ClassicalOnly,
}

#[cfg(feature = "tls")]
fn build_server_config(ca_pem: &str, srv_cert: &str, srv_key: &str, require_client_auth: bool, kex_mode: ServerKexMode) -> Arc<ServerConfig> {
  let provider = match kex_mode {
    ServerKexMode::Hybrid => pq_crypto_provider(false),
    ServerKexMode::PqOnly => pq_crypto_provider(true),
    ServerKexMode::ClassicalOnly => {
      let mut p = aws_lc_rs::default_provider();
      p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
      Arc::new(p)
    }
  };
  let versions: &[&'static rustls::SupportedProtocolVersion] = match kex_mode {
    ServerKexMode::PqOnly => &[&rustls::version::TLS13],
    _ => &[&rustls::version::TLS13, &rustls::version::TLS12],
  };
  let b = ServerConfig::builder_with_provider(Arc::clone(&provider)).with_protocol_versions(versions).unwrap();
  let mut cfg = if require_client_auth {
    let mut roots = RootCertStore::empty();
    for c in pem_certs(ca_pem) {
      roots.add(c).unwrap();
    }
    let v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider)).build().unwrap();
    b.with_client_cert_verifier(v).with_single_cert(pem_certs(srv_cert), pem_key(srv_key)).unwrap()
  } else {
    b.with_no_client_auth().with_single_cert(pem_certs(srv_cert), pem_key(srv_key)).unwrap()
  };
  cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
  Arc::new(cfg)
}

#[cfg(feature = "tls")]
fn identify_client_label(peer_certs: Option<&[CertificateDer<'_>]>) -> &'static str {
  let Some(first) = peer_certs.and_then(|c| c.first()) else { return "none" };
  if first.as_ref() == cert_der(TEST_CLIENT_A_CERT_PEM).as_slice() {
    "client-a"
  } else if first.as_ref() == cert_der(TEST_CLIENT_B_CERT_PEM).as_slice() {
    "client-b"
  } else {
    "unknown"
  }
}

#[cfg(feature = "tls")]
pub(crate) async fn spawn_tls_server(require_client_auth: bool, kex_mode: ServerKexMode) -> (TestServer, Arc<AtomicUsize>) {
  let cfg = build_server_config(PROP_CA_CERT_PEM, PROP_SERVER_CERT_PEM, PROP_SERVER_KEY_PEM, require_client_auth, kex_mode);
  let conns = Arc::new(AtomicUsize::new(0));
  let (cs, flaky) = (Arc::clone(&conns), Arc::new(AtomicUsize::new(0)));
  let srv = spawn_tls_raw_server(cfg, move |stream| {
    let (mut buf, mut cid) = (Vec::new(), None);
    while let Some((req_line, headers)) = read_sync_http_head(stream, &mut buf) {
      let id = *cid.get_or_insert_with(|| cs.fetch_add(1, Ordering::SeqCst) + 1);
      let label = identify_client_label(stream.conn.peer_certificates());
      let path = request_path(&req_line).to_owned();
      let close = headers.get("connection").is_some_and(|v| v.to_ascii_lowercase().contains("close"));
      let resp = if path == "/redirect" {
        b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_vec()
      } else if path == "/flaky" && flaky.fetch_add(1, Ordering::SeqCst) == 0 {
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry".to_vec()
      } else {
        http_ok_response(format!("conn={id}:client={label}:path={path}").as_bytes(), !close)
      };
      if stream.write_all(&resp).is_err() || stream.flush().is_err() || close {
        return;
      }
    }
  })
  .await;
  (srv, conns)
}

#[cfg(feature = "tls")]
fn req_with_config(cfg: HttpConfig) -> RequestConfig {
  RequestConfig { config: cfg, ..req() }
}

#[cfg(feature = "tls")]
fn register_with_workers(workers: usize) -> (Context, Arc<NtexHttpTransport>, Http) {
  let ctx = Context::new();
  let t = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(workers)).unwrap());
  let root = Http::register_with_transport(&ctx, HttpConfig::default(), Arc::clone(&t) as Arc<dyn HttpTransport>).unwrap();
  (ctx, t, root)
}

#[cfg(feature = "tls")]
#[test]
fn tls_unit_pq_digest_cache_validation_and_mtls_redaction() {
  let _tls_guard = tls_cache_read_guard_blocking();
  // PQ ordering
  let (hybrid, strict) = (pq_crypto_provider(false), pq_crypto_provider(true));
  assert!(hybrid.kx_groups[0].name() == NamedGroup::X25519MLKEM768 && hybrid.kx_groups.len() > 1);
  assert!(strict.kx_groups.len() == 1 && strict.kx_groups[0].name() == NamedGroup::X25519MLKEM768);
  assert!(!strict.cipher_suites.is_empty() && strict.cipher_suites.iter().all(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_))));
  assert!(Arc::ptr_eq(&pq_crypto_provider(false), &hybrid) && Arc::ptr_eq(&pq_crypto_provider(true), &strict) && !Arc::ptr_eq(&hybrid, &strict));

  // Default config & postcard roundtrip
  let def = HttpTlsConfig::default();
  assert!(def.client_identity().is_none() && !def.require_pq_kex() && def.use_webpki_roots() && def.custom_ca_certs_pem().is_empty() && def.custom_ca_certs_der().is_empty());
  assert_eq!(from_postcard_bytes::<HttpTlsConfig>(&to_postcard_bytes(&def).unwrap()).unwrap(), def);
  assert_eq!(build_rustls_client_config(&def, vec![b"http/1.1".to_vec()]).unwrap().alpn_protocols, vec![b"http/1.1".to_vec()]);

  // Digest memoization & invalidation
  let base = HttpTlsConfig::new().with_session_cache_capacity(111);
  let exp = base.digest();
  let cloned = base.clone();
  let merged = HttpConfig::default().tls(base.clone()).merge(&HttpConfig::default());
  let fresh = HttpTlsConfig::new().with_session_cache_capacity(111);
  for c in [&cloned, merged.tls.as_ref().unwrap(), &fresh] {
    assert_eq!((c, c.digest()), (&base, exp));
  }
  let mutated_pq = cloned.clone().with_require_pq_kex(true);
  for m in [
    &mutated_pq,
    &cloned.clone().with_webpki_roots(false),
    &cloned.clone().with_session_cache_capacity(222),
    &cloned.clone().with_custom_ca_pem(b"dummy-pem".to_vec()),
    &cloned.clone().with_custom_ca_der(vec![0x30, 0x82]),
    &cloned.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec()),
  ] {
    assert!(m.digest() != exp && m != &base);
  }
  let dec: HttpTlsConfig = from_postcard_bytes(&to_postcard_bytes(&mutated_pq).unwrap()).unwrap();
  assert_eq!((dec.clone(), dec.digest()), (mutated_pq.clone(), mutated_pq.digest()));

  // Validated TLS cache reuse & never cache invalid
  let (t1, t2) = (HttpTlsConfig::new().with_session_cache_capacity(313), HttpTlsConfig::new().with_session_cache_capacity(313));
  validate_http_config(&HttpConfig::default().tls(t1.clone())).unwrap();
  let (a1, a2) = (cached_http_rustls_client_config(&t1).unwrap(), cached_http_rustls_client_config(&t2).unwrap());
  assert!(Arc::ptr_eq(&a1, &a2) && a1.alpn_protocols == vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  for bad in [HttpConfig::default().tls(HttpTlsConfig::new().with_custom_ca_pem("bad")), HttpConfig::default().tls(HttpTlsConfig::new().with_custom_ca_der(vec![0xFF, 0x00]))] {
    let (e1, e2) = (validate_http_config(&bad).unwrap_err(), validate_http_config(&bad).unwrap_err());
    assert_eq!((e1.path.as_str(), e2.path.as_str(), e1.message), ("tls", "tls", e2.message));
  }

  // mTLS invalid credentials rejected everywhere
  let pkcs8_der = pem_key(TEST_CLIENT_KEY_PEM).secret_der().to_vec();
  let cert_d = cert_der(TEST_CLIENT_CERT_PEM);
  for (label, id) in [
    ("empty-pem-cert", ClientIdentity::from_pem(Vec::<u8>::new(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("empty-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), Vec::<u8>::new())),
    ("invalid-pem-cert", ClientIdentity::from_pem(b"not-a-cert".to_vec(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("invalid-pem-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), b"not-a-key".to_vec())),
    ("empty-pem-bundle", ClientIdentity::from_pem_bundle(vec![])),
    ("pem-bundle-missing-key", ClientIdentity::from_pem_bundle(TEST_CLIENT_CERT_PEM.as_bytes())),
    ("pem-bundle-missing-cert", ClientIdentity::from_pem_bundle(TEST_CLIENT_KEY_PEM.as_bytes())),
    ("empty-der-chain", ClientIdentity::from_der(vec![], pkcs8_der.clone())),
    ("empty-der-cert-entry", ClientIdentity::from_der(vec![vec![]], pkcs8_der.clone())),
    ("empty-der-key", ClientIdentity::from_der(vec![cert_d.clone()], vec![])),
    ("invalid-der-cert", ClientIdentity::from_der(vec![vec![0xFF, 0x00]], pkcs8_der.clone())),
    ("invalid-der-key", ClientIdentity::from_der(vec![cert_d.clone()], vec![0xFF, 0x00, 0x01])),
    ("mismatched-cert-and-key", ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes())),
  ] {
    let tls_cfg = test_tls_config().with_client_identity(id);
    let http_cfg = HttpConfig::default().tls(tls_cfg.clone());
    let ve = validate_http_config(&http_cfg).expect_err(label);
    if label.starts_with("empty-") {
      assert_eq!(ve.path, "tls.clientIdentity");
    }
    assert_eq!(build_rustls_client_config(&tls_cfg, vec![b"http/1.1".to_vec()]).unwrap_err().code(), Some(HttpErrorCode::ConfigError));
    assert_err_code(&NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls_cfg)).err().unwrap(), HttpErrorCode::ConfigError);
    assert!(!Http::register(&Context::new(), http_cfg).err().unwrap().to_string().is_empty());
  }

  // mTLS Debug redacts private keys & postcard roundtrips
  let key_marker = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo";
  let der_prefix = format!("{}, {}, {}, {}", pkcs8_der[0], pkcs8_der[1], pkcs8_der[2], pkcs8_der[3]);
  for cfg in [
    HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()),
    HttpTlsConfig::new().with_client_identity_pem_bundle([TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()].concat()),
    HttpTlsConfig::new().with_client_identity_der(vec![cert_d], pkcs8_der),
  ] {
    for dbg in [format!("{cfg:?}"), format!("{:?}", HttpConfig::default().tls(cfg.clone()))] {
      assert!(dbg.contains("[REDACTED]") && !dbg.contains(key_marker) && !dbg.contains("BEGIN PRIVATE KEY") && !dbg.contains(&der_prefix));
    }
    assert_eq!(from_postcard_bytes::<HttpTlsConfig>(&to_postcard_bytes(&cfg).unwrap()).unwrap(), cfg);
  }
}

#[cfg(feature = "tls")]
#[test]
fn cached_tls_config_contention_and_lru_eviction() {
  let _guard = tls_cache_exclusive_guard();
  let distinct = |cap: usize| HttpTlsConfig::new().with_session_cache_capacity(cap);
  let contended = |n: usize, cfg: &HttpTlsConfig| {
    let b = Arc::new(Barrier::new(n));
    thread::scope(|s| {
      (0..n)
        .map(|_| {
          let (c, b) = (cfg.clone(), Arc::clone(&b));
          s.spawn(move || {
            b.wait();
            cached_http_rustls_client_config(&c).unwrap()
          })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect::<Vec<_>>()
    })
  };
  let cold_cfg = distinct(100_001);
  let b0 = validated_tls_cache_builds();
  let cold = contended(16, &cold_cfg);
  assert!(cold[1..].iter().all(|a| Arc::ptr_eq(&cold[0], a)) && validated_tls_cache_builds() > b0);
  let (bw, hw) = (validated_tls_cache_builds(), validated_tls_cache_hits());
  let warm = contended(16, &cold_cfg);
  assert!(validated_tls_cache_builds() == bw && validated_tls_cache_hits() >= hw + 16 && warm.iter().all(|a| Arc::ptr_eq(&cold[0], a)));

  // LRU eviction beyond DEFAULT_VALIDATED_TLS_CACHE_CAPACITY (64)
  let cap = DEFAULT_VALIDATED_TLS_CACHE_CAPACITY;
  assert_eq!(cap, 64);
  let base_id = 200_000usize;
  let initial: Vec<_> = (0..cap).map(|i| cached_http_rustls_client_config(&distinct(base_id + i)).unwrap()).collect();
  assert_eq!(validated_tls_cache_len(), cap);
  let (bt, ht) = (validated_tls_cache_builds(), validated_tls_cache_hits());
  assert!(Arc::ptr_eq(&initial[0], &cached_http_rustls_client_config(&distinct(base_id)).unwrap()));
  assert_eq!((validated_tls_cache_builds(), validated_tls_cache_hits()), (bt, ht + 1));
  let _ov = cached_http_rustls_client_config(&distinct(base_id + cap)).unwrap();
  assert_eq!(validated_tls_cache_len(), cap);
  assert!(Arc::ptr_eq(&initial[0], &cached_http_rustls_client_config(&distinct(base_id)).unwrap()));
  let br1 = validated_tls_cache_builds();
  let rebuilt_1 = cached_http_rustls_client_config(&distinct(base_id + 1)).unwrap();
  assert!(validated_tls_cache_builds() == br1 + 1 && !Arc::ptr_eq(&initial[1], &rebuilt_1) && validated_tls_cache_len() == cap);

  let barrier = Arc::new(Barrier::new(8));
  thread::scope(|s| {
    for t in 0..8 {
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        for k in 0..4 {
          let a = cached_http_rustls_client_config(&distinct(base_id + cap + 100 + t * 4 + k)).unwrap();
          assert!(a.alpn_protocols.len() == 2 && validated_tls_cache_len() <= cap);
        }
      });
    }
  });
  assert_eq!(validated_tls_cache_len(), cap);
}

#[cfg(feature = "tls")]
http_test!(mtls_identities_strict_pq_and_rejection, {
  let spawn_mtls = |pq: bool| async move {
    let authed = Arc::new(AtomicUsize::new(0));
    let asrv = Arc::clone(&authed);
    let srv =
      spawn_tls_raw_server(build_server_config(TEST_CA_CERT_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, true, if pq { ServerKexMode::PqOnly } else { ServerKexMode::Hybrid }), move |stream| {
        if read_sync_http_head(stream, &mut Vec::new()).is_none() {
          return;
        }
        let n = stream.conn.peer_certificates().map_or(0, |c| c.len());
        if n == 0 {
          return;
        }
        asrv.fetch_add(1, Ordering::SeqCst);
        let _ = (stream.write_all(&http_ok_response(format!("mtls-ok:certs={n}").as_bytes(), false)), stream.flush());
      })
      .await;
    (srv, authed)
  };
  let (srv, authed) = spawn_mtls(false).await;
  let (cert_d, pkcs8_d, sec1_d) = (cert_der(TEST_CLIENT_CERT_PEM), pem_key(TEST_CLIENT_KEY_PEM).secret_der().to_vec(), pem_key(TEST_CLIENT_SEC1_KEY_PEM).secret_der().to_vec());
  for (label, tls) in [
    ("separate-pem", test_tls_config().with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes())),
    ("pem-bundle", test_tls_config().with_client_identity_pem_bundle([TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes()].concat())),
    ("der-pkcs8", test_tls_config().with_client_identity_der(vec![cert_d.clone()], pkcs8_d)),
    ("der-sec1", test_tls_config().with_client_identity_der(vec![cert_d], sec1_d)),
  ] {
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(tls));
    let r = http.request(&format!("https://localhost:{}/mtls/{label}", srv.port()), req()).await.unwrap();
    assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "mtls-ok:certs=1"));
    ctx.fiber().dispose().await.unwrap();
  }
  assert_eq!(authed.load(Ordering::SeqCst), 4);

  // Missing & untrusted client identities rejected
  let (srv_rej, authed_rej) = spawn_mtls(false).await;
  for (p, tls) in [("/no-id", test_tls_config()), ("/untrusted", test_tls_config().with_client_identity_pem(TEST_UNTRUSTED_CLIENT_CERT_PEM.as_bytes(), TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes()))] {
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(tls));
    assert_err_code(&http.request(&format!("https://localhost:{}{p}", srv_rej.port()), req().timeout(3_000)).await.unwrap_err(), HttpErrorCode::TlsCertificateError);
    ctx.fiber().dispose().await.unwrap();
  }
  assert_eq!(authed_rej.load(Ordering::SeqCst), 0);

  // Strict PQ X25519MLKEM768 mTLS
  let (srv_pq, authed_pq) = spawn_mtls(true).await;
  let strict = HttpTlsConfig::new()
    .with_webpki_roots(false)
    .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
    .with_require_pq_kex(true)
    .with_client_identity_pem(TEST_CLIENT_CERT_PEM.as_bytes(), TEST_CLIENT_KEY_PEM.as_bytes());
  let (proto, kex, _) = probe_tls_handshake(srv_pq.port(), build_rustls_client_config(&strict, vec![b"http/1.1".to_vec()]).unwrap()).await;
  assert_eq!((proto, kex), (Some(ProtocolVersion::TLSv1_3), Some(NamedGroup::X25519MLKEM768)));
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(strict));
  let r = http.request(&format!("https://localhost:{}/pq-mtls", srv_pq.port()), req()).await.unwrap();
  assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "mtls-ok:certs=1"));
  ctx.fiber().dispose().await.unwrap();
  assert!(authed_pq.load(Ordering::SeqCst) >= 1);
});

#[cfg(feature = "tls")]
http_test!(tls_propagation_overrides_pool_isolation_redirects_and_invalid_fail_closed, {
  // 1. Extended client custom CA + mTLS succeeds while root fails; thread count stays bounded
  let (srv, conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let (ctx, transport, root) = register_with_workers(2);
  assert_eq!(transport.thread_count(), 0);
  assert_err_code(&root.request(&format!("https://localhost:{}/root", srv.port()), req().timeout(3_000)).await.unwrap_err(), HttpErrorCode::TlsCertificateError);
  assert_eq!(transport.thread_count(), 2);
  let ext = root.extend(HttpConfig::default().tls(mtls_config_a()));
  assert!(ext.request(&format!("https://localhost:{}/extended", srv.port()), req()).await.unwrap().text().await.unwrap().contains("client=client-a:path=/extended"));
  assert_eq!(transport.thread_count(), 2);

  // 2. Redirects & retries preserve resolved TLS override
  let ext_rr = root.extend(HttpConfig { tls: Some(mtls_config_a()), redirect: Some(RedirectMode::Follow), retry: Some(RetryConfig::new().max_retries(2).delay(10)), ..HttpConfig::default() });
  assert!(ext_rr.request(&format!("https://localhost:{}/redirect", srv.port()), req()).await.unwrap().text().await.unwrap().contains("client=client-a:path=/final"));
  assert!(ext_rr.request(&format!("https://localhost:{}/flaky", srv.port()), req()).await.unwrap().text().await.unwrap().contains("client=client-a:path=/flaky"));

  // 3. Invalid TLS overrides fail closed
  for bad in [
    HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec()),
    HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), b"not-a-private-key".to_vec()),
    HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![cert_der(TEST_CLIENT_A_CERT_PEM)], vec![0xFF, 0x00, 0x01])),
    HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes()),
  ] {
    expect_err_code(root.extend(HttpConfig::default().tls(bad)).request("https://127.0.0.1:1/never-dialed", req()).await, HttpErrorCode::ConfigError);
  }
  ctx.fiber().dispose().await.unwrap();
  drop(conns);

  // 4. Context intercept & per-request PQ override
  let ((pq_srv, _), (cl_srv, _)) = (spawn_tls_server(false, ServerKexMode::PqOnly).await, spawn_tls_server(false, ServerKexMode::ClassicalOnly).await);
  let root_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(false);
  let strict_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(PROP_CA_CERT_PEM.as_bytes()).with_require_pq_kex(true);
  let (ctx2, root2) = http_client(HttpConfig::default().tls(root_tls));
  assert_eq!(root2.request(&format!("https://localhost:{}/base", cl_srv.port()), req()).await.unwrap().status, 200);
  let child_ctx = ctx2.extend().intercept::<Http>(HttpConfig::default().tls(strict_tls.clone()));
  let ih = root2.for_context(&child_ctx);
  assert_eq!(ih.request(&format!("https://localhost:{}/ipq", pq_srv.port()), req()).await.unwrap().status, 200);
  assert_err_code(&ih.request(&format!("https://localhost:{}/icl", cl_srv.port()), req().timeout(3_000)).await.unwrap_err(), HttpErrorCode::TlsProtocolError);
  assert_eq!(root2.request(&format!("https://localhost:{}/ppq", pq_srv.port()), req_with_config(HttpConfig::default().tls(strict_tls.clone()))).await.unwrap().status, 200);
  assert_err_code(
    &root2.request(&format!("https://localhost:{}/pcl", cl_srv.port()), req_with_config(HttpConfig::default().tls(strict_tls)).timeout(3_000)).await.unwrap_err(),
    HttpErrorCode::TlsProtocolError,
  );
  ctx2.fiber().dispose().await.unwrap();

  // 5. Distinct mTLS identities never share pooled keep-alive connections
  let (psrv, pconns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let (addr, url) = (psrv.addr(), format!("https://localhost:{}/pool", psrv.port()));
  let (ctx3, _, root3) = register_with_workers(1);
  let (ca, cb) = (root3.extend(HttpConfig::default().tls(mtls_config_a())), root3.extend(HttpConfig::default().tls(mtls_config_b())));
  let (a1, b1, a2, b2) = (req_text(&ca, &url, req()).await, req_text(&cb, &url, req()).await, req_text(&ca, &url, req()).await, req_text(&cb, &url, req()).await);
  assert!(a1.contains("client=client-a") && b1.contains("client=client-b") && a1 == a2 && b1 == b2 && a1.split(':').next() != b1.split(':').next() && pconns.load(Ordering::SeqCst) == 2);
  let to_cfg = HttpConfig { connect_timeout: Some(3_000), ..HttpConfig::default() };
  let (ato, bto) = (req_text(&ca, &url, req_with_config(to_cfg.clone())).await, req_text(&cb, &url, req_with_config(to_cfg)).await);
  assert!(ato.contains("client=client-a") && bto.contains("client=client-b") && ato.split(':').next() != bto.split(':').next());
  let (apin, bpin) = (req_text(&ca, &url, req().pinned_addrs(vec![addr])).await, req_text(&cb, &url, req().pinned_addrs(vec![addr])).await);
  assert!(apin.contains("client=client-a") && bpin.contains("client=client-b") && apin.split(':').next() != bpin.split(':').next());
  ctx3.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_config_and_shared_validated_caches_hit_across_overrides_and_validation() {
  let _tls_guard = tls_cache_write_guard().await;
  let (srv, _) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = srv.port();
  let (ctx, transport, root) = register_with_workers(2);
  let b0 = transport.tls_cache_builds();
  assert_err_code(
    &root.request(&format!("https://localhost:{port}/root-match"), req_with_config(HttpConfig::default().tls(HttpTlsConfig::default())).timeout(2_000)).await.unwrap_err(),
    HttpErrorCode::TlsCertificateError,
  );
  assert_eq!(transport.tls_cache_builds(), b0);

  let (ua, ub) = (mtls_config_a().with_session_cache_capacity(911), mtls_config_b().with_session_cache_capacity(912));
  let (ba, ha) = (transport.tls_cache_builds(), transport.tls_cache_hits());
  let ca = root.extend(HttpConfig::default().tls(ua.clone()));
  for i in 0..4 {
    assert_eq!(ca.request(&format!("https://localhost:{port}/a-{i}"), req()).await.unwrap().status, 200);
  }
  for i in 0..3 {
    assert_eq!(root.request(&format!("https://localhost:{port}/oa-{i}"), req_with_config(HttpConfig::default().tls(ua.clone()))).await.unwrap().status, 200);
  }
  assert!(transport.tls_cache_len() >= 1 && transport.tls_cache_builds() > ba && transport.tls_cache_hits() >= ha + 3);

  let (bb, hb) = (transport.tls_cache_builds(), transport.tls_cache_hits());
  let cb = root.extend(HttpConfig::default().tls(ub.clone()));
  for i in 0..2 {
    assert_eq!(cb.request(&format!("https://localhost:{port}/b-{i}"), req()).await.unwrap().status, 200);
  }
  assert_eq!(root.request(&format!("https://localhost:{port}/ob"), req_with_config(HttpConfig::default().tls(ub))).await.unwrap().status, 200);
  assert!(transport.tls_cache_len() >= 2 && transport.tls_cache_builds() > bb && transport.tls_cache_hits() > hb);

  // Shared validated TLS cache builds once across validation + requests
  let url = format!("https://localhost:{port}/shared");
  let mk_u = || mtls_config_a().with_session_cache_capacity(777);
  let t_init = mk_u();
  let vb0 = validated_tls_cache_builds();
  validate_http_config(&HttpConfig::default().tls(t_init.clone())).unwrap();
  let cached1 = cached_http_rustls_client_config(&t_init).unwrap();
  let th0 = transport.tls_cache_hits();
  let c_shared = root.extend(HttpConfig::default().tls(t_init.clone()));
  for _ in 0..3 {
    assert_eq!(c_shared.request(&url, req()).await.unwrap().status, 200);
  }
  let fresh = mk_u();
  assert!(fresh.digest() == t_init.digest() && Arc::ptr_eq(&cached1, &cached_http_rustls_client_config(&fresh).unwrap()));
  assert_eq!(root.request(&url, req_with_config(HttpConfig::default().tls(fresh))).await.unwrap().status, 200);
  assert!(validated_tls_cache_builds() == vb0 + 1 && transport.tls_cache_len() >= 1 && transport.tls_cache_hits() >= th0 + 3);
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
struct H2ServerState {
  barrier: Arc<tokio::sync::Barrier>,
  in_flight: AtomicUsize,
  peak: AtomicUsize,
  slow_started: Arc<Notify>,
  slow_release: Arc<Notify>,
  slow_released: AtomicBool,
}

#[cfg(feature = "tls")]
struct TestH2Server {
  port: u16,
  state: Arc<H2ServerState>,
  server: ntex::server::Server,
  system: ntex::rt::System,
  thread: Option<JoinHandle<()>>,
}

#[cfg(feature = "tls")]
impl TestH2Server {
  fn spawn(alpn: Vec<Vec<u8>>, barrier_size: usize) -> Self {
    let listener = bind_std_loopback();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(H2ServerState {
      barrier: Arc::new(tokio::sync::Barrier::new(barrier_size)),
      in_flight: AtomicUsize::new(0),
      peak: AtomicUsize::new(0),
      slow_started: Arc::new(Notify::new()),
      slow_release: Arc::new(Notify::new()),
      slow_released: AtomicBool::new(false),
    });
    let provider = pq_crypto_provider(false);
    let identity = Identity::from_pem_with_provider(TEST_SERVER_CERT_PEM.as_bytes(), TEST_SERVER_KEY_PEM.as_bytes(), Arc::clone(&provider)).unwrap();
    let tls_cfg = TlsServerConfig::new(identity).rustls_provider(provider).alpn(alpn);
    let (tx, rx) = std::sync::mpsc::channel();
    let st_srv = Arc::clone(&state);
    let thread = thread::Builder::new()
      .name("cordis-h2-test-server".into())
      .spawn(move || {
        ntex::rt::System::new("cordis-h2-test-server", ntex::rt::DefaultRuntime).block_on(async move {
          let scfg = SharedCfg::new("cordis-h2-test-server").add(HttpServiceConfig::new());
          let srv = web::HttpServer::new(async move |_| {
            let st = Arc::clone(&st_srv);
            App::new().default_service(web::to(move |req: HttpRequest, body: NtexBytes| {
              let st = Arc::clone(&st);
              async move {
                let proto = match req.version() {
                  Version::HTTP_2 => "HTTP/2.0",
                  Version::HTTP_11 => "HTTP/1.1",
                  Version::HTTP_10 => "HTTP/1.0",
                  _ => "OTHER",
                };
                match req.path() {
                  "/version" => NtexHttpResponse::Ok().header("x-proto", proto).body(proto),
                  "/echo" => NtexHttpResponse::Ok().header("x-proto", proto).body(format!(
                    "proto={proto};hdr={};body={}",
                    req.headers().get("x-client-header").and_then(|v| v.to_str().ok()).unwrap_or(""),
                    String::from_utf8_lossy(&body)
                  )),
                  "/barrier" => {
                    let cur = st.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    st.peak.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::timeout(Duration::from_secs(10), st.barrier.wait()).await.unwrap();
                    let peak = st.peak.load(Ordering::SeqCst);
                    st.in_flight.fetch_sub(1, Ordering::SeqCst);
                    NtexHttpResponse::Ok().header("x-proto", proto).body(format!("proto={proto};query={};peak={peak}", req.query_string()))
                  }
                  "/slow" => {
                    let mut rel = std::pin::pin!(st.slow_release.notified());
                    rel.as_mut().enable();
                    st.slow_started.notify_one();
                    if !st.slow_released.load(Ordering::Acquire) {
                      tokio::time::timeout(Duration::from_secs(10), rel).await.unwrap();
                    }
                    NtexHttpResponse::Ok().header("x-proto", proto).body("slow-done")
                  }
                  "/status/404" => NtexHttpResponse::builder(StatusCode::NOT_FOUND).header("x-proto", proto).body("missing"),
                  "/status/500" => NtexHttpResponse::builder(StatusCode::INTERNAL_SERVER_ERROR).header("x-proto", proto).body("boom"),
                  _ => NtexHttpResponse::NotFound().header("x-proto", proto).body("unknown"),
                }
              }
            }))
          })
          .workers(1)
          .disable_signals()
          .listen_tls(listener, &tls_cfg, Rustls, scfg)
          .unwrap()
          .run();
          let _ = tx.send((srv.clone(), ntex::rt::System::current()));
          let _ = srv.await;
        });
      })
      .unwrap();
    let (server, system) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    Self { port, state, server, system, thread: Some(thread) }
  }
  async fn shutdown(mut self) {
    self.state.slow_released.store(true, Ordering::Release);
    self.state.slow_release.notify_waiters();
    let _ = self.server.stop(false).await;
    self.system.stop();
    if let Some(t) = self.thread.take() {
      let _ = tokio::task::spawn_blocking(move || {
        let _ = t.join();
      })
      .await;
    }
  }
}

#[cfg(feature = "tls")]
impl Drop for TestH2Server {
  fn drop(&mut self) {
    self.state.slow_released.store(true, Ordering::Release);
    self.state.slow_release.notify_waiters();
    drop(self.server.stop(false));
    self.system.stop();
    if let Some(t) = self.thread.take() {
      let _ = t.join();
    }
  }
}

#[cfg(feature = "tls")]
http_test!(h2_alpn_multiplexing_errors_cancellation_timeout_and_h1_fallback, {
  let make_h2 = |tls: HttpTlsConfig| http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(16).tls(tls));
  let check_ver_echo = |http: Http, port: u16, proto: &'static str, hdr: &'static str, body: &'static str| async move {
    let g = http.get(format!("https://127.0.0.1:{port}/version")).send().await.unwrap();
    assert_eq!((g.status, g.headers.get("x-proto"), g.text().await.unwrap().as_str()), (200, Some(proto), proto));
    let p = http.post(format!("https://127.0.0.1:{port}/echo")).header("x-client-header", hdr).body(body).send().await.unwrap();
    assert_eq!((p.status, p.headers.get("x-proto"), p.text().await.unwrap()), (200, Some(proto), format!("proto={proto};hdr={hdr};body={body}")));
  };

  // 1. H2 ALPN negotiation + roundtrip + error/cancel/timeout
  let srv = TestH2Server::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
  let tls = test_tls_config();
  let (_, _, alpn) = probe_tls_handshake(srv.port, build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap()).await;
  assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
  let (ctx, http) = make_h2(tls);
  check_ver_echo(http.clone(), srv.port, "HTTP/2.0", "cordis-h2", "hello-http2-payload").await;
  for (p, st) in [("/status/404", 404), ("/status/500", 500)] {
    assert_status_err(&http.get(format!("https://127.0.0.1:{}{p}", srv.port)).send().await.unwrap().error_for_status().unwrap_err(), st);
  }
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  let started = Arc::clone(&srv.state.slow_started);
  let at = tokio::spawn(async move {
    timed(started.notified(), "h2 slow").await;
    ctrl.abort_with_reason("cancel-h2-stream");
  });
  assert_err_code_msg(&http.get(format!("https://127.0.0.1:{}/slow", srv.port)).signal(sig).send().await.unwrap_err(), HttpErrorCode::Aborted, "cancel-h2-stream");
  at.await.unwrap();
  assert_eq!(get_text(&http, &format!("https://127.0.0.1:{}/version", srv.port)).await, "HTTP/2.0");
  assert_err_code(&http.get(format!("https://127.0.0.1:{}/slow", srv.port)).timeout(150).send().await.unwrap_err(), HttpErrorCode::Timeout);
  ctx.fiber().dispose().await.unwrap();
  srv.shutdown().await;

  // 2. H2 multiplexed concurrency over single worker
  let srv_m = TestH2Server::spawn(vec![b"h2".to_vec()], 4);
  let (ctx_m, http_m) = make_h2(test_tls_config());
  let futs = (0..4).map(|i| {
    let h = http_m.clone();
    let u = format!("https://127.0.0.1:{}/barrier?id={i}", srv_m.port);
    async move {
      let r = h.get(u).timeout(5_000).send().await.unwrap();
      assert_eq!((r.status, r.headers.get("x-proto")), (200, Some("HTTP/2.0")));
      (i, r.text().await.unwrap())
    }
  });
  for (i, txt) in futures_util::future::join_all(futs).await {
    assert!(txt.starts_with(&format!("proto=HTTP/2.0;query=id={i};")));
  }
  assert!(srv_m.state.peak.load(Ordering::SeqCst) >= 4);
  ctx_m.fiber().dispose().await.unwrap();
  srv_m.shutdown().await;

  // 3. Fallback to HTTP/1.1 when server only offers http/1.1
  let srv_h1 = TestH2Server::spawn(vec![b"http/1.1".to_vec()], 1);
  let (ctx_h1, http_h1) = make_h2(test_tls_config());
  check_ver_echo(http_h1, srv_h1.port, "HTTP/1.1", "fallback-h1", "fallback-body").await;
  ctx_h1.fiber().dispose().await.unwrap();
  srv_h1.shutdown().await;
});

http_test!(pooling_pinned_ips_worker_eviction_connect_timeout_reuse_and_shared_budget, {
  // 1. Distinct pinned IPs never share sockets
  let spawn_ip = |ip: &'static str, body: &'static [u8]| async move {
    let reqs = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&reqs);
    let srv = RouteServer::new()
      .fallback(move |_| {
        rc.fetch_add(1, Ordering::SeqCst);
        RouteAction::ok(body)
      })
      .spawn_at(ip)
      .await
      .unwrap();
    (srv, reqs)
  };
  let ((srv_a, reqs_a), (srv_b, reqs_b)) = (spawn_ip("127.0.0.1:0", b"ip-a").await, spawn_ip("127.0.0.2:0", b"ip-b").await);
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&format!("http://pinned-ip.cordis.invalid:{}/probe", srv_a.port())).unwrap();
  for (addr, exp) in [(srv_a.addr(), "ip-a"), (srv_b.addr(), "ip-b"), (srv_a.addr(), "ip-a"), (srv_b.addr(), "ip-b")] {
    assert_eq!(fetch_text(&transport, url.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), pinned_addrs: Some(vec![addr]), ..FetchInit::default() }).await, exp);
  }
  assert_eq!((srv_a.accepted_conns(), reqs_a.load(Ordering::SeqCst), srv_b.accepted_conns(), reqs_b.load(Ordering::SeqCst)), (1, 2, 1, 2));

  // 2. Repeated requests with matching connect_timeout reuse 1 keep-alive connection; distinct connect_timeouts partition pools
  let ka_srv = spawn_keep_alive_server("ka-timeout-ok").await;
  let ka_url = Url::parse(&ka_srv.url_for("/reuse")).unwrap();
  for _ in 0..128u64 {
    assert_eq!(
      fetch_text(&transport, ka_url.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), connect_timeout: Some(1_000), headers_timeout: Some(5_000), ..FetchInit::default() }).await,
      "ka-timeout-ok"
    );
  }
  assert_eq!((ka_srv.total_reqs.load(Ordering::SeqCst), ka_srv.accepted_conns()), (128, 1));

  // 3. Shared headers_timeout bounds multi-addr & stale disconnect retry
  let req_idx = Arc::new(AtomicUsize::new(0));
  let idx = Arc::clone(&req_idx);
  let srv_stale = RouteServer::new()
    .fallback(move |r| {
      idx.store(r.hit + 1, Ordering::SeqCst);
      match r.hit {
        0 => RouteAction::ok(b"warm"),
        1 => RouteAction::close(),
        _ => RouteAction::stall(b"", None),
      }
    })
    .spawn()
    .await;
  let srv_stall = spawn_stalling_server(vec![], None).await;
  let surl = Url::parse(&srv_stale.url_for("/budget")).unwrap();
  assert_eq!(
    fetch_text(&transport, surl.clone(), FetchInit { method: "GET".into(), keep_alive: Some(true), connect_timeout: Some(150), pinned_addrs: Some(vec![srv_stale.addr()]), ..FetchInit::default() })
      .await,
    "warm"
  );
  let err = timed(
    transport.fetch(
      surl,
      FetchInit {
        method: "GET".into(),
        keep_alive: Some(true),
        headers_timeout: Some(150),
        connect_timeout: Some(150),
        pinned_addrs: Some(vec![srv_stale.addr(), srv_stall.addr()]),
        ..FetchInit::default()
      },
    ),
    "shared budget",
  )
  .await
  .unwrap_err();
  assert_timeout(&err, 150);
  assert_eq!((req_idx.load(Ordering::SeqCst), srv_stale.accepted_conns(), srv_stall.accepted_conns()), (3, 2, 0));
  transport.close();

  // 4. External ntex worker lifecycle stays isolated and closes cleanly
  let p_srv = RouteServer::new().fallback(|_| RouteAction::ok(b"ok")).spawn().await;
  let p_url = Url::parse(&p_srv.url_for("/pool")).unwrap();
  tokio::task::spawn_blocking(move || {
    ntex::rt::System::new("ext-worker-evict", ntex::rt::DefaultRuntime).block_on(async move {
      let t1 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
      assert_eq!(t1.fetch(p_url.clone(), FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap().text().await.unwrap(), "ok");
      t1.close();
      assert!(t1.is_closed());
      let t2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
      assert_eq!(t2.fetch(p_url, FetchInit { method: "GET".into(), ..FetchInit::default() }).await.unwrap().text().await.unwrap(), "ok");
      drop(t2);
    });
  })
  .await
  .unwrap();
});

http_test!(dynamic_connect_timeout_and_concurrent_deadline_isolation, {
  let (slow_rx, slow_rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (sr, sl) = (Arc::clone(&slow_rx), Arc::clone(&slow_rel));
  let server = RouteServer::new()
    .route("/warm", |_| RouteAction::ok(b"warm"))
    .route("/slow", move |_| RouteAction::gated(b"", Some(Arc::clone(&sr)), Some(Arc::clone(&sl)), http_ok_response(b"slow-ok", true), true))
    .route("/stall", |_| RouteAction::stall(b"", None))
    .spawn()
    .await;
  let (ctx, http) = single_worker_http(HttpConfig::default());
  assert_eq!(http.get(server.url_for("/warm")).connect_timeout(500).headers_timeout(5_000).send().await.unwrap().text().await.unwrap(), "warm");
  assert_eq!(server.accepted_conns(), 1);
  let sf = http.get(server.url_for("/slow")).connect_timeout(40).headers_timeout(5_000).send();
  drive_until!(sf, slow_rx, "/slow");
  let canary = tokio::select! {
    res = &mut sf => panic!("aborted warm slow: {res:?}"),
    res = timed(http.get(server.url_for("/stall")).connect_timeout(1_000).headers_timeout(80).send(), "canary") => res.unwrap_err(),
  };
  assert_timeout(&canary, 80);
  slow_rel.notify_one();
  assert_eq!(sf.await.unwrap().text().await.unwrap(), "slow-ok");

  #[cfg(feature = "tls")]
  {
    let stalled_tls = spawn_accept_stall_server().await;
    let https_url = format!("https://127.0.0.1:{}/stall-tls", stalled_tls.port());
    let ctrl = AbortController::new();
    let af = http.request(&https_url, req().connect_timeout(30).headers_timeout(5_000).signal(ctrl.signal()));
    ctrl.abort_with_reason("cancel-before-connect-timeout");
    assert_err_code(&af.await.unwrap_err(), HttpErrorCode::Aborted);
    for ms in [60u64, 110u64] {
      assert_timeout(&timed(http.request(&https_url, req().connect_timeout(ms).headers_timeout(5_000)), "cold connect_timeout").await.unwrap_err(), ms);
    }

    // Concurrent stalled connect deadlines do not serialize or steal
    let (a_acc, c_acc) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (st_a, st_b, st_c, fast_srv) = (
      spawn_accept_stall_notify_server(Some(Arc::clone(&a_acc))).await,
      spawn_accept_stall_server().await,
      spawn_accept_stall_notify_server(Some(Arc::clone(&c_acc))).await,
      spawn_keep_alive_server("fast-ok").await,
    );
    let long_ctrl = AbortController::new();
    let long_url = format!("https://127.0.0.1:{}/long", st_a.port());
    let long_fut = http.request(&long_url, req().connect_timeout(5_000).headers_timeout(10_000).signal(long_ctrl.signal()));
    drive_until!(long_fut, a_acc, "st_a accept");
    let (short_u, q1_u, q2_u) = (format!("https://127.0.0.1:{}/short", st_b.port()), format!("https://127.0.0.1:{}/q1", st_b.port()), format!("https://127.0.0.1:{}/q2", st_b.port()));
    let (fast_res, short_res) = tokio::join!(
      timed(http.get(fast_srv.url_for("/fast")).connect_timeout(1_000).headers_timeout(5_000).send(), "fast"),
      timed(http.request(&short_u, req().connect_timeout(60).headers_timeout(5_000)), "short"),
    );
    assert_eq!(fast_res.unwrap().text().await.unwrap(), "fast-ok");
    assert_timeout(&short_res.unwrap_err(), 60);
    let (q1, q2) =
      tokio::join!(timed(http.request(&q1_u, req().connect_timeout(200).headers_timeout(5_000)), "q1"), timed(http.request(&q2_u, req().connect_timeout(60).headers_timeout(5_000)), "q2"),);
    assert_timeout(&q1.unwrap_err(), 200);
    assert_timeout(&q2.unwrap_err(), 60);
    long_ctrl.abort_with_reason("cancel-long-stall");
    assert_err_code(&timed(long_fut, "long abort").await.unwrap_err(), HttpErrorCode::Aborted);

    let c_ctrl = AbortController::new();
    let c_url = format!("https://127.0.0.1:{}/cleanup", st_c.port());
    let cf = http.request(&c_url, req().connect_timeout(5_000).headers_timeout(10_000).signal(c_ctrl.signal()));
    drive_until!(cf, c_acc, "st_c accept");
    assert_eq!(st_c.accepted_conns(), 1);
    c_ctrl.abort_with_reason("cancel-cleanup-probe");
    assert_err_code(&timed(cf, "cleanup abort").await.unwrap_err(), HttpErrorCode::Aborted);
    assert_timeout(&timed(http.request(&c_url, req().connect_timeout(50).headers_timeout(5_000)), "post-cancel").await.unwrap_err(), 50);
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(same_uri_and_mixed_timeout_warm_cold_connect_deadlines_do_not_steal, {
  // 1. Warm keep-alive (no connect_timeout and long connect_timeout) vs concurrent short cold connect_timeout
  for (warm_to, reuse_same_uri) in [(None, false), (Some(5_000u64), true)] {
    let warm_rx = Arc::new(Notify::new());
    let wr_s = Arc::clone(&warm_rx);
    let (rel_tx, rel_rx) = oneshot::channel::<()>();
    let rel_rx = Arc::new(std::sync::Mutex::new(Some(rel_rx)));
    let seq = Arc::new(AtomicUsize::new(0));
    let tls_cfg = build_default_tls_server_config();
    let srv = spawn_raw_server(move |tcp| {
      let idx = seq.fetch_add(1, Ordering::SeqCst);
      let (cfg, rx_n, rel) = (Arc::clone(&tls_cfg), Arc::clone(&wr_s), Arc::clone(&rel_rx));
      async move {
        if idx == 1 {
          let _hold = tcp;
          std::future::pending::<()>().await;
          return;
        }
        serve_tls_tcp(tcp, cfg, move |stream, _| {
          let (mut buf, mut n) = (Vec::new(), 0usize);
          while let Some((req_line, _)) = read_sync_http_head(stream, &mut buf) {
            let body: &[u8] = if req_line.contains("/slow") || (reuse_same_uri && n == 1) {
              rx_n.notify_one();
              if let Some(rx) = rel.lock().unwrap().take() {
                let _ = rx.blocking_recv();
              }
              b"slow-warm-ok"
            } else {
              b"warm-ok"
            };
            n += 1;
            if stream.write_all(&http_ok_response(body, true)).is_err() || stream.flush().is_err() {
              return;
            }
          }
        })
        .await;
      }
    })
    .await;
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(test_tls_config()));
    let base = format!("https://localhost:{}", srv.port());
    let (warm_url, cold_url) = if reuse_same_uri { (format!("{base}/shared"), format!("{base}/shared")) } else { (format!("{base}/slow-warm"), format!("{base}/cold")) };
    let prime_url = if reuse_same_uri { warm_url.clone() } else { format!("{base}/warm") };
    let mut prime_req = http.get(&prime_url).headers_timeout(10_000);
    if let Some(ms) = warm_to {
      prime_req = prime_req.connect_timeout(ms);
    }
    assert_eq!(prime_req.send().await.unwrap().text().await.unwrap(), "warm-ok");
    let mut wb = http.get(&warm_url).headers_timeout(10_000);
    if let Some(ms) = warm_to {
      wb = wb.connect_timeout(ms);
    }
    let wf = wb.send();
    drive_until!(wf, warm_rx, "warm reach");
    assert_timeout(&timed(http.get(&cold_url).connect_timeout(60).headers_timeout(5_000).send(), "cold timeout").await.unwrap_err(), 60);
    let _ = rel_tx.send(());
    assert_eq!(timed(wf, "warm finish").await.unwrap().text().await.unwrap(), "slow-warm-ok");
    assert_eq!(srv.accepted_conns(), 2);
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Concurrent no-timeout handshake & short connect_timeout on same URI
  let ready = Arc::new(Notify::new());
  let ready_s = Arc::clone(&ready);
  let (rel_tx, rel_rx) = oneshot::channel::<()>();
  let rel_rx = Arc::new(std::sync::Mutex::new(Some(rel_rx)));
  let seq = Arc::new(AtomicUsize::new(0));
  let tls_cfg = build_default_tls_server_config();
  let srv = spawn_raw_server(move |tcp| {
    let idx = seq.fetch_add(1, Ordering::SeqCst);
    let (cfg, rdy, rel) = (Arc::clone(&tls_cfg), Arc::clone(&ready_s), Arc::clone(&rel_rx));
    async move {
      if idx == 0 {
        rdy.notify_one();
        let rx = rel.lock().unwrap().take();
        if let Some(rx) = rx {
          timed(rx, "release tls").await.unwrap();
        }
        serve_tls_tcp(tcp, cfg, |s, _| {
          if read_sync_http_head(s, &mut Vec::new()).is_some() {
            let _ = (s.write_all(&http_ok_response(b"no-timeout-ok", true)), s.flush());
          }
        })
        .await;
      } else {
        let _hold = tcp;
        std::future::pending::<()>().await;
      }
    }
  })
  .await;
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(test_tls_config()));
  let url = format!("https://localhost:{}/mixed", srv.port());
  let nf = http.get(&url).send();
  drive_until!(nf, ready, "no-to ready");
  assert_timeout(&timed(http.get(&url).connect_timeout(60).send(), "short to").await.unwrap_err(), 60);
  let _ = rel_tx.send(());
  assert_eq!((timed(nf, "no-to finish").await.unwrap().text().await.unwrap().as_str(), srv.accepted_conns()), ("no-timeout-ok", 2));
  ctx.fiber().dispose().await.unwrap();
});

http_test!(expired_authority_pin_refresh_and_hot_eviction_at_cap, {
  let (srv_a, srv_b) = (spawn_keep_alive_server("from-a").await, spawn_keep_alive_server("from-b").await);
  let stalling = spawn_stalling_server(vec![], None).await;
  let (ctx_c, http_c) = single_worker_http(HttpConfig::default());
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(1).pin_ttl(Duration::from_secs(1)));
  let (rot, anc) = ("http://rotate-pin.cordis.test:8080/probe", "http://anchor-pin.cordis.test:8080/probe");
  let pin_get = |h: &Http, u: &str, a: SocketAddr| {
    let h = h.clone();
    let u = u.to_owned();
    async move { h.get(u).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![a]).send().await.unwrap().text().await.unwrap() }
  };

  assert_eq!((pin_get(&http, rot, srv_a.addr()).await.as_str(), pin_get(&http, anc, srv_a.addr()).await.as_str()), ("from-a", "from-a"));
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 0));
  assert_eq!(pin_get(&http, rot, srv_b.addr()).await, "from-b");
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 1));
  assert_eq!((pin_get(&http, anc, srv_a.addr()).await.as_str(), srv_a.accepted_conns()), ("from-a", 3));
  assert_timeout(&timed(http_c.get(stalling.url_for("/wait-ttl")).headers_timeout(1_100).send(), "ttl canary").await.unwrap_err(), 1_100);
  assert_eq!(pin_get(&http, anc, srv_a.addr()).await, "from-a");
  let before = srv_a.accepted_conns();
  assert_eq!((pin_get(&http, rot, srv_b.addr()).await.as_str(), srv_b.accepted_conns()), ("from-b", 2));
  assert_eq!((pin_get(&http, anc, srv_a.addr()).await.as_str(), srv_a.accepted_conns()), ("from-a", before));
  assert_eq!((pin_get(&http, rot, srv_b.addr()).await.as_str(), srv_b.accepted_conns()), ("from-b", 2));
  ctx.fiber().dispose().await.unwrap();

  // Refreshed hot authority at cap (4096) does not block eviction of expired entries
  let closed_port = closed_ephemeral_port();
  let closed_addr = SocketAddr::from(([127, 0, 0, 1], closed_port.port()));
  let (ctx2, http2) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(1).pin_ttl(Duration::from_secs(1)));
  let hot = "http://hot-front.cordis.test:8080/probe";
  assert_eq!(pin_get(&http2, hot, srv_a.addr()).await, "from-a");
  let mut batch = Vec::with_capacity(64);
  for i in 0..4095usize {
    batch.push(http2.get(format!("http://fill-{i}.cordis.test:8080/probe")).block_private_ips(true).allow_loopback(true).pinned_addrs(vec![closed_addr]).send());
    if batch.len() == 64 || i == 4094 {
      for res in futures_util::future::join_all(std::mem::take(&mut batch)).await {
        let err = res.unwrap_err();
        assert_err_code(&err, HttpErrorCode::ConnectionRefused);
        assert!(!err.message().contains(cordis_http::SSRF_BLOCKED_PREFIX));
      }
    }
  }
  assert_timeout(&timed(http_c.get(stalling.url_for("/w1")).headers_timeout(500).send(), "w1").await.unwrap_err(), 500);
  assert_eq!(pin_get(&http2, hot, srv_a.addr()).await, "from-a");
  assert_timeout(&timed(http_c.get(stalling.url_for("/w2")).headers_timeout(650).send(), "w2").await.unwrap_err(), 650);
  assert_eq!(pin_get(&http2, hot, srv_a.addr()).await, "from-a");
  let cb = srv_a.accepted_conns();
  assert_eq!((pin_get(&http2, "http://after-cap.cordis.test:8080/probe", srv_a.addr()).await.as_str(), srv_a.accepted_conns()), ("from-a", cb + 1));
  assert_eq!((pin_get(&http2, hot, srv_a.addr()).await.as_str(), srv_a.accepted_conns()), ("from-a", cb + 1));
  ctx2.fiber().dispose().await.unwrap();
  ctx_c.fiber().dispose().await.unwrap();
});

http_test!(duration_auth_native_body_final_timeout_retry_budget_classifier_and_pool_tuning, {
  // 1. Duration timeout helpers & auth builders
  let retry = RetryConfig::new().delay_duration(Duration::from_millis(25)).max_delay_duration(Duration::from_secs(2));
  assert_eq!((retry.delay, retry.max_delay), (Some(25), Some(2000)));
  let hcfg = HttpConfig::new()
    .timeout_duration(Duration::from_secs(3))
    .connect_timeout_duration(Duration::from_millis(250))
    .headers_timeout_duration(Duration::from_secs(1))
    .body_timeout_duration(Duration::from_secs(2))
    .basic_auth("user", Some("pass"));
  assert_eq!((hcfg.timeout, hcfg.connect_timeout, hcfg.headers_timeout, hcfg.body_timeout), (Some(3000), Some(250), Some(1000), Some(2000)));
  let rcfg = req()
    .timeout_duration(Duration::from_secs(4))
    .connect_timeout_duration(Duration::from_millis(300))
    .headers_timeout_duration(Duration::from_millis(900))
    .body_timeout_duration(Duration::from_secs(5))
    .user_agent("req-cfg-ua")
    .bearer_auth("tok-123");
  assert_eq!((rcfg.config.timeout, rcfg.config.connect_timeout, rcfg.config.headers_timeout, rcfg.config.body_timeout), (Some(4000), Some(300), Some(900), Some(5000)));

  // 2. Native RequestBody constructors
  let raw = ntex::util::Bytes::from_static(b"native-payload");
  let b_from = RequestBody::from(raw.clone());
  assert!(
    matches!(b_from, RequestBody::Bytes { .. })
      && b_from.is_replayable()
      && b_from.as_bytes() == Some(b"native-payload")
      && b_from.content_length() == Some(14)
      && b_from.default_content_type().is_none()
      && format!("{b_from:?}").contains("RequestBody::Bytes(14B")
  );
  assert_eq!(RequestBody::native_bytes_with_content_type(raw.clone(), "application/octet-stream").default_content_type(), Some("application/octet-stream"));
  #[cfg(feature = "json")]
  assert_eq!(RequestBody::json(&serde_json::json!({ "ok": true })).unwrap().default_content_type(), Some("application/json"));
  assert_eq!(RequestBody::postcard(&("cordis", 42u32)).unwrap().default_content_type(), Some("application/x-postcard"));
  assert_eq!(RequestBody::form(&[("k", "v")]).unwrap().as_bytes(), Some(b"k=v".as_slice()));
  assert_eq!(RequestBody::form_pairs([("a", "1"), ("b", "2")]).as_bytes(), Some(b"a=1&b=2".as_slice()));
  let ns = RequestBody::native_stream_with_length(stream::iter([Ok(ntex::util::Bytes::from_static(b"hi"))]), Some("text/plain".into()), Some(2));
  assert!(
    matches!(ns, RequestBody::Stream { .. })
      && !ns.is_replayable()
      && ns.as_bytes().is_none()
      && ns.content_length() == Some(2)
      && ns.default_content_type() == Some("text/plain")
      && format!("{ns:?}").contains("RequestBody::Stream")
  );

  // 3. Echo auth + native body retries & streaming uploads
  let retry_hits = Arc::new(AtomicUsize::new(0));
  let rhs = Arc::clone(&retry_hits);
  let srv = spawn_http_sync(move |req| match req.path.as_str() {
    "/echo-auth" => ok_text(format!("{}|{}", req.header("user-agent").unwrap_or(""), req.header("authorization").unwrap_or("")).into_bytes()),
    "/retry-native" => {
      if rhs.fetch_add(1, Ordering::SeqCst) < 2 {
        (503, vec![], b"try-again".to_vec())
      } else {
        (200, vec![], req.body)
      }
    }
    "/echo" => (200, vec![("X-Seen-CL".into(), req.header("content-length").unwrap_or("").into()), ("X-Seen-CT".into(), req.header("content-type").unwrap_or("").into())], req.body),
    _ => status_resp(404, vec![]),
  })
  .await;
  let (ctx, http) = http_with_base(srv.url());
  assert_eq!(
    http
      .get("/echo-auth")
      .user_agent("builder-ua")
      .basic_auth("alice", Some("secret"))
      .timeout_duration(Duration::from_secs(5))
      .connect_timeout_duration(Duration::from_secs(2))
      .headers_timeout_duration(Duration::from_secs(3))
      .body_timeout_duration(Duration::from_secs(4))
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap(),
    "builder-ua|Basic YWxpY2U6c2VjcmV0"
  );
  let retried = http
    .post("/retry-native")
    .body(RequestBody::native_bytes(raw))
    .retry(RetryConfig::new().max_retries(2).delay(0).max_delay(0).backoff_factor(1.0).jitter(false).methods(["POST"]))
    .send()
    .await
    .unwrap();
  assert_eq!((retried.status, retry_hits.load(Ordering::SeqCst), retried.bytes().await.unwrap().as_ref()), (200, 3, b"native-payload".as_slice()));
  assert!(http.post("/echo").body(RequestBody::native_bytes(ntex::util::Bytes::new())).send().await.unwrap().bytes().await.unwrap().is_empty());
  let r_ch = http
    .post("/echo")
    .body(RequestBody::native_stream(
      stream::iter([Ok(ntex::util::Bytes::from_static(b"native-")), Ok(ntex::util::Bytes::from_static(b"stream-")), Ok(ntex::util::Bytes::from_static(b"body"))]),
      Some("text/plain".into()),
    ))
    .send()
    .await
    .unwrap();
  assert_eq!((r_ch.status, r_ch.headers.get("x-seen-ct"), r_ch.text().await.unwrap().as_str()), (200, Some("text/plain"), "native-stream-body"));
  let r_sz = http
    .post("/echo")
    .body(RequestBody::native_stream_with_length(
      stream::iter([Ok(ntex::util::Bytes::from_static(b"abc")), Ok(ntex::util::Bytes::from_static(b"defg"))]),
      Some("application/octet-stream".into()),
      Some(7),
    ))
    .send()
    .await
    .unwrap();
  assert_eq!(
    (r_sz.status, r_sz.headers.get("x-seen-cl"), r_sz.headers.get("x-seen-ct"), r_sz.bytes().await.unwrap().as_ref()),
    (200, Some("7"), Some("application/octet-stream"), b"abcdefg".as_slice())
  );

  // 4. Final-attempt non-GET timeout reports actual method
  let stall_srv = spawn_stalling_server(vec![], None).await;
  for method in ["POST", "PUT", "DELETE", "PATCH"] {
    let err = expect_err_code(http.request(&stall_srv.url_for("/stall"), req().method(method).body("payload").timeout(40)).await, HttpErrorCode::Timeout);
    assert!(err.method() == Some(method) && err.message().contains(method));
  }
  let att = Arc::new(AtomicUsize::new(0));
  let atts = Arc::clone(&att);
  let fl_stall = RouteServer::new()
    .route("/flaky-stall", move |_| if atts.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"retry", false) } else { RouteAction::stall(vec![], None) })
    .spawn()
    .await;
  let er = expect_err_code(
    http.put(fl_stall.url_for("/flaky-stall")).body("update").timeout(60).retry(RetryConfig::new().max_retries(1).delay(0).max_delay(0).jitter(false).methods(["PUT"])).send().await,
    HttpErrorCode::Timeout,
  );
  assert_eq!((er.method(), att.load(Ordering::SeqCst)), (Some("PUT"), 2));
  let body_stall = spawn_stalling_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart".to_vec(), None).await;
  let se = expect_err_code(http.post(body_stall.url_for("/stream-stall")).body("req").timeout(50).send().await.unwrap().bytes().await, HttpErrorCode::Timeout);
  assert_eq!(se.method(), Some("POST"));
  ctx.fiber().dispose().await.unwrap();

  // 5. RetryBudgetConfig validation, exhaustion, replenishment, host isolation
  let vb = RetryBudgetConfig::new().ttl_ms(10_000).min_retries_per_sec(0).retry_ratio(0.5);
  let vr = RetryConfig::new().max_retries(5).delay(0).max_delay(0).jitter(false).budget(vb);
  validate_http_config(&HttpConfig::new().retry(vr.clone())).unwrap();
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&HttpConfig::new().retry(vr.clone())).unwrap()).unwrap().retry, Some(vr.clone()));
  for (cfg, path) in [
    (RetryBudgetConfig::new().ttl_ms(0), "retry.budget.ttl_ms"),
    (RetryBudgetConfig::new().retry_ratio(-0.1), "retry.budget.retry_ratio"),
    (RetryBudgetConfig::new().retry_ratio(1.5), "retry.budget.retry_ratio"),
    (RetryBudgetConfig::new().retry_ratio(f64::NAN), "retry.budget.retry_ratio"),
  ] {
    assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().budget(cfg))).unwrap_err().path, path);
  }
  let (ha, hb) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (has, hbs) = (Arc::clone(&ha), Arc::clone(&hb));
  let srv_a = RouteServer::new()
    .route("/fail", move |_| {
      has.fetch_add(1, Ordering::SeqCst);
      RouteAction::status(503, b"down", true)
    })
    .ok("/ok", b"ok")
    .spawn()
    .await;
  let srv_b =
    RouteServer::new().route("/flaky", move |_| if hbs.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"once", true) } else { RouteAction::ok(b"recovered-b") }).spawn().await;
  let (ctx_b, http_b) = http_client(HttpConfig::new().retry(vr));
  assert_eq!((http_b.get(srv_a.url_for("/fail")).send().await.unwrap().status, ha.load(Ordering::SeqCst)), (503, 1));
  assert_eq!((http_b.get(srv_a.url_for("/fail")).send().await.unwrap().status, ha.load(Ordering::SeqCst)), (503, 3));
  for _ in 0..2 {
    assert_eq!(get_text(&http_b, &srv_a.url_for("/ok")).await, "ok");
  }
  assert_eq!((http_b.get(srv_a.url_for("/fail")).send().await.unwrap().status, ha.load(Ordering::SeqCst)), (503, 5));
  let rb = http_b
    .get(srv_b.url_for("/flaky"))
    .retry(RetryConfig::new().max_retries(2).delay(0).max_delay(0).jitter(false).budget(RetryBudgetConfig::new().ttl_ms(10_000).min_retries_per_sec(1).retry_ratio(0.0)))
    .send()
    .await
    .unwrap();
  assert_eq!((rb.status, rb.text().await.unwrap().as_str(), hb.load(Ordering::SeqCst)), (200, "recovered-b", 2));
  ctx_b.fiber().dispose().await.unwrap();

  // 6. Custom retry classifier
  let (h418, hno, hdef) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (c1, c2, c3) = (Arc::clone(&h418), Arc::clone(&hno), Arc::clone(&hdef));
  let csrv = RouteServer::new()
    .route("/teapot", move |_| if c1.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(418, b"teapot", true) } else { RouteAction::ok(b"brewed") })
    .route("/no-retry-503", move |_| {
      c2.fetch_add(1, Ordering::SeqCst);
      RouteAction::raw(http_raw_response(503, &[("X-No-Retry", "1"), ("Content-Length", "4")], b"stop"), true)
    })
    .route("/default-503", move |_| if c3.fetch_add(1, Ordering::SeqCst) == 0 { RouteAction::status(503, b"retry", true) } else { RouteAction::ok(b"default-ok") })
    .spawn()
    .await;
  let merged = RetryConfig::new()
    .max_retries(2)
    .delay(0)
    .max_delay(0)
    .jitter(false)
    .classify(|res| match res {
      Ok(r) if r.status == 418 => RetryDecision::Retry,
      Ok(r) if r.headers.get("x-no-retry") == Some("1") => RetryDecision::NoRetry,
      _ => RetryDecision::Default,
    })
    .merge(&RetryConfig::new().max_retries(3));
  assert!(merged.classifier.is_some() && merged.max_retries == Some(3));
  let (ctx_c, http_c) = http_client(HttpConfig::new().base_url(csrv.url()).retry(merged));
  assert_eq!((get_text(&http_c, "/teapot").await.as_str(), h418.load(Ordering::SeqCst)), ("brewed", 2));
  assert_eq!((http_c.get("/no-retry-503").send().await.unwrap().status, hno.load(Ordering::SeqCst)), (503, 1));
  assert_eq!((get_text(&http_c, "/default-503").await.as_str(), hdef.load(Ordering::SeqCst)), ("default-ok", 2));
  ctx_c.fiber().dispose().await.unwrap();

  // 7. Pool idle timeout & max_idle_per_host tuning
  assert_eq!((DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST), (60_000, 8));
  let def = HttpConfig::default();
  assert_eq!((def.effective_pool_idle_timeout(), def.effective_pool_max_idle_per_host()), (Duration::from_millis(60_000), 8));
  let custom = HttpConfig::new().pool_idle_timeout_duration(Duration::from_secs(20)).pool_max_idle_per_host(5);
  assert_eq!((custom.effective_pool_idle_timeout(), custom.effective_pool_max_idle_per_host()), (Duration::from_secs(20), 5));
  for cfg in [HttpConfig::new().pool_idle_timeout(0), HttpConfig::new().pool_max_idle_per_host(0)] {
    let srv = spawn_keep_alive_server("no-reuse").await;
    let (ctx, http) = single_worker_http(cfg);
    assert_eq!((get_text(&http, &srv.url_for("/a")).await.as_str(), get_text(&http, &srv.url_for("/b")).await.as_str(), srv.accepted_conns()), ("no-reuse", "no-reuse", 2));
    ctx.fiber().dispose().await.unwrap();
  }
  {
    let srv = spawn_keep_alive_server("idle-ttl").await;
    let (ctx_can, http_can) = single_worker_http(HttpConfig::default());
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_idle_timeout(Duration::from_secs(1)));
    assert_eq!((get_text(&http, &srv.url_for("/1")).await.as_str(), get_text(&http, &srv.url_for("/2")).await.as_str(), srv.accepted_conns()), ("idle-ttl", "idle-ttl", 1));
    assert_timeout(&timed(http_can.get(stall_srv.url_for("/canary")).headers_timeout(1_250).send(), "idle canary").await.unwrap_err(), 1_250);
    assert_eq!((get_text(&http, &srv.url_for("/3")).await.as_str(), srv.accepted_conns()), ("idle-ttl", 2));
    ctx.fiber().dispose().await.unwrap();
    ctx_can.fiber().dispose().await.unwrap();
  }
  {
    let (fe, rf, seq) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
    let (fes, rfs, seqs) = (Arc::clone(&fe), Arc::clone(&rf), Arc::clone(&seq));
    let srv = spawn_raw_server(move |mut sock| {
      let (fe, rf, seq) = (Arc::clone(&fes), Arc::clone(&rfs), Arc::clone(&seqs));
      async move {
        let mut buf = [0u8; 4096];
        loop {
          let Ok(n) = sock.read(&mut buf).await else { return };
          if n == 0 {
            return;
          }
          if seq.fetch_add(1, Ordering::SeqCst) == 0 {
            fe.notify_one();
            rf.notified().await;
          }
          if sock.write_all(&http_ok_response(b"capped-ok", true)).await.is_err() || sock.flush().await.is_err() {
            return;
          }
        }
      }
    })
    .await;
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_max_idle_per_host(1));
    let (f1, f2) = (http.get(srv.url_for("/1")).send(), http.get(srv.url_for("/2")).send());
    drive_until!(f1, fe, "first entered");
    tokio::pin!(f2);
    let (r1, r2) = tokio::join!(
      async {
        rf.notify_one();
        timed(f1, "f1").await.unwrap().text().await.unwrap()
      },
      async { timed(f2, "f2").await.unwrap().text().await.unwrap() }
    );
    assert_eq!((r1.as_str(), r2.as_str(), srv.accepted_conns()), ("capped-ok", "capped-ok", 1));
    ctx.fiber().dispose().await.unwrap();
  }
});

http_test!(pooled_concurrent_keepalive_and_cold_connect_never_abort_or_swap_timeouts, {
  // 1. Concurrent warm keep-alive + cold-connect POST on a single worker with connect_timeout set.
  {
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let warm_in_flight = Arc::new(Notify::new());
    let release_warm = Arc::new(Notify::new());
    let cold_connected = Arc::new(Notify::new());
    let (seq_s, wif_s, rw_s, cc_s) = (Arc::clone(&conn_seq), Arc::clone(&warm_in_flight), Arc::clone(&release_warm), Arc::clone(&cold_connected));
    let srv = spawn_raw_server(move |mut sock| {
      let (seq, wif, rw, cc) = (Arc::clone(&seq_s), Arc::clone(&wif_s), Arc::clone(&rw_s), Arc::clone(&cc_s));
      async move {
        let id = seq.fetch_add(1, Ordering::SeqCst);
        if id == 1 {
          cc.notify_one();
        }
        let mut leftover = Vec::new();
        while let Some((req_line, _, body)) = read_http_request(&mut sock, &mut leftover).await {
          if req_line.contains("/hold") {
            wif.notify_one();
            rw.notified().await;
          }
          let tag = if body.is_empty() { b"warm-ok".as_slice() } else { body.as_slice() };
          if sock.write_all(&http_ok_response(tag, true)).await.is_err() || sock.flush().await.is_err() {
            return;
          }
        }
      }
    })
    .await;
    let (ctx, http) = single_worker_http(HttpConfig::default().connect_timeout(3_000).headers_timeout(3_000));
    // Warm up one keep-alive connection.
    assert_eq!(get_text(&http, &srv.url_for("/warmup")).await, "warm-ok");
    // Fire warm keep-alive GET (/hold) and concurrent cold-connect POST (/post).
    let (f_warm, f_cold) = (http.get(srv.url_for("/hold")).send(), http.post(srv.url_for("/post")).body("cold-post-ok").send());
    drive_until!(f_warm, warm_in_flight, "warm entered");
    tokio::pin!(f_cold);
    // Wait until the second (cold) connection is established, then release warm first so it finishes while cold is in flight.
    let (r_warm, r_cold) = tokio::join!(
      async {
        timed(cold_connected.notified(), "cold connected").await;
        release_warm.notify_one();
        timed(f_warm, "warm").await.unwrap().text().await.unwrap()
      },
      async { timed(f_cold, "cold").await.unwrap().text().await.unwrap() }
    );
    assert_eq!((r_warm.as_str(), r_cold.as_str()), ("warm-ok", "cold-post-ok"));
    assert!(srv.accepted_conns() >= 2);
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. Concurrent warm keep-alive + delayed TLS handshake POST on the same authority.
  #[cfg(feature = "tls")]
  {
    let (cfg, seq) = (build_default_tls_server_config(), Arc::new(AtomicUsize::new(0)));
    let (warm_in_flight, release_warm, gate_hit, release_tls) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (wif_s, rw_s, gh_s, rt_s, h_rt) = (Arc::clone(&warm_in_flight), Arc::clone(&release_warm), Arc::clone(&gate_hit), Arc::clone(&release_tls), tokio::runtime::Handle::current());
    let srv = spawn_raw_server(move |tcp| {
      let (id, cfg, wif, rw, gh, rt, h) = (seq.fetch_add(1, Ordering::SeqCst), Arc::clone(&cfg), Arc::clone(&wif_s), Arc::clone(&rw_s), Arc::clone(&gh_s), Arc::clone(&rt_s), h_rt.clone());
      async move {
        if id == 1 {
          gh.notify_one();
          rt.notified().await;
        }
        serve_tls_tcp(tcp, cfg, move |tls, _| {
          let mut buf = Vec::new();
          while let Some((rl, _)) = read_sync_http_head(tls, &mut buf) {
            if rl.contains("/hold") {
              wif.notify_one();
              h.block_on(rw.notified());
            }
            let body = if rl.starts_with("POST ") { b"tls-post-ok".as_slice() } else { b"tls-warm-ok".as_slice() };
            if tls.write_all(&http_ok_response(body, true)).is_err() || tls.flush().is_err() {
              break;
            }
          }
        })
        .await;
      }
    })
    .await;
    let (ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config()).connect_timeout(3_000).headers_timeout(3_000));
    let base = format!("https://localhost:{}", srv.port());
    assert_eq!(get_text(&http, &format!("{base}/warm")).await, "tls-warm-ok");
    let f_warm = http.get(format!("{base}/hold")).send();
    drive_until!(f_warm, warm_in_flight, "warm tls entered");
    let f_post = http.post(format!("{base}/post")).body("payload").send();
    drive_until!(f_post, gate_hit, "tls handshake gated");
    release_warm.notify_one();
    assert_eq!(timed(f_warm, "warm tls hold").await.unwrap().text().await.unwrap(), "tls-warm-ok");
    release_tls.notify_one();
    assert_eq!(timed(f_post, "cold tls post").await.unwrap().text().await.unwrap(), "tls-post-ok");
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. Mixed connect_timeout (50ms vs 2000ms) on same authority: only 50ms times out, 2000ms succeeds.
  #[cfg(feature = "tls")]
  {
    let (cfg, release_all) = (build_default_tls_server_config(), Arc::new(Notify::new()));
    let rel_s = Arc::clone(&release_all);
    let srv = spawn_raw_server(move |tcp| {
      let (cfg, rel) = (Arc::clone(&cfg), Arc::clone(&rel_s));
      async move {
        rel.notified().await;
        serve_tls_tcp(tcp, cfg, |tls, _| {
          if read_sync_http_head(tls, &mut Vec::new()).is_some() {
            let _ = (tls.write_all(&http_ok_response(b"long-timeout-ok", false)), tls.flush());
          }
        })
        .await;
      }
    })
    .await;
    let (ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config()));
    let url = format!("https://localhost:{}/mixed", srv.port());
    let (f_fast, f_slow) = (http.get(&url).connect_timeout(50).send(), http.get(&url).connect_timeout(2_000).send());
    tokio::pin!(f_fast);
    tokio::pin!(f_slow);
    let fast_err = tokio::select! {
      res = &mut f_fast => res.expect_err("50ms request must time out"),
      res = &mut f_slow => panic!("2000ms request finished before 50ms: {res:?}"),
    };
    assert_timeout(&fast_err, 50);
    release_all.notify_waiters();
    assert_eq!(timed(f_slow, "2000ms request").await.unwrap().text().await.unwrap(), "long-timeout-ok");
    ctx.fiber().dispose().await.unwrap();
  }

  // 4. AbortSignal cancels an in-flight stalled connect immediately.
  {
    let stall = spawn_accept_stall_server().await;
    let (ctx, http) = single_worker_http(HttpConfig::default().connect_timeout(5_000));
    let ac = AbortController::new();
    let f = http.get(stall.url_for("/abort")).signal(ac.signal()).send();
    ac.abort_with_reason("caller-cancelled");
    let err = timed(f, "abort stalled connect").await.expect_err("expected abort");
    assert_err_code_msg(&err, HttpErrorCode::Aborted, "caller-cancelled");
    ctx.fiber().dispose().await.unwrap();
  }
});

http_test!(outbound_request_rejects_duplicate_and_malformed_host_headers, {
  let srv = spawn_ok_server(b"host-ok").await;
  let (ctx, http) = single_worker_http(HttpConfig::default());

  // Duplicate Host headers must be rejected before connecting.
  let dup = HeaderPatch::new().append("host", "a.example").append("host", "b.example");
  let err = http.request(&srv.url_for("/dup"), req().headers(dup)).await.expect_err("duplicate host must fail");
  assert_err_code_msg(&err, HttpErrorCode::ConfigError, "host");

  // Malformed Host headers must be rejected.
  for bad in ["", "evil.com/path", "user@evil.com", "evil.com?q=1", "evil.com#frag", "evil.com:abc", "[::1", "bad host"] {
    let err = http.get(srv.url_for("/bad")).header("host", bad).send().await.expect_err("malformed host must fail");
    assert_err_code_msg(&err, HttpErrorCode::ConfigError, "host");
  }

  // Valid IPv6 Host header with port is accepted.
  let ok = http.get(srv.url_for("/ok")).header("host", "[::1]:8080").send().await.unwrap().text().await.unwrap();
  assert_eq!(ok, "host-ok");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "compression")]
http_test!(decompress_stream_supports_more_than_four_layers_enforces_ratio_and_preserves_errors, {
  use cordis_http::CompressionEncoding;
  use cordis_http::codec::{compress_bytes, decompress_stream};

  // 1. 5-layer stacked stream decodes cleanly in one pass.
  let layers = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Zstd, CompressionEncoding::Br, CompressionEncoding::Gzip];
  let payload = b"five-layer-streaming-payload-".repeat(64);
  let mut encoded = payload.clone();
  for &enc in &layers {
    encoded = compress_bytes(enc, &encoded).unwrap();
  }
  let chunks: Vec<Result<Bytes, String>> = encoded.chunks(17).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
  let mut decoded = decompress_stream(stream::iter(chunks), &layers, Some(64 * 1024), Some(100), |e| format!("codec:{e}")).unwrap();
  let mut out = Vec::new();
  while let Some(chunk) = decoded.next().await {
    out.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(out, payload);

  // 2. Wire-anchored ratio cap rejects 5-layer decompression bomb.
  let bomb_plain = vec![b'A'; 256 * 1024];
  let mut bomb_encoded = bomb_plain;
  for &enc in &layers {
    bomb_encoded = compress_bytes(enc, &bomb_encoded).unwrap();
  }
  let bomb_chunks: Vec<Result<Bytes, String>> = bomb_encoded.chunks(32).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
  let mut bomb_stream = decompress_stream(stream::iter(bomb_chunks), &layers, None, Some(2), |e| e.message().to_owned()).unwrap();
  let mut bomb_err = None;
  while let Some(item) = bomb_stream.next().await {
    if let Err(e) = item {
      bomb_err = Some(e);
      break;
    }
  }
  assert!(bomb_err.as_deref().is_some_and(|m| m.contains("exceeded safety ratio")), "expected ratio error, got: {bomb_err:?}");

  // 3. Upstream custom error E propagates verbatim without map_err wrapping.
  let err_stream = stream::iter([Ok(Bytes::copy_from_slice(&encoded[..8])), Err("UPSTREAM_SENTINEL".to_owned())]);
  let mut dec_err = decompress_stream(err_stream, &layers, None, None, |e| format!("codec:{e}")).unwrap();
  let mut seen = None;
  while let Some(item) = dec_err.next().await {
    if let Err(e) = item {
      seen = Some(e);
      break;
    }
  }
  assert_eq!(seen.as_deref(), Some("UPSTREAM_SENTINEL"));
});

http_test!(resolve_overrides_single_multi_redirect_port0_precedence_extend_and_ssrf, {
  let srv_a = RouteServer::new()
    .route("/ok", |_| RouteAction::ok("from-a"))
    .route("/redir", |_| RouteAction::raw(b"HTTP/1.1 302 Found\r\nLocation: http://service-b.cordis.test/final\r\nContent-Length: 0\r\n\r\n", true))
    .spawn()
    .await;
  let srv_b = RouteServer::new().route("/final", |_| RouteAction::ok("from-b")).route("/ok", |_| RouteAction::ok("from-b-ok")).spawn().await;
  let srv_c = RouteServer::new().route("/final", |_| RouteAction::ok("from-c")).route("/ok", |_| RouteAction::ok("from-c-ok")).spawn().await;

  // Bind and immediately drop a listener to get a guaranteed refused port for failover testing.
  let refused_addr = {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
  };

  let (ctx, http) = single_worker_http(
    HttpConfig::new()
      .resolve("Service-A.Cordis.Test", srv_a.addr())
      .resolve_to_addrs("service-b.cordis.test", [refused_addr, srv_b.addr()])
      .resolve("port0.cordis.test", SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
  );

  // 1. Single-address resolve override routes synthetic hostname to srv_a.
  assert_eq!(http.get("http://service-a.cordis.test/ok").send().await.unwrap().text().await.unwrap(), "from-a");

  // 2. Multi-address resolve_to_addrs fails over from refused_addr to srv_b.
  assert_eq!(http.get("http://service-b.cordis.test/final").send().await.unwrap().text().await.unwrap(), "from-b");

  // 3. Cross-origin redirect clears prior pinned_addrs and re-resolves service-b.cordis.test from HttpConfig.
  assert_eq!(http.get("http://service-a.cordis.test/redir").send().await.unwrap().text().await.unwrap(), "from-b");

  // 4. Port-0 override substitutes the URL's effective port.
  assert_eq!(http.get(format!("http://port0.cordis.test:{}/ok", srv_a.port())).send().await.unwrap().text().await.unwrap(), "from-a");

  // 5. Per-request RequestConfig::pinned_addrs takes precedence over HttpConfig::resolve_overrides.
  assert_eq!(http.get("http://service-a.cordis.test/ok").pinned_addrs(vec![srv_c.addr()]).send().await.unwrap().text().await.unwrap(), "from-c-ok");

  // 6. RedirectAction::follow_pinned takes precedence over HttpConfig::resolve_overrides on cross-origin redirect.
  let c_addr = srv_c.addr();
  let hook = Arc::new(move |_hop| {
    let fut: BoxFuture<'static, Result<RedirectAction, HttpError>> = Box::pin(async move { Ok(RedirectAction::follow_pinned(vec![c_addr])) });
    fut
  });
  assert_eq!(http.get("http://service-a.cordis.test/redir").on_redirect(hook).send().await.unwrap().text().await.unwrap(), "from-c");

  // 7. Http::extend merges resolve_overrides (preserves base host, adds/overrides child host).
  let extended = http.extend(HttpConfig::new().resolve("service-c.cordis.test", srv_c.addr()).resolve("service-b.cordis.test", srv_c.addr()));
  assert_eq!(extended.get("http://service-a.cordis.test/ok").send().await.unwrap().text().await.unwrap(), "from-a");
  assert_eq!(extended.get("http://service-c.cordis.test/ok").send().await.unwrap().text().await.unwrap(), "from-c-ok");
  assert_eq!(extended.get("http://service-a.cordis.test/redir").send().await.unwrap().text().await.unwrap(), "from-c");

  // 8. SSRF protection blocks private/loopback IPs supplied via resolve_overrides when block_private_ips is enabled.
  let ssrf_err = http.get("http://service-a.cordis.test/ok").block_private_ips(true).send().await.unwrap_err();
  assert_err_code_msg(&ssrf_err, HttpErrorCode::PolicyDenied, "SSRF");
  let private_http = http.extend(HttpConfig::new().block_private_ips(true).resolve("priv.cordis.test", "10.0.0.1:80".parse().unwrap()));
  let priv_err = private_http.get("http://priv.cordis.test/ok").send().await.unwrap_err();
  assert_err_code_msg(&priv_err, HttpErrorCode::PolicyDenied, "SSRF");

  ctx.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(tls_version_bounds_enforce_negotiated_protocol_and_reject_mismatches, {
  use cordis_http::TlsVersion;

  let spawn_versioned_server = |versions: &'static [&'static rustls::SupportedProtocolVersion]| async move {
    let mut cfg = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
      .with_protocol_versions(versions)
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(pem_certs(TEST_SERVER_CERT_PEM), pem_key(TEST_SERVER_KEY_PEM))
      .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    spawn_tls_raw_server(Arc::new(cfg), |stream| {
      if read_sync_http_head(stream, &mut Vec::new()).is_none() {
        return;
      }
      let ver = match stream.conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "other",
      };
      let _ = (stream.write_all(&http_ok_response(ver.as_bytes(), false)), stream.flush());
    })
    .await
  };

  static V12: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
  static V13: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
  static V_DUAL: [&rustls::SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];
  let srv_12 = spawn_versioned_server(&V12).await;
  let srv_13 = spawn_versioned_server(&V13).await;
  let srv_dual = spawn_versioned_server(&V_DUAL).await;

  let tls_default = test_tls_config();
  let tls_13_only = test_tls_config().with_min_tls_version(TlsVersion::Tls13);
  let tls_12_cap = test_tls_config().with_max_tls_version(TlsVersion::Tls12);
  let tls_12_to_13 = test_tls_config().with_min_tls_version(TlsVersion::Tls12).with_max_tls_version(TlsVersion::Tls13);

  // Direct handshake protocol verification
  let (p_def_12, _, _) = probe_tls_handshake(srv_12.port(), build_rustls_client_config(&tls_default, vec![b"http/1.1".to_vec()]).unwrap()).await;
  let (p_def_dual, _, _) = probe_tls_handshake(srv_dual.port(), build_rustls_client_config(&tls_default, vec![b"http/1.1".to_vec()]).unwrap()).await;
  let (p_13_srv13, _, _) = probe_tls_handshake(srv_13.port(), build_rustls_client_config(&tls_13_only, vec![b"http/1.1".to_vec()]).unwrap()).await;
  let (p_12_dual, _, _) = probe_tls_handshake(srv_dual.port(), build_rustls_client_config(&tls_12_cap, vec![b"http/1.1".to_vec()]).unwrap()).await;
  assert_eq!((p_def_12, p_def_dual, p_13_srv13, p_12_dual), (Some(ProtocolVersion::TLSv1_2), Some(ProtocolVersion::TLSv1_3), Some(ProtocolVersion::TLSv1_3), Some(ProtocolVersion::TLSv1_2)));

  // End-to-end HTTP requests with default bounds succeed against TLS 1.2, TLS 1.3, and dual servers
  let (ctx_def, http_def) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_default));
  assert_eq!(req_text(&http_def, &format!("https://localhost:{}/v", srv_12.port()), req()).await, "TLSv1.2");
  assert_eq!(req_text(&http_def, &format!("https://localhost:{}/v", srv_13.port()), req()).await, "TLSv1.3");
  assert_eq!(req_text(&http_def, &format!("https://localhost:{}/v", srv_dual.port()), req()).await, "TLSv1.3");
  ctx_def.fiber().dispose().await.unwrap();

  // Explicit TLS 1.2..=1.3 range succeeds against both TLS 1.2 and TLS 1.3 servers
  let (ctx_rng, http_rng) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_12_to_13));
  assert_eq!(req_text(&http_rng, &format!("https://localhost:{}/v", srv_12.port()), req()).await, "TLSv1.2");
  assert_eq!(req_text(&http_rng, &format!("https://localhost:{}/v", srv_13.port()), req()).await, "TLSv1.3");
  ctx_rng.fiber().dispose().await.unwrap();

  // TLS 1.3-only client connects to TLS 1.3 server and rejects TLS 1.2-only server
  let (ctx_13, http_13) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_13_only));
  assert_eq!(req_text(&http_13, &format!("https://localhost:{}/v", srv_13.port()), req()).await, "TLSv1.3");
  let err_13_on_12 = http_13.request(&format!("https://localhost:{}/v", srv_12.port()), req().timeout(3_000)).await.unwrap_err();
  assert_ne!(err_13_on_12.code(), Some(HttpErrorCode::ConfigError));
  ctx_13.fiber().dispose().await.unwrap();

  // TLS 1.2-capped client connects to TLS 1.2 / dual servers as TLS 1.2 and rejects TLS 1.3-only server
  let (ctx_12, http_12) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_12_cap));
  assert_eq!(req_text(&http_12, &format!("https://localhost:{}/v", srv_12.port()), req()).await, "TLSv1.2");
  assert_eq!(req_text(&http_12, &format!("https://localhost:{}/v", srv_dual.port()), req()).await, "TLSv1.2");
  let err_12_on_13 = http_12.request(&format!("https://localhost:{}/v", srv_13.port()), req().timeout(3_000)).await.unwrap_err();
  assert_ne!(err_12_on_13.code(), Some(HttpErrorCode::ConfigError));
  ctx_12.fiber().dispose().await.unwrap();

  // Default-bound require_pq_kex client enforces TLS 1.3 and rejects TLS 1.2-only server
  let tls_pq_default = test_tls_config().with_require_pq_kex(true);
  assert_eq!((tls_pq_default.min_tls_version(), tls_pq_default.max_tls_version()), (None, None));
  let (p_pq_13, _, _) = probe_tls_handshake(srv_13.port(), build_rustls_client_config(&tls_pq_default, vec![b"http/1.1".to_vec()]).unwrap()).await;
  assert_eq!(p_pq_13, Some(ProtocolVersion::TLSv1_3));
  let (ctx_pq, http_pq) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_pq_default));
  assert_eq!(req_text(&http_pq, &format!("https://localhost:{}/v", srv_13.port()), req()).await, "TLSv1.3");
  assert_eq!(req_text(&http_pq, &format!("https://localhost:{}/v", srv_dual.port()), req()).await, "TLSv1.3");
  let err_pq_on_12 = http_pq.request(&format!("https://localhost:{}/v", srv_12.port()), req().timeout(3_000)).await.unwrap_err();
  assert_ne!(err_pq_on_12.code(), Some(HttpErrorCode::ConfigError));
  ctx_pq.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(typed_error_codes_cover_all_variants_and_wire_paths, {
  // 1. Metadata, retryability, predicates, and serde round-trip for every HttpErrorCode variant.
  let all = [
    (HttpErrorCode::Timeout, "TIMEOUT", true),
    (HttpErrorCode::NetworkError, "NETWORK_ERROR", true),
    (HttpErrorCode::StatusError, "STATUS_ERROR", false),
    (HttpErrorCode::Aborted, "ABORTED", false),
    (HttpErrorCode::DecodeError, "DECODE_ERROR", false),
    (HttpErrorCode::ConfigError, "CONFIG_ERROR", false),
    (HttpErrorCode::RedirectError, "REDIRECT_ERROR", false),
    (HttpErrorCode::PolicyDenied, "POLICY_DENIED", false),
    (HttpErrorCode::DnsError, "DNS_ERROR", true),
    (HttpErrorCode::ConnectionRefused, "CONNECTION_REFUSED", true),
    (HttpErrorCode::TlsCertificateError, "TLS_CERTIFICATE_ERROR", false),
    (HttpErrorCode::TlsProtocolError, "TLS_PROTOCOL_ERROR", false),
    (HttpErrorCode::RequestBodyTooLarge, "REQUEST_BODY_TOO_LARGE", false),
    (HttpErrorCode::ResponseBodyTooLarge, "RESPONSE_BODY_TOO_LARGE", false),
    (HttpErrorCode::HeaderSectionTooLarge, "HEADER_SECTION_TOO_LARGE", false),
    (HttpErrorCode::ProtocolError, "PROTOCOL_ERROR", false),
    (HttpErrorCode::IoError, "IO_ERROR", false),
  ];
  for (code, expected_str, retryable) in all {
    assert_eq!(code.as_str(), expected_str);
    assert_eq!(code.is_retryable(), retryable, "{code:?}");
    let err = HttpError::with_code(code, "GET", "http://example.test", "synthetic", None);
    assert_eq!(err.code(), Some(code));
    assert_eq!(err.is_retryable(), retryable);
    assert_eq!(err.is_policy_denied(), code == HttpErrorCode::PolicyDenied);
    assert_eq!(err.is_dns(), code == HttpErrorCode::DnsError);
    assert_eq!(err.is_connection_refused(), code == HttpErrorCode::ConnectionRefused);
    assert_eq!(err.is_tls_certificate(), code == HttpErrorCode::TlsCertificateError);
    assert_eq!(err.is_tls_protocol(), code == HttpErrorCode::TlsProtocolError);
    assert_eq!(err.is_request_body_too_large(), code == HttpErrorCode::RequestBodyTooLarge);
    assert_eq!(err.is_response_body_too_large(), code == HttpErrorCode::ResponseBodyTooLarge);
    assert_eq!(err.is_header_section_too_large(), code == HttpErrorCode::HeaderSectionTooLarge);
    assert_eq!(err.is_protocol(), code == HttpErrorCode::ProtocolError);
    assert_eq!(err.is_io(), code == HttpErrorCode::IoError);
    #[cfg(feature = "json")]
    {
      let json = serde_json::to_string(&code).unwrap();
      assert_eq!(serde_json::from_str::<HttpErrorCode>(&json).unwrap(), code);
    }
  }

  // 2. Live wire/runtime paths for every new HttpErrorCode variant.
  let raw_srv = spawn_raw_loop_server(|req_line, _, _| match request_path(&req_line) {
    "/big-body" => Some((http_ok_response(&vec![b'x'; 256], false), false)),
    "/big-hdr" => {
      let mut resp = b"HTTP/1.1 200 OK\r\n".to_vec();
      for i in 0..400 {
        resp.extend_from_slice(format!("X-Big-{i}: {}\r\n", "a".repeat(256)).as_bytes());
      }
      resp.extend_from_slice(b"Content-Length: 2\r\n\r\nok");
      Some((resp, false))
    }
    "/bad-proto" => Some((b"NOT_HTTP/9.9 GARBAGE\r\n\r\n".to_vec(), false)),
    "/bad-te" => Some((b"HTTP/1.1 200 OK\r\nTransfer-Encoding: bogus\r\n\r\n".to_vec(), false)),
    _ => Some((http_ok_response(b"ok", false), false)),
  })
  .await;

  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1));

  // PolicyDenied (https_only + SSRF block_private_ips)
  let err_https_only = http.get(raw_srv.url_for("/ok")).https_only(true).send().await.unwrap_err();
  assert!(err_https_only.is_policy_denied() && !err_https_only.is_retryable());
  let (ctx_ssrf, http_ssrf) = http_with_ntex(HttpConfig::default().block_private_ips(true), NtexTransportConfig::new().workers(1));
  let err_ssrf = http_ssrf.get(raw_srv.url_for("/ok")).send().await.unwrap_err();
  assert!(err_ssrf.is_policy_denied() && !err_ssrf.is_retryable());
  ctx_ssrf.fiber().dispose().await.unwrap();

  // DnsError (offline resolver returning an immediate local error without touching external DNS)
  let fail_dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| Err(format!("offline test DNS failure for {host}")));
  let (ctx_dns, http_dns) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).dns_cache(fail_dns));
  let err_dns = http_dns.get("http://nonexistent-cordis-typed-err.cordis.test/").timeout(3_000).send().await.unwrap_err();
  assert_eq!(err_dns.code(), Some(HttpErrorCode::DnsError), "expected DnsError, got: {err_dns:?}");
  assert!(err_dns.is_dns() && err_dns.is_retryable(), "expected DnsError, got: {err_dns:?}");
  ctx_dns.fiber().dispose().await.unwrap();

  // ConnectionRefused (closed ephemeral localhost port)
  let closed_port = closed_ephemeral_port();
  let err_refused = http.get(format!("http://127.0.0.1:{}/", closed_port.port())).timeout(3_000).send().await.unwrap_err();
  assert!(err_refused.is_connection_refused() && err_refused.is_retryable(), "expected ConnectionRefused, got: {err_refused:?}");

  // RequestBodyTooLarge (propagated from streaming RequestBody through NtexHttpTransport)
  let body = RequestBody::stream(Box::pin(stream::iter(vec![Err(HttpError::request_body_too_large("request body exceeds 1024 byte limit"))])), None);
  let err_req_large = http.post(raw_srv.url_for("/ok")).body(body).timeout(3_000).send().await.unwrap_err();
  assert!(err_req_large.is_request_body_too_large() && !err_req_large.is_retryable(), "expected RequestBodyTooLarge, got: {err_req_large:?}");

  // ResponseBodyTooLarge (max_body_bytes exceeded)
  let err_resp_large = http.get(raw_srv.url_for("/big-body")).max_body_bytes(16).send().await.unwrap().bytes().await.unwrap_err();
  assert!(err_resp_large.is_response_body_too_large() && !err_resp_large.is_retryable());

  // HeaderSectionTooLarge (oversized HTTP/1.1 response header block)
  let err_hdr_large = http.get(raw_srv.url_for("/big-hdr")).timeout(3_000).send().await.unwrap_err();
  assert!(err_hdr_large.is_header_section_too_large() && !err_hdr_large.is_retryable(), "expected HeaderSectionTooLarge, got: {err_hdr_large:?}");

  // ProtocolError (malformed HTTP status line and unsupported Transfer-Encoding)
  let err_bad_proto = http.get(raw_srv.url_for("/bad-proto")).timeout(3_000).send().await.unwrap_err();
  assert!(err_bad_proto.is_protocol() && !err_bad_proto.is_retryable(), "expected ProtocolError, got: {err_bad_proto:?}");
  let err_bad_te = http.get(raw_srv.url_for("/bad-te")).timeout(3_000).send().await.unwrap_err();
  assert!(err_bad_te.is_protocol() && !err_bad_te.is_retryable(), "expected ProtocolError, got: {err_bad_te:?}");

  ctx.fiber().dispose().await.unwrap();

  // TlsCertificateError & TlsProtocolError
  #[cfg(feature = "tls")]
  {
    let (tls_srv, _) = spawn_tls_server(false, ServerKexMode::Hybrid).await;
    // Untrusted self-signed cert -> TlsCertificateError
    let (ctx_untrusted, http_untrusted) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1));
    let err_cert = http_untrusted.get(format!("https://localhost:{}/", tls_srv.port())).timeout(3_000).send().await.unwrap_err();
    assert!(err_cert.is_tls_certificate() && !err_cert.is_retryable(), "expected TlsCertificateError, got: {err_cert:?}");
    ctx_untrusted.fiber().dispose().await.unwrap();

    // TLS 1.3-only client against TLS 1.2-only server -> TlsProtocolError
    static V12: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
    let provider = pq_crypto_provider(false);
    let mut cfg12 = ServerConfig::builder_with_provider(provider)
      .with_protocol_versions(&V12)
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(pem_certs(PROP_SERVER_CERT_PEM), pem_key(PROP_SERVER_KEY_PEM))
      .unwrap();
    cfg12.alpn_protocols = vec![b"http/1.1".to_vec()];
    let srv_12 = spawn_tls_raw_server(Arc::new(cfg12), |stream| {
      let mut buf = Vec::new();
      let _ = read_sync_http_head(stream, &mut buf);
    })
    .await;
    let tls_13_only = test_tls_config().with_min_tls_version(cordis_http::TlsVersion::Tls13);
    let (ctx_proto, http_proto) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).tls(tls_13_only));
    let err_tls_proto = http_proto.get(format!("https://localhost:{}/", srv_12.port())).timeout(3_000).send().await.unwrap_err();
    assert!(err_tls_proto.is_tls_protocol() && !err_tls_proto.is_retryable(), "expected TlsProtocolError, got: {err_tls_proto:?}");
    ctx_proto.fiber().dispose().await.unwrap();
  }
});

#[cfg(unix)]
http_test!(unix_domain_socket_get_post_keepalive_isolation_validation_ssrf_and_redirects, {
  use cordis_http::ProxyConfig;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::UnixListener;

  async fn spawn_uds_server(path: std::path::PathBuf, tag: &'static str, redirect_to: Option<String>, stall: bool) -> (Arc<AtomicUsize>, Arc<Notify>, tokio::task::JoinHandle<()>) {
    let listener = UnixListener::bind(&path).unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let shutdown = Arc::new(Notify::new());
    let (conns_bg, shutdown_bg) = (Arc::clone(&conns), Arc::clone(&shutdown));
    let handle = tokio::spawn(async move {
      loop {
        let accepted = tokio::select! {
          _ = shutdown_bg.notified() => break,
          res = listener.accept() => res,
        };
        let Ok((mut stream, _)) = accepted else { break };
        let conn_id = conns_bg.fetch_add(1, Ordering::SeqCst) + 1;
        let redir = redirect_to.clone();
        let shut = Arc::clone(&shutdown_bg);
        tokio::spawn(async move {
          if stall {
            shut.notified().await;
            return;
          }
          let mut buf = Vec::new();
          let mut tmp = [0u8; 4096];
          loop {
            let head_end = loop {
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
              }
              match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_owned();
            let req_path = parts.next().unwrap_or("/").to_owned();
            let cl = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok())).unwrap_or(0);
            while buf.len() < head_end + cl {
              match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            }
            let body = String::from_utf8_lossy(&buf[head_end..head_end + cl]).into_owned();
            buf.drain(..head_end + cl);
            let resp = if let Some(loc) = &redir {
              if req_path == "/same-rel" {
                b"HTTP/1.1 302 Found\r\nLocation: /landed-uds\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_vec()
              } else if req_path == "/same-abs" {
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://uds.local/landed-uds\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_vec()
              } else if req_path == "/landed-uds" {
                let payload = format!("{tag}:conn={conn_id}:{method}:{req_path}:{body}");
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}", payload.len()).into_bytes()
              } else {
                let status = req_path.strip_prefix("/cross/").and_then(|s| s.parse::<u16>().ok()).unwrap_or(302);
                format!("HTTP/1.1 {status} Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
              }
            } else {
              let payload = format!("{tag}:conn={conn_id}:{method}:{req_path}:{body}");
              format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}", payload.len()).into_bytes()
            };
            if stream.write_all(&resp).await.is_err() {
              return;
            }
            if redir.is_some() && !matches!(req_path.as_str(), "/same-rel" | "/same-abs" | "/landed-uds") {
              return;
            }
          }
        });
      }
    });
    (conns, shutdown, handle)
  }

  let dir = TempDir::new("cordis-uds");
  let sock_a = dir.path().join("a.sock");
  let sock_b = dir.path().join("b.sock");
  let sock_stall = dir.path().join("stall.sock");
  let sock_redir = dir.path().join("redir.sock");
  let sock_a_str = sock_a.to_str().unwrap().to_owned();
  let sock_b_str = sock_b.to_str().unwrap().to_owned();
  let sock_stall_str = sock_stall.to_str().unwrap().to_owned();
  let sock_redir_str = sock_redir.to_str().unwrap().to_owned();

  let tcp_hits = Arc::new(AtomicUsize::new(0));
  let tcp_hits_srv = Arc::clone(&tcp_hits);
  let tcp_target = RouteServer::new()
    .fallback(move |r| {
      tcp_hits_srv.fetch_add(1, Ordering::SeqCst);
      RouteAction::ok_close(format!("tcp:{}", r.path).as_bytes())
    })
    .spawn()
    .await;
  let (conns_a, shut_a, h_a) = spawn_uds_server(sock_a, "sock-a", None, false).await;
  let (conns_b, shut_b, h_b) = spawn_uds_server(sock_b, "sock-b", None, false).await;
  let (_conns_s, shut_s, h_s) = spawn_uds_server(sock_stall, "stall", None, true).await;
  let (_conns_r, shut_r, h_r) = spawn_uds_server(sock_redir, "redir", Some(tcp_target.url_for("/landed")), false).await;

  // 1. Validation errors (empty, NUL byte, proxy conflict)
  assert_eq!(validate_http_config(&HttpConfig::new().unix_socket("")).unwrap_err().path, "unix_socket");
  assert_eq!(validate_http_config(&HttpConfig::new().unix_socket("/tmp/bad\0.sock")).unwrap_err().path, "unix_socket");
  assert_eq!(validate_http_config(&HttpConfig::new().unix_socket(&sock_a_str).proxy(ProxyConfig::http("http://127.0.0.1:8080"))).unwrap_err().path, "unix_socket");

  // 2. GET, POST, keep-alive reuse, and pool isolation across two sockets
  let (ctx, http) = single_worker_http(HttpConfig::new().keep_alive(true));
  let r1 = http.get("http://localhost/ping").unix_socket(&sock_a_str).send().await.unwrap();
  assert!(r1.remote_addr().is_none());
  assert_eq!(r1.text().await.unwrap(), "sock-a:conn=1:GET:/ping:");
  let r2 = http.post("http://localhost/echo").unix_socket(&sock_a_str).body("hello-uds").send().await.unwrap();
  assert_eq!(r2.text().await.unwrap(), "sock-a:conn=1:POST:/echo:hello-uds");
  assert_eq!(conns_a.load(Ordering::SeqCst), 1, "keep-alive should reuse single UDS connection");

  // Same URL routed to socket B must not share socket A's pool
  let rb = http.get("http://localhost/ping").unix_socket(&sock_b_str).send().await.unwrap();
  assert_eq!(rb.text().await.unwrap(), "sock-b:conn=1:GET:/ping:");
  assert_eq!(conns_b.load(Ordering::SeqCst), 1);
  let ra2 = http.get("http://localhost/ping").unix_socket(&sock_a_str).send().await.unwrap();
  assert_eq!(ra2.text().await.unwrap(), "sock-a:conn=1:GET:/ping:");
  assert_eq!(conns_a.load(Ordering::SeqCst), 1);

  // Per-request validation errors through Http::request
  expect_err_code(http.get("http://localhost/x").unix_socket("").send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.get("http://localhost/x").unix_socket("/tmp/a\0b").send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.get("http://localhost/x").unix_socket(&sock_a_str).proxy(ProxyConfig::http("http://127.0.0.1:8080")).send().await, HttpErrorCode::ConfigError);

  // 3. SSRF enforcement: blocked when block_private_ips && !allow_loopback, allowed with allow_loopback
  let err_ssrf = http.get("http://localhost/ssrf").unix_socket(&sock_a_str).block_private_ips(true).send().await.unwrap_err();
  assert_ssrf_blocked(&err_ssrf);
  let ok_lb = http.get("http://localhost/ssrf").unix_socket(&sock_a_str).block_private_ips(true).allow_loopback(true).send().await.unwrap();
  assert_eq!(ok_lb.text().await.unwrap(), "sock-a:conn=2:GET:/ssrf:");

  // 4. Timeout & AbortSignal cancellation on stalled UDS server
  let err_to = http.get("http://localhost/slow").unix_socket(&sock_stall_str).headers_timeout(80).send().await.unwrap_err();
  assert_err_code(&err_to, HttpErrorCode::Timeout);
  let ac = AbortController::new();
  ac.abort();
  let err_ab = http.get("http://localhost/slow").unix_socket(&sock_stall_str).signal(ac.signal()).send().await.unwrap_err();
  assert_err_code(&err_ab, HttpErrorCode::Aborted);

  // 5. Cross-origin redirects from UDS fail closed without dialing TCP (301/302/303/307/308)
  for status in [301u16, 302, 303, 307, 308] {
    let err_cross = http.get(format!("http://uds.local/cross/{status}")).unix_socket(&sock_redir_str).redirect(RedirectMode::Follow).send().await.unwrap_err();
    assert_err_code(&err_cross, HttpErrorCode::RedirectError);
    assert!(err_cross.message().contains("unix_socket"), "unexpected message: {}", err_cross.message());
  }
  assert_eq!(tcp_hits.load(Ordering::SeqCst), 0, "cross-origin UDS redirects must never contact TCP target");

  // 6. Loopback protection under block_private_ips + allow_loopback still blocks cross-origin UDS redirect
  let err_lb_escape = http.get("http://uds.local/cross/302").unix_socket(&sock_redir_str).block_private_ips(true).allow_loopback(true).redirect(RedirectMode::Follow).send().await.unwrap_err();
  assert_err_code(&err_lb_escape, HttpErrorCode::RedirectError);
  assert_eq!(tcp_hits.load(Ordering::SeqCst), 0, "block_private_ips + allow_loopback must not allow UDS-to-loopback TCP escape");

  // 7. Same-origin redirects (relative & absolute) stay confined to the original Unix socket
  let r_same_rel = http.get("http://uds.local/same-rel").unix_socket(&sock_redir_str).redirect(RedirectMode::Follow).send().await.unwrap();
  assert_eq!(r_same_rel.status, 200);
  assert!(r_same_rel.text().await.unwrap().starts_with("redir:conn="));
  let r_same_abs = http.get("http://uds.local/same-abs").unix_socket(&sock_redir_str).redirect(RedirectMode::Follow).send().await.unwrap();
  assert_eq!(r_same_abs.status, 200);
  assert!(r_same_abs.text().await.unwrap().contains(":GET:/landed-uds:"));
  assert_eq!(tcp_hits.load(Ordering::SeqCst), 0, "same-origin UDS redirects must not dial TCP");

  // 8. RedirectMode::Manual still returns raw 3xx response with Location header intact
  let r_manual = http.get("http://uds.local/cross/302").unix_socket(&sock_redir_str).redirect(RedirectMode::Manual).send().await.unwrap();
  assert_eq!(r_manual.status, 302);
  assert_eq!(r_manual.headers.get("location"), Some(tcp_target.url_for("/landed").as_str()));
  assert_eq!(tcp_hits.load(Ordering::SeqCst), 0, "manual redirect mode must not follow to TCP");

  ctx.fiber().dispose().await.unwrap();
  for (s, h) in [(shut_a, h_a), (shut_b, h_b), (shut_s, h_s), (shut_r, h_r)] {
    s.notify_waiters();
    let _ = h.await;
  }
});

http_test!(http_version_policy_h1_only_strict_h2_h2c_tcp_uds_overrides_and_pool_isolation, {
  use cordis_http::{HttpVersionPolicy, ProxyConfig};
  use ntex::http::{HttpService, Request as NtexReq, Response as NtexResp, Version as NtexVer};

  struct H2cTestServer {
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<JoinHandle<()>>,
  }
  impl H2cTestServer {
    fn spawn_tcp() -> (Self, u16) {
      let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let port = listener.local_addr().unwrap().port();
      let (tx, rx) = std::sync::mpsc::channel();
      let thread = thread::Builder::new()
        .name("cordis-h2c-tcp-test".into())
        .spawn(move || {
          ntex::rt::System::new("cordis-h2c-tcp-test", ntex::rt::DefaultRuntime).block_on(async move {
            let srv = ntex::server::build()
              .workers(1)
              .disable_signals()
              .listen("h2c-tcp", listener, SharedCfg::default(), async |_| {
                HttpService::h2(async |mut req: NtexReq| -> Result<NtexResp, std::io::Error> {
                  let mut body = Vec::new();
                  while let Some(chunk) = req.payload().next().await {
                    let c = chunk.map_err(|e| std::io::Error::other(e.to_string()))?;
                    body.extend_from_slice(&c);
                  }
                  let proto = if req.version() == NtexVer::HTTP_2 { "HTTP/2.0" } else { "OTHER" };
                  let payload = format!("h2c-tcp:{proto}:{}:{}:{}", req.method(), req.path(), String::from_utf8_lossy(&body));
                  Ok(NtexResp::Ok().header("x-proto", proto).body(payload))
                })
              })
              .unwrap()
              .run();
            let _ = tx.send((srv.clone(), ntex::rt::System::current()));
            let _ = srv.await;
          });
        })
        .unwrap();
      let (server, system) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
      (Self { server, system, thread: Some(thread) }, port)
    }

    #[cfg(unix)]
    fn spawn_uds(path: &std::path::Path) -> Self {
      let _ = std::fs::remove_file(path);
      let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
      let (tx, rx) = std::sync::mpsc::channel();
      let thread = thread::Builder::new()
        .name("cordis-h2c-uds-test".into())
        .spawn(move || {
          ntex::rt::System::new("cordis-h2c-uds-test", ntex::rt::DefaultRuntime).block_on(async move {
            let srv = ntex::server::build()
              .workers(1)
              .disable_signals()
              .listen_uds("h2c-uds", listener, SharedCfg::default(), async |_| {
                HttpService::h2(async |mut req: NtexReq| -> Result<NtexResp, std::io::Error> {
                  let mut body = Vec::new();
                  while let Some(chunk) = req.payload().next().await {
                    let c = chunk.map_err(|e| std::io::Error::other(e.to_string()))?;
                    body.extend_from_slice(&c);
                  }
                  let proto = if req.version() == NtexVer::HTTP_2 { "HTTP/2.0" } else { "OTHER" };
                  let payload = format!("h2c-uds:{proto}:{}:{}:{}", req.method(), req.path(), String::from_utf8_lossy(&body));
                  Ok(NtexResp::Ok().header("x-proto", proto).body(payload))
                })
              })
              .unwrap()
              .run();
            let _ = tx.send((srv.clone(), ntex::rt::System::current()));
            let _ = srv.await;
          });
        })
        .unwrap();
      let (server, system) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
      Self { server, system, thread: Some(thread) }
    }

    async fn shutdown(mut self) {
      let _ = self.server.stop(false).await;
      self.system.stop();
      if let Some(t) = self.thread.take() {
        let _ = tokio::task::spawn_blocking(move || {
          let _ = t.join();
        })
        .await;
      }
    }
  }
  impl Drop for H2cTestServer {
    fn drop(&mut self) {
      drop(self.server.stop(false));
      self.system.stop();
      if let Some(t) = self.thread.take() {
        let _ = t.join();
      }
    }
  }

  // 1. Cleartext h2c (Http2PriorKnowledge) over TCP
  let (h2c_tcp, tcp_port) = H2cTestServer::spawn_tcp();
  let (ctx_h2c, http_h2c) = single_worker_http(HttpConfig::new().http2_prior_knowledge());
  let g_tcp = http_h2c.get(format!("http://127.0.0.1:{tcp_port}/hello")).send().await.unwrap();
  assert_eq!((g_tcp.status, g_tcp.version(), g_tcp.headers.get("x-proto")), (200, Some(HttpVersion::Http2), Some("HTTP/2.0")));
  assert_eq!(g_tcp.text().await.unwrap(), "h2c-tcp:HTTP/2.0:GET:/hello:");
  let p_tcp = http_h2c.post(format!("http://127.0.0.1:{tcp_port}/echo")).body("cleartext-h2c").send().await.unwrap();
  assert_eq!((p_tcp.status, p_tcp.version(), p_tcp.text().await.unwrap().as_str()), (200, Some(HttpVersion::Http2), "h2c-tcp:HTTP/2.0:POST:/echo:cleartext-h2c"));

  // Per-request Http2PriorKnowledge override on an Auto client
  let (ctx_auto, http_auto) = single_worker_http(HttpConfig::new());
  let ov_tcp = http_auto.get(format!("http://127.0.0.1:{tcp_port}/override")).http2_prior_knowledge().send().await.unwrap();
  assert_eq!((ov_tcp.status, ov_tcp.version(), ov_tcp.text().await.unwrap().as_str()), (200, Some(HttpVersion::Http2), "h2c-tcp:HTTP/2.0:GET:/override:"));

  // 2. Reject Http2Only on plaintext http:// URLs with ConfigError
  let err_plain_h2 = http_auto.get(format!("http://127.0.0.1:{tcp_port}/nope")).http2_only().send().await.unwrap_err();
  assert_err_code(&err_plain_h2, HttpErrorCode::ConfigError);

  // 3. Reject Http2PriorKnowledge through non-CONNECT plaintext HTTP proxy with ConfigError
  let err_proxy_h2c = http_auto.get(format!("http://127.0.0.1:{tcp_port}/via-proxy")).proxy(ProxyConfig::http("http://127.0.0.1:8080")).http2_prior_knowledge().send().await.unwrap_err();
  assert_err_code(&err_proxy_h2c, HttpErrorCode::ConfigError);

  // 4. Cleartext h2c (Http2PriorKnowledge) over Unix socket
  #[cfg(unix)]
  {
    let dir = TempDir::new("cordis-h2c-uds");
    let sock = dir.path().join("h2c.sock");
    let sock_str = sock.to_str().unwrap().to_owned();
    let h2c_uds = H2cTestServer::spawn_uds(&sock);
    let g_uds = http_auto.get("http://localhost/uds-ping").unix_socket(&sock_str).http2_prior_knowledge().send().await.unwrap();
    assert_eq!((g_uds.status, g_uds.version(), g_uds.remote_addr()), (200, Some(HttpVersion::Http2), None));
    assert_eq!(g_uds.text().await.unwrap(), "h2c-uds:HTTP/2.0:GET:/uds-ping:");
    let p_uds = http_auto.post("http://localhost/uds-echo").unix_socket(&sock_str).http_version(HttpVersionPolicy::Http2PriorKnowledge).body("uds-h2c-body").send().await.unwrap();
    assert_eq!((p_uds.status, p_uds.version(), p_uds.text().await.unwrap().as_str()), (200, Some(HttpVersion::Http2), "h2c-uds:HTTP/2.0:POST:/uds-echo:uds-h2c-body"));
    // Reject Http2Only on plaintext UDS http://
    let err_uds_h2 = http_auto.get("http://localhost/uds-nope").unix_socket(&sock_str).http2_only().send().await.unwrap_err();
    assert_err_code(&err_uds_h2, HttpErrorCode::ConfigError);
    h2c_uds.shutdown().await;
  }

  ctx_h2c.fiber().dispose().await.unwrap();
  ctx_auto.fiber().dispose().await.unwrap();
  h2c_tcp.shutdown().await;

  // 5. TLS ALPN: Http1Only, strict Http2Only (success + rejection on H1-only & no-ALPN servers), per-request overrides, and pool isolation
  #[cfg(feature = "tls")]
  {
    let srv_both = TestH2Server::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
    let srv_h1_only = TestH2Server::spawn(vec![b"http/1.1".to_vec()], 1);
    let mut no_alpn_cfg = (*build_default_tls_server_config()).clone();
    no_alpn_cfg.alpn_protocols.clear();
    let srv_no_alpn = spawn_tls_raw_server(Arc::new(no_alpn_cfg), |stream| {
      use std::io::Read;
      let mut buf = [0u8; 512];
      let _ = stream.read(&mut buf);
      let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nHTTP/1.1");
    })
    .await;
    let url_both = format!("https://127.0.0.1:{}/version", srv_both.port);

    // Single-worker transport with keep_alive enabled to verify pool isolation across policies on the same authority
    let (ctx_tls, http_tls) = http_with_ntex(HttpConfig::new().keep_alive(true), NtexTransportConfig::new().workers(1).pool_limit(16).tls(test_tls_config()));

    // Auto negotiates HTTP/2
    let r_auto = http_tls.get(&url_both).send().await.unwrap();
    assert_eq!((r_auto.status, r_auto.version(), r_auto.headers.get("x-proto")), (200, Some(HttpVersion::Http2), Some("HTTP/2.0")));

    // Per-request Http1Only on same URL must NOT reuse pooled H2 connection; negotiates HTTP/1.1
    let r_h1 = http_tls.get(&url_both).http1_only().send().await.unwrap();
    assert_eq!((r_h1.status, r_h1.version(), r_h1.headers.get("x-proto")), (200, Some(HttpVersion::Http11), Some("HTTP/1.1")));

    // Per-request Http2Only on same URL must NOT reuse pooled H1 connection; negotiates HTTP/2
    let r_h2 = http_tls.get(&url_both).http2_only().send().await.unwrap();
    assert_eq!((r_h2.status, r_h2.version(), r_h2.headers.get("x-proto")), (200, Some(HttpVersion::Http2), Some("HTTP/2.0")));

    // Back to Http1Only again -> still HTTP/1.1
    let r_h1_again = http_tls.get(&url_both).http_version(HttpVersionPolicy::Http1Only).send().await.unwrap();
    assert_eq!((r_h1_again.status, r_h1_again.version(), r_h1_again.headers.get("x-proto")), (200, Some(HttpVersion::Http11), Some("HTTP/1.1")));

    // Client-level Http1Only overridden per-request to Http2Only
    let http_h1_client = http_tls.extend(HttpConfig::new().http1_only());
    let r_client_h1 = http_h1_client.get(&url_both).send().await.unwrap();
    assert_eq!((r_client_h1.status, r_client_h1.version()), (200, Some(HttpVersion::Http11)));
    let r_client_ov_h2 = http_h1_client.get(&url_both).http2_only().send().await.unwrap();
    assert_eq!((r_client_ov_h2.status, r_client_ov_h2.version()), (200, Some(HttpVersion::Http2)));

    // Strict Http2Only fails against an HTTP/1.1-only TLS server (ALPN mismatch)
    let err_h1_srv = http_tls.get(format!("https://127.0.0.1:{}/version", srv_h1_only.port)).http2_only().send().await.unwrap_err();
    assert!(matches!(err_h1_srv.code(), Some(HttpErrorCode::TlsProtocolError | HttpErrorCode::ProtocolError)), "expected TLS/protocol error for Http2Only against H1-only server, got {err_h1_srv:?}");

    // Strict Http2Only fails against a TLS server that omits ALPN (verifies post-handshake HttpProtocol::Http2 check)
    let err_no_alpn = http_tls.get(format!("https://127.0.0.1:{}/version", srv_no_alpn.port())).http2_only().send().await.unwrap_err();
    assert_err_code(&err_no_alpn, HttpErrorCode::ProtocolError);

    // Http2PriorKnowledge also enforces h2 ALPN over TLS: succeeds against TLS h2 and fails with ProtocolError against TLS without ALPN
    let r_pk_tls = http_tls.get(&url_both).http2_prior_knowledge().send().await.unwrap();
    assert_eq!((r_pk_tls.status, r_pk_tls.version(), r_pk_tls.headers.get("x-proto")), (200, Some(HttpVersion::Http2), Some("HTTP/2.0")));
    let err_pk_no_alpn = http_tls.get(format!("https://127.0.0.1:{}/version", srv_no_alpn.port())).http2_prior_knowledge().send().await.unwrap_err();
    assert_err_code(&err_pk_no_alpn, HttpErrorCode::ProtocolError);
    let err_pk_h1_srv = http_tls.get(format!("https://127.0.0.1:{}/version", srv_h1_only.port)).http2_prior_knowledge().send().await.unwrap_err();
    assert!(
      matches!(err_pk_h1_srv.code(), Some(HttpErrorCode::TlsProtocolError | HttpErrorCode::ProtocolError)),
      "expected TLS/protocol error for Http2PriorKnowledge against H1-only server, got {err_pk_h1_srv:?}"
    );

    // Meanwhile Http1Only succeeds against both H1-only and no-ALPN servers
    let ok_h1_srv = http_tls.get(format!("https://127.0.0.1:{}/version", srv_h1_only.port)).http1_only().send().await.unwrap();
    assert_eq!((ok_h1_srv.status, ok_h1_srv.version()), (200, Some(HttpVersion::Http11)));
    let ok_no_alpn = http_tls.get(format!("https://127.0.0.1:{}/version", srv_no_alpn.port())).http1_only().send().await.unwrap();
    assert_eq!((ok_no_alpn.status, ok_no_alpn.version()), (200, Some(HttpVersion::Http11)));

    ctx_tls.fiber().dispose().await.unwrap();
    srv_both.shutdown().await;
    srv_h1_only.shutdown().await;
    drop(srv_no_alpn);
  }
});

http_test!(worker_backpressure_bounds_in_flight_and_honors_abort_and_timeout, {
  let active = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
  let release = Arc::new(Notify::new());
  let (a_s, p_s, rel_s) = (Arc::clone(&active), Arc::clone(&peak), Arc::clone(&release));
  let srv = spawn_raw_server(move |mut tcp| {
    let (active, peak, tx, rel) = (Arc::clone(&a_s), Arc::clone(&p_s), entered_tx.clone(), Arc::clone(&rel_s));
    async move {
      let mut buf = [0u8; 1024];
      if AsyncReadExt::read(&mut tcp, &mut buf).await.unwrap_or(0) == 0 {
        return;
      }
      let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
      peak.fetch_max(cur, Ordering::SeqCst);
      let _ = tx.send(());
      let n = rel.notified();
      tokio::pin!(n);
      n.as_mut().enable();
      n.await;
      active.fetch_sub(1, Ordering::SeqCst);
      let _ = AsyncWriteExt::write_all(&mut tcp, &http_ok_response(b"ok", false)).await;
    }
  })
  .await;
  let (ctx, http) = http_with_ntex(HttpConfig::new().keep_alive(false), NtexTransportConfig::new().workers(1).worker_queue_capacity(2).max_in_flight_per_worker(2));
  let url = format!("http://127.0.0.1:{}/bp", srv.port());

  // Saturate max_in_flight_per_worker = 2
  let mut in_flight_futs = Vec::new();
  for _ in 0..2 {
    let h = http.clone();
    let u = url.clone();
    in_flight_futs.push(tokio::spawn(async move { h.get(&u).send().await }));
  }
  for _ in 0..2 {
    timed(entered_rx.recv(), "in-flight reach server").await.unwrap();
  }
  assert_eq!(peak.load(Ordering::SeqCst), 2);

  // Fill worker_queue_capacity = 2 (one normal, one with AbortSignal)
  let h_q1 = http.clone();
  let u_q1 = url.clone();
  let q1 = tokio::spawn(async move { h_q1.get(&u_q1).send().await });
  let queued_ac = AbortController::new();
  let h_q2 = http.clone();
  let u_q2 = url.clone();
  let q2_sig = queued_ac.signal();
  let q2 = tokio::spawn(async move { h_q2.get(&u_q2).signal(q2_sig).send().await });

  // Yield until queued requests enter the bounded channel
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }

  // Backpressured callers: one cancelled by AbortSignal, one cancelled by headers_timeout
  let bp_ac = AbortController::new();
  let bp_sig = bp_ac.signal();
  let h_bp1 = http.clone();
  let u_bp1 = url.clone();
  let bp1 = tokio::spawn(async move { h_bp1.get(&u_bp1).signal(bp_sig).send().await });
  let bp2_err = timed(http.get(&url).headers_timeout(60).send(), "backpressure timeout").await.unwrap_err();
  assert_err_code(&bp2_err, HttpErrorCode::Timeout);

  bp_ac.abort_with_reason("bp-cancelled");
  let bp1_err = timed(bp1, "bp1 abort").await.unwrap().unwrap_err();
  assert_err_code(&bp1_err, HttpErrorCode::Aborted);

  queued_ac.abort_with_reason("queued-cancelled");
  let q2_err = timed(q2, "q2 abort").await.unwrap().unwrap_err();
  assert_err_code(&q2_err, HttpErrorCode::Aborted);

  assert!(peak.load(Ordering::SeqCst) <= 2, "in-flight exceeded max_in_flight_per_worker: {}", peak.load(Ordering::SeqCst));

  // Release blocked requests; in-flight + remaining queued request all complete cleanly
  release.notify_waiters();
  for f in in_flight_futs {
    assert_eq!(timed(f, "in-flight done").await.unwrap().unwrap().text().await.unwrap(), "ok");
  }
  // q1 starts now; wait for it to reach server and release it
  timed(entered_rx.recv(), "q1 reach server").await.unwrap();
  release.notify_waiters();
  assert_eq!(timed(q1, "q1 done").await.unwrap().unwrap().text().await.unwrap(), "ok");
  assert!(peak.load(Ordering::SeqCst) <= 2, "peak in-flight must stay <= 2, got {}", peak.load(Ordering::SeqCst));
  ctx.fiber().dispose().await.unwrap();
});

http_test!(replayable_bytes_body_normalized_once_across_failover_and_stale_retry, {
  // O(1) pointer reuse on NativeBytes replayable clone
  let nb = RequestBody::native_bytes(ntex::util::Bytes::from(vec![b'z'; 4096]));
  let nb_clone = nb.try_clone_replayable().expect("replayable");
  assert_eq!(nb.as_bytes().unwrap().as_ptr(), nb_clone.as_bytes().unwrap().as_ptr());

  // Failover + stale-connection retry with RequestBody::Bytes payload
  let payload = Bytes::from(vec![b'A'; 16 * 1024]);
  let conn_seq = Arc::new(AtomicUsize::new(0));
  let cs = Arc::clone(&conn_seq);
  let live = spawn_raw_server(move |mut tcp| {
    let idx = cs.fetch_add(1, Ordering::SeqCst);
    async move {
      use tokio::io::{AsyncReadExt, AsyncWriteExt};
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      let mut req_idx = 0usize;
      loop {
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
          let n = tcp.read(&mut tmp).await.unwrap_or(0);
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&tmp[..n]);
        }
        let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head_str = String::from_utf8_lossy(&buf[..head_end]);
        let cl = head_str.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok())).unwrap_or(0);
        while buf.len() < head_end + cl {
          let n = tcp.read(&mut tmp).await.unwrap_or(0);
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[head_end..head_end + cl].to_vec();
        buf.drain(..head_end + cl);
        // On first connection's second request, drop connection to force stale-connection retry
        if idx == 0 && req_idx == 1 {
          return;
        }
        req_idx += 1;
        if tcp.write_all(&http_ok_response(&body, true)).await.is_err() {
          return;
        }
      }
    }
  })
  .await;

  // Bind and immediately drop a TCP listener to get an unreachable port for failover
  let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let dead_addr = dead_listener.local_addr().unwrap();
  drop(dead_listener);

  let (ctx, http) = single_worker_http(HttpConfig::new().keep_alive(true));
  // 1) Failover from dead_addr -> live.addr() with RequestBody::Bytes
  let r1 = timed(http.put("http://replay.test/echo").pinned_addrs(vec![dead_addr, live.addr()]).body(RequestBody::bytes(payload.clone())).send(), "failover put").await.unwrap();
  assert_eq!((r1.status, r1.bytes().await.unwrap()), (200, payload.clone()));

  // 2) Stale-connection retry on live.addr() with RequestBody::Bytes
  let r2 = timed(http.put("http://replay.test/echo").pinned_addrs(vec![live.addr()]).body(RequestBody::bytes(payload.clone())).send(), "stale retry put").await.unwrap();
  assert_eq!((r2.status, r2.bytes().await.unwrap()), (200, payload));
  assert!(conn_seq.load(Ordering::SeqCst) >= 2, "expected stale retry to open a fresh connection");
  ctx.fiber().dispose().await.unwrap();
});

http_test!(streaming_transport_close_close_async_and_drop_report_network_error_instead_of_clean_eof, {
  let release_servers = Arc::new(Notify::new());
  let bp_filled = Arc::new(Notify::new());
  let rel_s = Arc::clone(&release_servers);
  let bp_s = Arc::clone(&bp_filled);
  let server = spawn_raw_server(move |mut tcp| {
    let rel = Arc::clone(&rel_s);
    let bp = Arc::clone(&bp_s);
    async move {
      let mut buf = [0u8; 1024];
      let n = tcp.read(&mut buf).await.unwrap_or(0);
      if n == 0 {
        return;
      }
      let req_line = String::from_utf8_lossy(&buf[..n]);
      let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if tcp.write_all(head).await.is_err() {
        return;
      }
      if req_line.contains("/backpressure") {
        let chunk = vec![b'x'; 4096];
        let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
        frame.extend_from_slice(&chunk);
        frame.extend_from_slice(b"\r\n");
        for i in 0..48 {
          if tcp.write_all(&frame).await.is_err() {
            return;
          }
          if i == 24 {
            let _ = tcp.flush().await;
            bp.notify_one();
          }
        }
        let _ = tcp.flush().await;
      } else {
        if tcp.write_all(b"b\r\nfirst-chunk\r\n").await.is_err() {
          return;
        }
        let _ = tcp.flush().await;
      }
      rel.notified().await;
    }
  })
  .await;

  let stall_url = format!("http://{}/stall", server.addr());
  let bp_url = format!("http://{}/backpressure", server.addr());

  // 1) NtexHttpTransport::close() mid-stream returns NetworkError instead of clean EOF
  {
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let resp = timed(transport.fetch(Url::parse(&stall_url).unwrap(), direct_fetch_init(None, false, true, Some(false))), "fetch stall close").await.unwrap();
    let mut stream = resp.stream();
    assert_eq!(&timed(stream.next(), "first chunk close").await.unwrap().unwrap()[..], b"first-chunk");
    let t_close = Arc::clone(&transport);
    timed(tokio::task::spawn_blocking(move || t_close.close()), "transport close").await.unwrap();
    let err = timed(stream.next(), "eof error after close").await.expect("expected error, got clean EOF").unwrap_err();
    assert_err_code(&err, HttpErrorCode::NetworkError);
    assert_eq!(err.method(), Some("GET"));
    assert_eq!(err.url(), Some(stall_url.as_str()));
    assert!(err.message().contains("transport closed"), "unexpected error: {}", err.message());
  }

  // 2) NtexHttpTransport::close_async() mid-stream returns NetworkError instead of clean EOF
  {
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let resp = timed(transport.fetch(Url::parse(&stall_url).unwrap(), direct_fetch_init(None, false, true, Some(false))), "fetch stall close_async").await.unwrap();
    let mut stream = resp.stream();
    assert_eq!(&timed(stream.next(), "first chunk close_async").await.unwrap().unwrap()[..], b"first-chunk");
    timed(transport.close_async(), "transport close_async").await;
    let err = timed(stream.next(), "eof error after close_async").await.expect("expected error, got clean EOF").unwrap_err();
    assert_err_code(&err, HttpErrorCode::NetworkError);
    assert_eq!(err.method(), Some("GET"));
    assert_eq!(err.url(), Some(stall_url.as_str()));
  }

  // 3) Drop under full-channel backpressure drains queued chunks and then returns NetworkError
  {
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let resp = timed(transport.fetch(Url::parse(&bp_url).unwrap(), direct_fetch_init(None, false, true, Some(false))), "fetch backpressure").await.unwrap();
    timed(bp_filled.notified(), "wait backpressure fill").await;
    drop(transport);
    let mut stream = resp.stream();
    let mut received_bytes = 0usize;
    let mut terminal_err = None;
    while let Some(item) = timed(stream.next(), "drain backpressure stream").await {
      match item {
        Ok(b) => received_bytes += b.len(),
        Err(e) => {
          terminal_err = Some(e);
          break;
        }
      }
    }
    assert!(received_bytes > 0, "expected already-buffered chunks to drain before error");
    let err = terminal_err.expect("expected NetworkError after Drop under backpressure, got clean EOF");
    assert_err_code(&err, HttpErrorCode::NetworkError);
    assert_eq!(err.method(), Some("GET"));
    assert_eq!(err.url(), Some(bp_url.as_str()));
  }

  release_servers.notify_waiters();
});

http_test!(tcp_socket_options_local_address_binding_and_family_mismatch, {
  use cordis_http::TcpKeepaliveConfig;

  let observed_peer_ip = Arc::new(std::sync::Mutex::new(None::<IpAddr>));
  let peer_ip_s = Arc::clone(&observed_peer_ip);
  let server = spawn_raw_server(move |mut sock| {
    let peer_ip_s = Arc::clone(&peer_ip_s);
    async move {
      let peer = sock.peer_addr().unwrap().ip();
      *peer_ip_s.lock().unwrap() = Some(peer);
      let mut leftover = Vec::new();
      if read_http_request(&mut sock, &mut leftover).await.is_some() {
        let _ = write_http_ok(&mut sock, b"bound-ok", false).await;
      }
    }
  })
  .await;

  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
  let (_ctx, http) = single_worker_http(HttpConfig::new().local_address(v4));
  let body = timed(get_text(&http, &server.url_for("/bound")), "bound local_address request").await;
  assert_eq!(body, "bound-ok");
  assert_eq!(*observed_peer_ip.lock().unwrap(), Some(v4));

  // IPv4 local_address must cleanly reject an IPv6-only target without hanging (literal URL)
  let err_lit = timed(http.get("http://[::1]:1/v6-only").send(), "ipv4 local_address vs ipv6 literal").await.unwrap_err();
  assert_err_code(&err_lit, HttpErrorCode::NetworkError);
  assert!(err_lit.message().contains("local_address"), "expected address family mismatch error, got: {}", err_lit.message());

  // IPv4 local_address must also cleanly reject IPv6-only pinned addresses without hanging
  let err_pinned =
    timed(http.get("http://example.invalid/v6-pinned").pinned_addrs(vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 80)]).send(), "ipv4 local_address vs ipv6 pinned").await.unwrap_err();
  assert_err_code(&err_pinned, HttpErrorCode::NetworkError);
  assert!(err_pinned.message().contains("local_address"), "expected address family mismatch error, got: {}", err_pinned.message());

  // Mixed IPv6 + IPv4 pinned_addrs with IPv4 local_address must filter out IPv6 and succeed via IPv4
  *observed_peer_ip.lock().unwrap() = None;
  let mixed_pinned = vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1), server.addr()];
  let mixed_resp = timed(http.get("http://mixed.example.invalid/bound").pinned_addrs(mixed_pinned).send(), "mixed v6+v4 pinned with v4 local_address").await.unwrap();
  assert_eq!(mixed_resp.text().await.unwrap(), "bound-ok");
  assert_eq!(*observed_peer_ip.lock().unwrap(), Some(v4));

  // Unbindable local_address (RFC 5737 TEST-NET-1) must fail cleanly with NetworkError
  let unbindable = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
  let err_unbind = timed(http.get(server.url_for("/bound")).local_address(unbindable).send(), "unbindable local_address").await.unwrap_err();
  assert_err_code(&err_unbind, HttpErrorCode::NetworkError);

  // NtexTransportConfig default local_address propagates and invalid keepalive is rejected
  let (_ctx_t, http_t) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).local_address(v4));
  *observed_peer_ip.lock().unwrap() = None;
  assert_eq!(timed(get_text(&http_t, &server.url_for("/transport-default")), "transport default local_address").await, "bound-ok");
  assert_eq!(*observed_peer_ip.lock().unwrap(), Some(v4));

  let err_t = NtexHttpTransport::with_config(NtexTransportConfig::new().tcp_keepalive(TcpKeepaliveConfig::new(Duration::ZERO))).err().unwrap();
  assert_err_code(&err_t, HttpErrorCode::ConfigError);
});

http_test!(tcp_socket_options_nodelay_keepalive_and_per_request_validation, {
  use cordis_http::TcpKeepaliveConfig;

  let server = RouteServer::new().ok("/ping", b"pong").spawn().await;
  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
  let ka = TcpKeepaliveConfig::new(Duration::from_secs(30)).interval(Duration::from_secs(10)).retries(3);

  let (_ctx, http) = single_worker_http(HttpConfig::new().local_address(v4).tcp_nodelay(true).tcp_keepalive(ka));
  assert_eq!(timed(get_text(&http, &server.url_for("/ping")), "combined tcp options").await, "pong");

  // Per-request overrides via RequestBuilder and RequestConfig
  let resp_nodelay = timed(http.get(server.url_for("/ping")).tcp_nodelay(false).send(), "per-request tcp_nodelay(false)").await.unwrap();
  assert_eq!(resp_nodelay.text().await.unwrap(), "pong");
  let resp_ka = timed(http.request(&server.url_for("/ping"), req().tcp_keepalive(TcpKeepaliveConfig::new(Duration::from_secs(15)))), "per-request tcp_keepalive").await.unwrap();
  assert_eq!(resp_ka.text().await.unwrap(), "pong");

  // Per-request invalid tcp_keepalive is rejected even when base config is valid
  let err_ka = http.get(server.url_for("/ping")).tcp_keepalive(TcpKeepaliveConfig::new(Duration::ZERO)).send().await.unwrap_err();
  assert_err_code(&err_ka, HttpErrorCode::ConfigError);

  // Per-request local_address combined with base unix_socket is rejected
  #[cfg(unix)]
  {
    let (_ctx_u, http_u) = single_worker_http(HttpConfig::new().unix_socket("/tmp/cordis-nonexistent-test.sock"));
    let err_uds = http_u.get("http://localhost/test").local_address(v4).send().await.unwrap_err();
    assert_err_code(&err_uds, HttpErrorCode::ConfigError);
    assert!(err_uds.message().contains("local_address"), "unexpected error: {}", err_uds.message());
  }
});

http_test!(tcp_socket_options_pool_isolation, {
  use cordis_http::TcpKeepaliveConfig;

  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);

  // 1) Different tcp_nodelay values must not share a pooled connection
  let srv_nodelay = RouteServer::new().ok("/pool", b"ok").spawn().await;
  let (_ctx1, http1) = single_worker_http(HttpConfig::new().keep_alive(true));
  assert_eq!(timed(http1.get(srv_nodelay.url_for("/pool")).tcp_nodelay(true).send(), "nodelay true #1").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_nodelay.accepted_conns(), 1);
  assert_eq!(timed(http1.get(srv_nodelay.url_for("/pool")).tcp_nodelay(true).send(), "nodelay true #2").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_nodelay.accepted_conns(), 1, "same tcp_nodelay should reuse pooled connection");
  assert_eq!(timed(http1.get(srv_nodelay.url_for("/pool")).tcp_nodelay(false).send(), "nodelay false").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_nodelay.accepted_conns(), 2, "different tcp_nodelay must not share pooled connection");

  // 2) Different local_address and tcp_keepalive values must not share a pooled connection
  let srv_local = RouteServer::new().ok("/pool", b"ok").spawn().await;
  let (_ctx2, http2) = single_worker_http(HttpConfig::new().keep_alive(true));
  assert_eq!(timed(http2.get(srv_local.url_for("/pool")).send(), "default local_address").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_local.accepted_conns(), 1);
  assert_eq!(timed(http2.get(srv_local.url_for("/pool")).local_address(v4).send(), "bound local_address #1").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_local.accepted_conns(), 2, "different local_address must not share pooled connection");
  assert_eq!(timed(http2.get(srv_local.url_for("/pool")).local_address(v4).send(), "bound local_address #2").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_local.accepted_conns(), 2, "same local_address should reuse pooled connection");
  assert_eq!(timed(http2.get(srv_local.url_for("/pool")).tcp_keepalive(TcpKeepaliveConfig::new(Duration::from_secs(30))).send(), "keepalive pool").await.unwrap().text().await.unwrap(), "ok");
  assert_eq!(srv_local.accepted_conns(), 3, "different tcp_keepalive must not share pooled connection");

  // 3) Multi-address pinned_addrs (PreconnectMap path) must also isolate across TcpSocketOptions
  let srv_pre1 = RouteServer::new().ok("/pre", b"pre-ok").spawn().await;
  let srv_pre2 = RouteServer::new().ok("/pre", b"pre-ok").spawn().await;
  let addrs = vec![srv_pre1.addr(), srv_pre2.addr()];
  let total_pre = || srv_pre1.accepted_conns() + srv_pre2.accepted_conns();
  let (_ctx3, http3) = single_worker_http(HttpConfig::new().keep_alive(true));

  assert_eq!(timed(http3.get("http://pre.example.invalid/pre").pinned_addrs(addrs.clone()).tcp_nodelay(true).send(), "preconnect nodelay true #1").await.unwrap().text().await.unwrap(), "pre-ok");
  let after_1 = total_pre();
  assert!(after_1 >= 1);
  assert_eq!(timed(http3.get("http://pre.example.invalid/pre").pinned_addrs(addrs.clone()).tcp_nodelay(true).send(), "preconnect nodelay true #2").await.unwrap().text().await.unwrap(), "pre-ok");
  assert_eq!(total_pre(), after_1, "same TcpSocketOptions on multi-addr pinned request should reuse pooled connection");
  assert_eq!(timed(http3.get("http://pre.example.invalid/pre").pinned_addrs(addrs.clone()).tcp_nodelay(false).send(), "preconnect nodelay false").await.unwrap().text().await.unwrap(), "pre-ok");
  let after_nodelay_false = total_pre();
  assert!(after_nodelay_false > after_1, "different tcp_nodelay must not reuse preconnected/pooled socket");
  assert_eq!(timed(http3.get("http://pre.example.invalid/pre").pinned_addrs(addrs.clone()).local_address(v4).send(), "preconnect local_address").await.unwrap().text().await.unwrap(), "pre-ok");
  let after_local = total_pre();
  assert!(after_local > after_nodelay_false, "different local_address must not reuse preconnected/pooled socket");
  assert_eq!(
    timed(
      http3.get("http://pre.example.invalid/pre").pinned_addrs(addrs).tcp_keepalive(TcpKeepaliveConfig::new(Duration::from_secs(30)).interval(Duration::from_secs(10)).retries(3)).send(),
      "preconnect tcp_keepalive"
    )
    .await
    .unwrap()
    .text()
    .await
    .unwrap(),
    "pre-ok"
  );
  assert!(total_pre() > after_local, "different tcp_keepalive must not reuse preconnected/pooled socket");
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(worker_local_l1_custom_dns_sharing_aba_reuse_and_eviction, {
  use cordis_http::{DnsResolveFuture, DnsResolver};

  struct CountingHostResolver {
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
  }
  impl DnsResolver for CountingHostResolver {
    fn resolve(&self, _host: &str, _port: u16) -> DnsResolveFuture {
      self.calls.fetch_add(1, Ordering::Relaxed);
      let addr = self.addr;
      Box::pin(async move { Ok(vec![addr]) })
    }
  }

  let srv_a = RouteServer::new().ok("/id", b"srv-a").spawn().await;
  let srv_b = RouteServer::new().ok("/id", b"srv-b").spawn().await;

  // 1. Multi-worker custom DNS sharing: 4 workers share one SsrfDnsCache via L2 while hitting L1 on steady state.
  let calls = Arc::new(AtomicUsize::new(0));
  let shared_resolver: Arc<dyn DnsResolver> = Arc::new(CountingHostResolver { addr: srv_a.addr(), calls: Arc::clone(&calls) });
  let (ctx, http) = http_with_ntex(HttpConfig::new().dns_resolver(Arc::clone(&shared_resolver)), NtexTransportConfig::new().workers(4));

  // Send requests to the same hostname across multiple ports/paths and distinct hostnames; each distinct host resolves once.
  for _ in 0..8 {
    assert_eq!(timed(http.get("http://shared-host.l1.test/id").send(), "shared host").await.unwrap().text().await.unwrap(), "srv-a");
  }
  assert_eq!(calls.load(Ordering::Relaxed), 1, "shared custom DnsResolver must share SsrfDnsCache across workers");

  // Two distinct hostnames hashing across workers also resolve once each.
  for i in 0..12 {
    let url = format!("http://worker-spread-{i}.l1.test/id");
    assert_eq!(timed(http.get(&url).send(), "spread first").await.unwrap().text().await.unwrap(), "srv-a");
    assert_eq!(timed(http.get(&url).send(), "spread second").await.unwrap().text().await.unwrap(), "srv-a");
  }
  assert_eq!(calls.load(Ordering::Relaxed), 1 + 12, "repeated hits on worker-local L1 must not trigger extra upstream resolves");

  // 2. Resolver rotation / ABA pointer reuse safety: dropping a resolver and creating a new one at potentially reused address.
  for round in 0..16usize {
    let target = if round % 2 == 0 { (srv_a.addr(), "srv-a") } else { (srv_b.addr(), "srv-b") };
    let r: Arc<dyn DnsResolver> = Arc::new(CountingHostResolver { addr: target.0, calls: Arc::new(AtomicUsize::new(0)) });
    let body = timed(http.get("http://aba-host.l1.test/id").dns_resolver(r).send(), "aba round").await.unwrap().text().await.unwrap();
    assert_eq!(body, target.1, "new resolver must never reuse stale L1/L2 cache entry on round {round}");
  }

  // 3. Clean L1 eviction when more than 64 (CUSTOM_DNS_CACHE_CAPACITY) distinct resolvers are active.
  let mut resolvers: Vec<Arc<dyn DnsResolver>> = Vec::with_capacity(72);
  for i in 0..72usize {
    let addr = if i % 2 == 0 { srv_a.addr() } else { srv_b.addr() };
    let expected = if i % 2 == 0 { "srv-a" } else { "srv-b" };
    let r: Arc<dyn DnsResolver> = Arc::new(CountingHostResolver { addr, calls: Arc::new(AtomicUsize::new(0)) });
    let body = timed(http.get("http://evict-host.l1.test/id").dns_resolver(Arc::clone(&r)).send(), "evict fill").await.unwrap().text().await.unwrap();
    assert_eq!(body, expected);
    resolvers.push(r);
  }
  // Re-probe the first resolver after L1 eviction (>64 capacity); it must still resolve cleanly.
  let body0 = timed(http.get("http://evict-host.l1.test/id").dns_resolver(Arc::clone(&resolvers[0])).send(), "evict reprobe").await.unwrap().text().await.unwrap();
  assert_eq!(body0, "srv-a");

  ctx.fiber().dispose().await.unwrap();
});

http_test!(happy_eyeballs_race_works_without_tls_feature, {
  let addrs = [SocketAddr::from(([127, 0, 0, 1], 19001)), SocketAddr::from(([127, 0, 0, 1], 19002))];
  let (winner, tag) = cordis_http::happy_eyeballs_race(
    &addrs,
    Duration::from_millis(5),
    |addr| async move { if addr.port() == 19001 { Err::<&'static str, &'static str>("first-failed") } else { Ok("second-won") } },
    || "empty",
  )
  .await
  .unwrap();
  assert_eq!(winner, addrs[1]);
  assert_eq!(tag, "second-won");
});
