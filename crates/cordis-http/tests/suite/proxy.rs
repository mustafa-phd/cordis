use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
  DnsCacheConfig, Http, HttpConfig, HttpError, HttpErrorCode, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RedirectMode, RequestBody, RequestConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache,
  validate_http_config,
};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use url::Url;

use crate::common::{read_chunked_wire_step, read_http_head, read_http_request, spawn_raw_server, spawn_raw_server_at};

fn single_worker_proxy_http(proxy_port: u16) -> (Context, Http) {
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let cfg = HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://127.0.0.1:{proxy_port}")));
  let http = Http::register_with(&ctx, cfg, fs, transport).unwrap();
  (ctx, http)
}

// ============================================================================
// Proxy config, NoProxy matching & validation
// ============================================================================

#[test]
fn validate_http_config_rejects_invalid_proxy() {
  let bad_url = HttpConfig::default().with_proxy(ProxyConfig::http("not a url"));
  let err = validate_http_config(&bad_url).unwrap_err();
  assert_eq!(err.path, "proxy.http_proxy");

  let bad_scheme = HttpConfig::default().with_proxy(ProxyConfig::https("socks5://user:supersecret@127.0.0.1:1080"));
  let err = validate_http_config(&bad_scheme).unwrap_err();
  assert_eq!(err.path, "proxy.https_proxy");
  assert!(!err.message.contains("supersecret"), "password leaked in validation error: {}", err.message);

  let bad_all_scheme = HttpConfig::default().with_proxy(ProxyConfig::all("ftp://127.0.0.1:21"));
  let err = validate_http_config(&bad_all_scheme).unwrap_err();
  assert_eq!(err.path, "proxy.all_proxy");

  let valid = HttpConfig::default().with_proxy(ProxyConfig::http("http://user:pass@127.0.0.1:8080").with_https_proxy("http://127.0.0.1:8443"));
  assert!(validate_http_config(&valid).is_ok());
}

#[test]
fn proxy_config_from_env_and_scheme_precedence_and_redaction() {
  let _ = ProxyConfig::from_env();

  let env_map: HashMap<&str, &str> = HashMap::from([
    ("http_proxy", "http://alice:top-secret-pw@proxy-http.local:8080"),
    ("HTTPS_PROXY", "http://bob:https-secret@proxy-https.local:8443"),
    ("ALL_PROXY", "http://all-user:all-secret@proxy-all.local:9000"),
  ]);
  let cfg = ProxyConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()));
  assert_eq!(cfg.http_proxy.as_deref(), Some("http://alice:top-secret-pw@proxy-http.local:8080"));
  assert_eq!(cfg.https_proxy.as_deref(), Some("http://bob:https-secret@proxy-https.local:8443"));
  assert_eq!(cfg.all_proxy.as_deref(), Some("http://all-user:all-secret@proxy-all.local:9000"));

  let dbg = format!("{cfg:?}");
  assert!(!dbg.contains("top-secret-pw"), "http_proxy password leaked in Debug: {dbg}");
  assert!(!dbg.contains("https-secret"), "https_proxy password leaked in Debug: {dbg}");
  assert!(!dbg.contains("all-secret"), "all_proxy password leaked in Debug: {dbg}");

  let p_https = cfg.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_https.host, "proxy-https.local");
  assert_eq!(p_https.port, 8443);
  assert!(!format!("{p_https:?}").contains("https-secret"));

  let p_http = cfg.resolve_for(&Url::parse("http://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_http.host, "proxy-http.local");
  assert_eq!(p_http.port, 8080);

  let fallback_only = ProxyConfig::all("http://proxy-all.local:9000");
  let p_fb = fallback_only.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_fb.host, "proxy-all.local");
  assert_eq!(p_fb.port, 9000);
}

#[tokio::test]
async fn http_config_extend_validation_and_is_empty() {
  let ctx = Context::new();
  let base = Http::register(&ctx, HttpConfig::default()).unwrap();
  let broken = base.extend(HttpConfig { base_url: Some("ftp://invalid.example".into()), ..HttpConfig::default() });
  let err = broken.request("/path", RequestConfig::new()).await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().contains("base_url"));
  let ok_resp = broken.request("data:text/plain,ok", RequestConfig::new().base_url("http://valid.example")).await.unwrap();
  assert_eq!(ok_resp.text().await.unwrap(), "ok");

  assert!(HttpConfig::default().is_empty());
  assert!(!HttpConfig { timeout: Some(100), ..HttpConfig::default() }.is_empty());
}

// ============================================================================
// Forward HTTP proxy, redirects, IPv6 & HTTPS CONNECT tunnels
// ============================================================================

#[tokio::test]
async fn http_proxy_forwards_absolute_form_with_auth_body_and_no_proxy_bypass() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let origin_hits = Arc::new(AtomicUsize::new(0));
  let origin_hits_srv = Arc::clone(&origin_hits);
  let origin_srv = spawn_raw_server(move |mut sock| {
    let hits = Arc::clone(&origin_hits_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _headers, body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      hits.fetch_add(1, Ordering::SeqCst);
      let payload = format!("origin:{req_line}:{}", String::from_utf8_lossy(&body));
      let frame = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len());
      let _ = sock.write_all(frame.as_bytes()).await;
    }
  })
  .await;

  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let seen_req_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_proxy_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
  let (proxy_hits_srv, lines_srv, auth_srv) = (Arc::clone(&proxy_hits), Arc::clone(&seen_req_lines), Arc::clone(&seen_proxy_auth));
  let proxy_srv = spawn_raw_server(move |mut client_sock| {
    let (hits, lines, auths) = (Arc::clone(&proxy_hits_srv), Arc::clone(&lines_srv), Arc::clone(&auth_srv));
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, headers, body)) = read_http_request(&mut client_sock, &mut leftover).await else {
        return;
      };
      hits.fetch_add(1, Ordering::SeqCst);
      lines.lock().unwrap().push(req_line.clone());
      let pauth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
      auths.lock().unwrap().push(pauth);

      let mut parts = req_line.split_whitespace();
      let method = parts.next().unwrap_or("GET");
      let target = parts.next().unwrap_or("/");
      let Ok(target_url) = Url::parse(target) else {
        let _ = client_sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        return;
      };
      let upstream_addr = format!("{}:{}", target_url.host_str().unwrap(), target_url.port_or_known_default().unwrap());
      let mut upstream = TcpStream::connect(&upstream_addr).await.unwrap();
      let path_q = match target_url.query() {
        Some(q) => format!("{}?{q}", target_url.path()),
        None => target_url.path().to_owned(),
      };
      let mut out = format!("{method} {path_q} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n");
      if !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
      }
      out.push_str("\r\n");
      upstream.write_all(out.as_bytes()).await.unwrap();
      if !body.is_empty() {
        upstream.write_all(&body).await.unwrap();
      }
      let mut resp_bytes = Vec::new();
      upstream.read_to_end(&mut resp_bytes).await.unwrap();
      let _ = client_sock.write_all(&resp_bytes).await;
    }
  })
  .await;

  let ctx = Context::new();
  let proxy_url = format!("http://alice%40corp:p%3Ass@127.0.0.1:{}", proxy_srv.port());
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(&proxy_url))).unwrap();

  let target_get = origin_srv.url_for("/hello?x=1");
  let body = http.get(&target_get).send().await.unwrap().text().await.unwrap();
  assert_eq!(body, "origin:GET /hello?x=1 HTTP/1.1:");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
  assert_eq!(seen_req_lines.lock().unwrap()[0], format!("GET {target_get} HTTP/1.1"));
  let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("alice@corp:p:ss"));
  assert_eq!(seen_proxy_auth.lock().unwrap()[0].as_deref(), Some(expected_auth.as_str()));

  let target_post = origin_srv.url_for("/submit");
  let post_body = http.post(&target_post).body("payload-123").send().await.unwrap().text().await.unwrap();
  assert_eq!(post_body, "origin:POST /submit HTTP/1.1:payload-123");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);
  assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn proxy_redirect_strips_auth_and_preserves_ssrf() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let origin_b_seen_pauth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let origin_b_seen_srv = Arc::clone(&origin_b_seen_pauth);
  let origin_b_srv = spawn_raw_server(move |mut sock| {
    let seen = Arc::clone(&origin_b_seen_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((_, headers, _)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let pauth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
      seen.lock().unwrap().push(pauth);
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\norigin-b").await;
    }
  })
  .await;

  let redirect_target = origin_b_srv.url_for("/final");
  let origin_a_srv = spawn_raw_server(move |mut sock| {
    let loc = redirect_target.clone();
    async move {
      let mut leftover = Vec::new();
      let Some(_) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      let _ = sock.write_all(resp.as_bytes()).await;
    }
  })
  .await;

  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let proxy_hits_srv = Arc::clone(&proxy_hits);
  let proxy_srv = spawn_raw_server(move |mut client_sock| {
    let hits = Arc::clone(&proxy_hits_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
        return;
      };
      hits.fetch_add(1, Ordering::SeqCst);
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let target_url = Url::parse(target).unwrap();
      let upstream_addr = format!("{}:{}", target_url.host_str().unwrap(), target_url.port_or_known_default().unwrap());
      let mut upstream = TcpStream::connect(&upstream_addr).await.unwrap();
      let out = format!("GET {} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n", target_url.path());
      upstream.write_all(out.as_bytes()).await.unwrap();
      let mut resp_bytes = Vec::new();
      upstream.read_to_end(&mut resp_bytes).await.unwrap();
      let _ = client_sock.write_all(&resp_bytes).await;
    }
  })
  .await;

  let ctx = Context::new();
  let proxy_cfg = ProxyConfig::http(format!("http://user:pw@127.0.0.1:{}", proxy_srv.port()));
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(proxy_cfg.clone())).unwrap();

  let body = http.get(origin_a_srv.url_for("/start")).header("proxy-authorization", "Basic explicit-header").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
  assert_eq!(body, "origin-b");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 2, "both hops should go through proxy");
  assert_eq!(origin_b_seen_pauth.lock().unwrap().as_slice(), &[None], "proxy-authorization must be stripped on cross-host redirect");

  let ssrf_err = http.request(&origin_a_srv.url_for("/start"), RequestConfig::new().block_private_ips(true).proxy(proxy_cfg)).await.unwrap_err();
  assert_eq!(ssrf_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(ssrf_err.message().starts_with(SSRF_BLOCKED_PREFIX));
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 2, "SSRF-blocked request must not touch proxy");
}

#[tokio::test]
async fn ipv6_http_proxy_url_strips_brackets_and_forwards_requests() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let parsed = cordis_http::ResolvedProxy::from_url("http://[::1]:8080").expect("IPv6 proxy URL must parse");
  assert_eq!(parsed.host, "::1", "IPv6 proxy host must strip surrounding brackets");
  assert_eq!(parsed.port, 8080);

  let seen_req_line = Arc::new(Mutex::new(String::new()));
  let seen_srv = Arc::clone(&seen_req_line);
  let proxy_srv = spawn_raw_server_at("[::1]:0", move |mut sock| {
    let seen = Arc::clone(&seen_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      *seen.lock().unwrap() = req_line;
      let body = b"via-ipv6-proxy";
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.write_all(body).await;
      let _ = sock.flush().await;
    }
  })
  .await
  .expect("failed to bind IPv6 loopback [::1]:0 for proxy test");
  let proxy_port = proxy_srv.port();
  let proxy_url = format!("http://[::1]:{proxy_port}");

  let resolved = cordis_http::ResolvedProxy::from_url(&proxy_url).expect("IPv6 proxy URL must parse");
  assert_eq!(resolved.host, "::1", "IPv6 proxy host must strip surrounding brackets");
  assert_eq!(resolved.port, proxy_port);

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy_url))).unwrap();
  let text = http.get("http://example.invalid/ipv6-check").send().await.expect("IPv6 proxy request must succeed").text().await.unwrap();
  assert_eq!(text, "via-ipv6-proxy");
  assert_eq!(*seen_req_line.lock().unwrap(), "GET http://example.invalid/ipv6-check HTTP/1.1");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
mod https_connect_tests {
  use std::io::{Read, Write};

  use cordis_http::HttpTlsConfig;

  use super::*;
  use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};

  #[tokio::test]
  async fn https_connect_tunnel_over_rustls_and_non_200_error_redaction() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let origin_saw_pauth = Arc::new(AtomicUsize::new(0));
    let origin_saw_srv = Arc::clone(&origin_saw_pauth);

    let origin_srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 2048];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(n) = stream.read(&mut tmp) else {
          return;
        };
        if n == 0 {
          return;
        }
        buf.extend_from_slice(&tmp[..n]);
      }
      if String::from_utf8_lossy(&buf).to_ascii_lowercase().contains("proxy-authorization") {
        origin_saw_srv.fetch_add(1, Ordering::SeqCst);
      }
      let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntunnel-ok!");
      let _ = stream.flush();
    })
    .await;

    let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("proxyuser:very-secret-pass"));
    let connect_count = Arc::new(AtomicUsize::new(0));
    let connect_count_srv = Arc::clone(&connect_count);

    let proxy_srv = spawn_raw_server(move |mut client_sock| {
      let exp_auth = expected_auth.clone();
      let cnt = Arc::clone(&connect_count_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
          return;
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let authority = parts.next().unwrap_or("");
        if method != "CONNECT" {
          let _ = client_sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
        let got_auth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str());
        if got_auth != Some(exp_auth.as_str()) {
          let _ = client_sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
        let Ok(mut upstream) = TcpStream::connect(authority).await else {
          let _ = client_sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
          return;
        };
        cnt.fetch_add(1, Ordering::SeqCst);
        let _ = client_sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
      }
    })
    .await;

    let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default().with_tls(tls.clone()).with_proxy(ProxyConfig::https(format!("http://proxyuser:very-secret-pass@127.0.0.1:{}", proxy_srv.port())))).unwrap();

    let text = http.get(format!("https://127.0.0.1:{}/secure", origin_srv.port())).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "tunnel-ok!");
    assert_eq!(connect_count.load(Ordering::SeqCst), 1);
    assert_eq!(origin_saw_pauth.load(Ordering::SeqCst), 0, "Proxy-Authorization must not be leaked to HTTPS origin");

    let bad_http = http.extend(HttpConfig::default().with_tls(tls).with_proxy(ProxyConfig::https(format!("http://proxyuser:wrong-secret-pass@127.0.0.1:{}", proxy_srv.port()))));
    let err = bad_http.get(format!("https://127.0.0.1:{}/secure", origin_srv.port())).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert!(err.message().contains("407"), "expected 407 in error message: {}", err.message());
    assert!(!err.message().contains("wrong-secret-pass"), "proxy password leaked in CONNECT error: {}", err.message());
  }

  #[tokio::test]
  async fn concurrent_https_proxy_connect_errors_are_isolated_per_request() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let stall_entered = Arc::new(Notify::new());
    let stall_entered_srv = Arc::clone(&stall_entered);

    let proxy_srv = spawn_raw_server(move |mut client_sock| {
      let gate = Arc::clone(&stall_entered_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
          return;
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let authority = parts.next().unwrap_or("");
        if method != "CONNECT" {
          let _ = client_sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
        if authority.starts_with("stall-target.invalid:") {
          gate.notify_one();
          futures_util::future::pending::<()>().await;
        } else {
          gate.notified().await;
          let _ = client_sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
          let _ = client_sock.flush().await;
        }
      }
    })
    .await;

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with(
      &ctx,
      HttpConfig::default().with_proxy(ProxyConfig::https(format!("http://proxyuser:secret-concurrent-pass@127.0.0.1:{}", proxy_srv.port()))),
      Arc::new(Fs::new()),
      transport,
    )
    .unwrap();

    let stall_req = http.request("https://stall-target.invalid:8443/slow", RequestConfig::new().connect_timeout(120).headers_timeout(120));
    let deny_req = http.request("https://deny-target.invalid:8443/denied", RequestConfig::new().headers_timeout(5_000));
    let (stall_res, deny_res) = tokio::join!(stall_req, deny_req);

    let stall_err = stall_res.expect_err("stalling CONNECT request must time out");
    assert_eq!(stall_err.code(), Some(HttpErrorCode::Timeout), "stalling request must stay Timeout, got: {stall_err:?}");
    assert!(!stall_err.message().contains("407"), "timeout error must not inherit sibling 407 status: {}", stall_err.message());
    assert!(!stall_err.message().contains("deny-target.invalid"), "timeout error must not leak sibling target host: {}", stall_err.message());
    assert!(!stall_err.message().contains("secret-concurrent-pass"), "timeout error must not leak proxy credentials: {}", stall_err.message());

    let deny_err = deny_res.expect_err("407 CONNECT request must fail with NetworkError");
    assert_eq!(deny_err.code(), Some(HttpErrorCode::NetworkError), "407 request must be NetworkError, got: {deny_err:?}");
    assert!(deny_err.message().contains("407"), "expected 407 in CONNECT error: {}", deny_err.message());
    assert!(deny_err.message().contains("deny-target.invalid:8443"), "expected own target authority in 407 error: {}", deny_err.message());
    assert!(!deny_err.message().contains("stall-target.invalid"), "407 error must not leak sibling target host: {}", deny_err.message());
    assert!(!deny_err.message().contains("secret-concurrent-pass"), "407 error must not leak proxy credentials: {}", deny_err.message());

    ctx.fiber().dispose().await.unwrap();
  }
}

// ============================================================================
// Proxy SSRF pinning, chunked streaming & keep-alive pool invariants
// ============================================================================

#[tokio::test]
async fn proxy_ssrf_pins_http_absolute_form_and_https_connect_and_blocks_rebinding() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let observed = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
  let observed_srv = Arc::clone(&observed);

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let obs = Arc::clone(&observed_srv);
    async move {
      let mut buf = Vec::new();
      let Some((req_line, headers, _)) = read_http_request(&mut sock, &mut buf).await else {
        return;
      };
      let host_hdr = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.clone());
      obs.lock().unwrap().push((req_line.clone(), host_hdr));
      if req_line.starts_with("CONNECT ") {
        let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
      } else if req_line.contains("rebind.example") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\nINTERNAL_CANARY_TOKEN").await;
      } else {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\npinned-ok").await;
      }
    }
  })
  .await;

  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| match host {
    "rebind.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
    "v6.example" => Ok(vec![IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 1))]),
    "other.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]),
    _ => Err("unknown host".to_owned()),
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), proxy: Some(ProxyConfig::all(proxy_srv.url())), ..HttpConfig::default() };
  let http = Http::register_with(&ctx, http_cfg, fs, transport).unwrap();

  let body = http.request("http://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  let body = http.request("http://rebind.example:8080/secret?k=1", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  let body = http.request("http://v6.example/v6", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
  assert_eq!(body, "pinned-ok");

  #[cfg(feature = "tls")]
  {
    let err1 = http.request("https://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError));
    let err2 = http.request("https://v6.example:8443/v6", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err2.code(), Some(HttpErrorCode::NetworkError));
    let err3 = http.request("https://other.example/x", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
    assert_eq!(err3.code(), Some(HttpErrorCode::NetworkError));
  }

  let unpinned_body = http.request("http://rebind.example/open", RequestConfig::new().block_private_ips(false)).await.unwrap().text().await.unwrap();
  assert_eq!(unpinned_body, "INTERNAL_CANARY_TOKEN");

  let obs = observed.lock().unwrap().clone();
  assert_eq!(obs[0], ("GET http://93.184.216.34/secret HTTP/1.1".into(), Some("rebind.example".into())));
  assert_eq!(obs[1], ("GET http://93.184.216.34:8080/secret?k=1 HTTP/1.1".into(), Some("rebind.example:8080".into())));
  assert_eq!(obs[2], ("GET http://[2606:2800:220:1::1]/v6 HTTP/1.1".into(), Some("v6.example".into())));
  #[cfg(feature = "tls")]
  {
    assert_eq!(obs[3], ("CONNECT 93.184.216.34:443 HTTP/1.1".into(), Some("93.184.216.34:443".into())));
    assert_eq!(obs[4], ("CONNECT [2606:2800:220:1::1]:8443 HTTP/1.1".into(), Some("[2606:2800:220:1::1]:8443".into())));
    assert_eq!(obs[5], ("CONNECT 93.184.216.35:443 HTTP/1.1".into(), Some("93.184.216.35:443".into())));
    assert_eq!(obs[6], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
  }
  #[cfg(not(feature = "tls"))]
  {
    assert_eq!(obs[3], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
  }
}

#[tokio::test]
async fn proxy_chunked_streaming_rejects_oversized_chunk_immediately_without_buffering() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let release = Arc::new(Notify::new());
  let release_srv = Arc::clone(&release);

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let release = Arc::clone(&release_srv);
    async move {
      let mut buf = Vec::new();
      let Some(_) = read_http_request(&mut sock, &mut buf).await else {
        return;
      };
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200000\r\n").await;
      let _ = sock.write_all(&vec![b'a'; 64 * 1024]).await;
      let _ = sock.flush().await;
      release.notified().await;
    }
  })
  .await;

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
  cfg.max_body_bytes = Some(1024);
  let http = Http::register(&ctx, cfg).unwrap();

  let resp = http.get("http://example.test/large-chunk").send().await.unwrap();
  let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("must reject oversized chunk immediately without waiting for remainder").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  release.notify_one();
}

#[tokio::test]
async fn proxy_chunked_streaming_handles_multi_slice_chunks_over_64kib() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let first_chunk = vec![b'X'; 200 * 1024];
  let second_chunk = vec![b'Y'; 10 * 1024];
  let mut expected = Vec::with_capacity(first_chunk.len() + second_chunk.len());
  expected.extend_from_slice(&first_chunk);
  expected.extend_from_slice(&second_chunk);

  let c1 = Arc::new(first_chunk);
  let c2 = Arc::new(second_chunk);
  let proxy_srv = spawn_raw_server(move |mut sock| {
    let (c1, c2) = (Arc::clone(&c1), Arc::clone(&c2));
    async move {
      let mut buf = Vec::new();
      let Some(_) = read_http_request(&mut sock, &mut buf).await else {
        return;
      };
      let mut wire = Vec::new();
      wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
      wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
      wire.extend_from_slice(&c1);
      wire.extend_from_slice(b"\r\n");
      wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
      wire.extend_from_slice(&c2);
      wire.extend_from_slice(b"\r\n0\r\n\r\n");
      let _ = sock.write_all(&wire).await;
      let _ = sock.flush().await;
    }
  })
  .await;

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
  cfg.max_body_bytes = Some(256 * 1024);
  let http = Http::register(&ctx, cfg).unwrap();

  let got = http.get("http://example.test/multi-slice").send().await.unwrap().bytes().await.unwrap();
  assert_eq!(got.len(), expected.len());
  assert_eq!(got.as_ref(), expected.as_slice());
}

#[tokio::test]
async fn proxy_http_keep_alive_reuses_connections_across_200_requests() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let total_reqs = Arc::new(AtomicUsize::new(0));
  let close_headers = Arc::new(AtomicUsize::new(0));
  let (r_srv, cl_srv) = (Arc::clone(&total_reqs), Arc::clone(&close_headers));

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let (reqs, closes) = (Arc::clone(&r_srv), Arc::clone(&cl_srv));
    async move {
      let mut leftover = Vec::new();
      while let Some((_req_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        reqs.fetch_add(1, Ordering::SeqCst);
        let has_close = headers.iter().any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close"));
        if has_close {
          closes.fetch_add(1, Ordering::SeqCst);
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
          break;
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
      }
    }
  })
  .await;

  let ctx = Context::new();
  let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
  cfg.keep_alive = Some(true);
  let http = Http::register(&ctx, cfg).unwrap();

  for i in 0..200 {
    let body = http.get(format!("http://example.test/ka/{i}")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), 200);
  assert!(proxy_srv.accepted_conns() <= 2, "expected <= 2 TCP connections (DEFAULT_WORKERS), got {}", proxy_srv.accepted_conns());
  assert_eq!(close_headers.load(Ordering::SeqCst), 0, "expected zero connection: close headers with keep_alive=true");

  let before_conns = proxy_srv.accepted_conns();
  let no_ka_http = http.extend(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });
  for i in 0..4 {
    let body = no_ka_http.get(format!("http://example.test/noka/{i}")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(proxy_srv.accepted_conns() - before_conns, 4);
  assert_eq!(close_headers.load(Ordering::SeqCst), 4);

  let before_explicit = proxy_srv.accepted_conns();
  for i in 0..3 {
    let body = http.get(format!("http://example.test/explicit-close/{i}")).header("connection", "close").send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(proxy_srv.accepted_conns() - before_explicit, 3);
  assert_eq!(close_headers.load(Ordering::SeqCst), 7);
}

#[tokio::test]
async fn proxy_http_stale_pooled_socket_retries_idempotent_only() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let conn_num = Arc::new(AtomicUsize::new(0));
  let conn_num_srv = Arc::clone(&conn_num);

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _headers, body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.flush().await;
      // Keep the pooled keep-alive socket open until the client actually starts reusing it,
      // then drop it immediately without a response to trigger a deterministic stale-socket disconnect.
      let mut peek = [0u8; 1];
      let _ = sock.read(&mut peek).await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

  // 1. Seed the pool with a keep-alive connection.
  let b1 = http.get("http://example.test/one").send().await.unwrap().text().await.unwrap();
  assert!(b1.starts_with("conn1:GET http://example.test/one HTTP/1.1:"));

  // 2. Idempotent GET hits the stale pooled socket on conn1, retries once, and succeeds on conn2.
  let b2 = http.get("http://example.test/two").send().await.unwrap().text().await.unwrap();
  assert!(b2.starts_with("conn2:GET http://example.test/two HTTP/1.1:"));

  // 3. Non-idempotent POST hits the stale pooled socket on conn2 and must fail immediately without replaying.
  let err = http.post("http://example.test/three").body("payload-xyz").send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
  assert_eq!(conn_num.load(Ordering::SeqCst), 2, "POST must not open a third connection to replay on stale disconnect");
}

#[tokio::test]
async fn direct_http_stale_socket_does_not_retry_non_idempotent_methods() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);

  let srv = spawn_raw_server(move |mut sock| {
    let hits = Arc::clone(&hits_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      hits.fetch_add(1, Ordering::SeqCst);
      if req_line.starts_with("GET ") {
        // Respond with keep-alive and wait for the client to reuse the socket before dropping it.
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let _ = sock.flush().await;
        let mut peek = [0u8; 1];
        let _ = sock.read(&mut peek).await;
      } else {
        // If a non-idempotent request ever reaches a fresh connection, respond 200 so the test catches replay.
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nreplayed").await;
      }
    }
  })
  .await;

  for method in ["POST", "PATCH"] {
    hits.store(0, Ordering::SeqCst);
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

    // Seed pool with GET.
    let seed = http.get(srv.url_for("/seed")).send().await.unwrap().text().await.unwrap();
    assert_eq!(seed, "ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Next request uses stale pooled socket and must fail immediately without replaying.
    let err = http.request_builder(method, srv.url_for("/mutate")).body("side-effect").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "{method} must fail with NetworkError on stale disconnect");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "{method} must not replay onto a fresh connection");
  }
}

#[tokio::test]
async fn direct_http_stale_socket_retries_all_rfc9110_idempotent_methods() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_raw_server(move |mut sock| async move {
    let mut leftover = Vec::new();
    let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
      return;
    };
    let is_head = req_line.starts_with("HEAD ");
    let resp = if is_head { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n".to_owned() } else { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned() };
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.flush().await;
    let mut peek = [0u8; 1];
    let _ = sock.read(&mut peek).await;
  })
  .await;

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let ctx = Context::new();
  let http = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

  // Seed pool.
  assert_eq!(http.get(srv.url_for("/seed")).send().await.unwrap().status, 200);

  // Every RFC 9110 idempotent method retries once on stale pooled socket and succeeds.
  for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
    let mut builder = http.request_builder(method, srv.url_for("/idem"));
    if method == "PUT" {
      builder = builder.body("idempotent-body");
    }
    let resp = builder.send().await.unwrap_or_else(|e| panic!("{method} should retry stale socket: {e}"));
    assert_eq!(resp.status, 200, "unexpected status for {method}");
  }
}

#[tokio::test]
async fn proxy_http_stream_body_never_reuses_stale_pooled_socket() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let conn_num = Arc::new(AtomicUsize::new(0));
  let conn_num_srv = Arc::clone(&conn_num);
  let conn1_closed = Arc::new(Notify::new());
  let conn1_closed_srv = Arc::clone(&conn1_closed);

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
    let conn1_closed = Arc::clone(&conn1_closed_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, headers, mut body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
      if is_chunked {
        while let Some(Some(part)) = read_chunked_wire_step(&mut sock, &mut leftover).await {
          body.extend_from_slice(&part);
        }
      }
      let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.flush().await;
      let _ = sock.shutdown().await;
      drop(sock);
      if n == 1 {
        conn1_closed.notify_one();
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

  let b1 = http.get("http://example.test/prime").send().await.unwrap().text().await.unwrap();
  assert_eq!(b1, "conn1:GET http://example.test/prime HTTP/1.1:");

  tokio::time::timeout(Duration::from_secs(2), conn1_closed.notified()).await.expect("connection 1 should close promptly");

  let chunks = vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload-ok"))];
  let b2 = http.post("http://example.test/upload").body(RequestBody::stream(stream::iter(chunks), Some("text/plain".into()))).send().await.unwrap().text().await.unwrap();
  assert_eq!(b2, "conn2:POST http://example.test/upload HTTP/1.1:stream-payload-ok");
}

#[tokio::test]
async fn proxy_http_chunked_trailers_and_eof_and_dropped_stream_pool_invariants() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      if req_line.contains("/trailers") {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\nX-Trailer-Two: ok\r\n\r\n";
        if sock.write_all(wire).await.is_err() {
          break;
        }
      } else if req_line.contains("/after-trailers") {
        if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean").await.is_err() {
          break;
        }
      } else if req_line.contains("/eof-body") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\neof-data").await;
        let _ = sock.shutdown().await;
        break;
      } else if req_line.contains("/dropped-stream") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await;
        let mut drain = [0u8; 64];
        let _ = sock.read(&mut drain).await;
        break;
      } else if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh").await.is_err() {
        break;
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

  let r1 = http.get("http://example.test/trailers").send().await.unwrap().text().await.unwrap();
  assert_eq!(r1, "hello world");
  let r2 = http.get("http://example.test/after-trailers").send().await.unwrap().text().await.unwrap();
  assert_eq!(r2, "clean");
  assert_eq!(proxy_srv.accepted_conns(), 1, "chunked response with trailers must drain cleanly and reuse socket");

  let r3 = http.get("http://example.test/eof-body").send().await.unwrap().text().await.unwrap();
  assert_eq!(r3, "eof-data");
  let conns_after_eof = proxy_srv.accepted_conns();
  let r4 = http.get("http://example.test/fresh-after-eof").send().await.unwrap().text().await.unwrap();
  assert_eq!(r4, "fresh");
  assert_eq!(proxy_srv.accepted_conns(), conns_after_eof + 1, "EOF-delimited socket must not be pooled");

  let conns_before_drop = proxy_srv.accepted_conns();
  let resp_dropped = http.get("http://example.test/dropped-stream").send().await.unwrap();
  drop(resp_dropped);
  let r5 = http.get("http://example.test/fresh-after-drop").send().await.unwrap().text().await.unwrap();
  assert_eq!(r5, "fresh");
  assert!(proxy_srv.accepted_conns() > conns_before_drop, "dropped streaming response must not return socket to pool");
}

#[tokio::test]
async fn proxy_http_pool_never_reuses_101_or_connection_upgrade_sockets() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      if req_line.contains("/ws") {
        let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
        let _ = sock.flush().await;
        let mut drain = [0u8; 64];
        let _ = sock.read(&mut drain).await;
        break;
      } else if req_line.contains("/after-101") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nafter-101").await;
        let _ = sock.flush().await;
      } else if req_line.contains("/upgrade-200") {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok").await;
        let _ = sock.flush().await;
      } else {
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh").await;
        let _ = sock.flush().await;
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

  let r1 = http.get("http://example.test/ws").send().await.unwrap();
  assert_eq!(r1.status, 101);
  assert_eq!(proxy_srv.accepted_conns(), 1);

  let r2 = http.get("http://example.test/after-101").send().await.unwrap().text().await.unwrap();
  assert_eq!(r2, "after-101");
  assert_eq!(proxy_srv.accepted_conns(), 2, "101 Switching Protocols socket must never be pooled");

  let r3 = http.get("http://example.test/upgrade-200").send().await.unwrap().text().await.unwrap();
  assert_eq!(r3, "ok");
  assert_eq!(proxy_srv.accepted_conns(), 2);

  let r4 = http.get("http://example.test/after-upgrade").send().await.unwrap().text().await.unwrap();
  assert_eq!(r4, "fresh");
  assert_eq!(proxy_srv.accepted_conns(), 3, "Connection: upgrade socket must never be pooled");
}

#[tokio::test]
async fn proxy_http_pool_rejects_conflicting_and_invalid_content_length_without_poisoning() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      let resp: &[u8] = if req_line.contains("/conflict-dup") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 10\r\n\r\nPOISONDATA"
      } else if req_line.contains("/conflict-comma") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\n12345"
      } else if req_line.contains("/invalid-alpha") {
        b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"
      } else if req_line.contains("/invalid-plus") {
        b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"
      } else if req_line.contains("/same-dup") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"
      } else if req_line.contains("/after-dup") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreused-ok"
      } else {
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
      };
      if sock.write_all(resp).await.is_err() {
        break;
      }
      let _ = sock.flush().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

  let err1 = http.get("http://example.test/conflict-dup").send().await.unwrap_err();
  assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err1}");
  let c1 = proxy_srv.accepted_conns();

  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(proxy_srv.accepted_conns() > c1, "conflicting Content-Length socket must be closed, not pooled");

  for path in ["/conflict-comma", "/invalid-alpha", "/invalid-plus", "/same-dup"] {
    let err = http.get(format!("http://example.test{path}")).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error for {path}: {err}");
  }

  let clean2 = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean2, "clean-ok");
  let c_before_reuse = proxy_srv.accepted_conns();
  let reused = http.get("http://example.test/after-dup").send().await.unwrap().text().await.unwrap();
  assert_eq!(reused, "reused-ok");
  assert_eq!(proxy_srv.accepted_conns(), c_before_reuse, "valid Content-Length response should reuse pooled connection");
}

// ============================================================================
// Proxy framing security
// ============================================================================

#[tokio::test]
async fn proxy_http_rejects_te_cl_invalid_transfer_encoding_and_malformed_chunks() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
      let resp: &[u8] = if req_line.contains("/te-cl") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      } else if req_line.contains("/te-not-final") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      } else if req_line.contains("/te-unknown") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"
      } else if req_line.contains("/te-dup-chunked") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      } else if req_line.contains("/bad-chunk-plus") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"
      } else if req_line.contains("/bad-chunk-crlf") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
      } else {
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
      };
      if sock.write_all(resp).await.is_err() {
        break;
      }
      let _ = sock.flush().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(srv.port());

  for path in ["/te-cl", "/te-not-final", "/te-unknown", "/te-dup-chunked"] {
    let err = http.get(format!("http://example.test{path}")).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
    let conns_after_err = srv.accepted_conns();
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(srv.accepted_conns() > conns_after_err, "path={path} socket must not be pooled");
  }

  for path in ["/bad-chunk-plus", "/bad-chunk-crlf"] {
    let resp = http.get(format!("http://example.test{path}")).send().await.unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
    let conns_after_err = srv.accepted_conns();
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(srv.accepted_conns() > conns_after_err, "path={path} socket must not be pooled");
  }
}

#[tokio::test]
async fn proxy_http_rejects_unbounded_1xx_informational_response_flood() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
      if req_line.contains("/info-ok") {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        if sock.write_all(wire).await.is_err() {
          break;
        }
      } else if req_line.contains("/info-flood") {
        for _ in 0..256 {
          if sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
            break;
          }
        }
        break;
      } else if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok").await.is_err() {
        break;
      }
      let _ = sock.flush().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(srv.port());

  let ok = http.get("http://example.test/info-ok").send().await.unwrap().text().await.unwrap();
  assert_eq!(ok, "ok");

  let err = tokio::time::timeout(Duration::from_secs(2), http.get("http://example.test/info-flood").send()).await.expect("1xx flood must be rejected promptly").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

  let conns_after_flood = srv.accepted_conns();
  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(srv.accepted_conns() > conns_after_flood, "1xx-flooded socket must be closed, not pooled");
}

#[tokio::test]
async fn proxy_http_rejects_unbounded_chunked_trailer_flood() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
      if req_line.contains("/trailer-flood") {
        if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n").await.is_err() {
          break;
        }
        for i in 0..512 {
          let line = format!("X-Flood-{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
          if sock.write_all(line.as_bytes()).await.is_err() {
            break;
          }
        }
        break;
      } else if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok").await.is_err() {
        break;
      }
      let _ = sock.flush().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(srv.port());

  let resp = http.get("http://example.test/trailer-flood").send().await.unwrap();
  let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("trailer flood must be rejected promptly").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

  let conns_after_flood = srv.accepted_conns();
  let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
  assert_eq!(clean, "clean-ok");
  assert!(srv.accepted_conns() > conns_after_flood, "trailer-flooded socket must be closed, not pooled");
}

#[tokio::test]
async fn proxy_http_stream_upload_caller_chunked_and_incremental_flushing() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let chunk1_seen = Arc::new(Notify::new());
  let chunk1_seen_srv = Arc::clone(&chunk1_seen);

  let srv = spawn_raw_server(move |mut sock| {
    let notify = Arc::clone(&chunk1_seen_srv);
    async move {
      let mut leftover = Vec::new();
      let Some((_req_line, headers)) = read_http_head(&mut sock, &mut leftover).await else {
        return;
      };
      let te_headers: Vec<&str> = headers.iter().filter(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
      assert_eq!(te_headers, vec!["chunked"], "expected single Transfer-Encoding: chunked header");

      let first = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("expected chunk 1").expect("chunk 1 must be non-empty");
      assert_eq!(first, b"hello");
      notify.notify_one();

      let mut full = first;
      while let Some(part) = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("valid chunked frame") {
        full.extend_from_slice(&part);
      }
      let body = format!("rx:{}", String::from_utf8_lossy(&full));
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.flush().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(srv.port());

  for with_caller_te in [true, false] {
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let http_client = http.clone();

    let send_task = tokio::spawn(async move {
      let mut req = http_client.post("http://example.test/stream-upload").body(RequestBody::stream(body_stream, Some("text/plain".into())));
      if with_caller_te {
        req = req.header("transfer-encoding", "chunked");
      }
      req.send().await.unwrap().text().await.unwrap()
    });

    tx.send(Ok(Bytes::from_static(b"hello"))).unwrap();
    tokio::time::timeout(Duration::from_secs(2), chunk1_seen.notified()).await.expect("proxy must receive chunk 1 incrementally before stream EOF");
    tx.send(Ok(Bytes::from_static(b" world"))).unwrap();
    drop(tx);

    let reply = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("upload response").unwrap();
    assert_eq!(reply, "rx:hello world");
  }

  let err_bad_te = http.post("http://example.test/bad-te").header("transfer-encoding", "gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_bad_te.code(), Some(HttpErrorCode::ConfigError));

  let err_te_cl =
    http.post("http://example.test/bad-te-cl").header("transfer-encoding", "chunked").header("content-length", "5").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_te_cl.code(), Some(HttpErrorCode::ConfigError));

  let err_te_order = http.post("http://example.test/bad-te-order").header("transfer-encoding", "chunked, gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
  assert_eq!(err_te_order.code(), Some(HttpErrorCode::ConfigError));
}

#[tokio::test]
async fn direct_and_proxy_http_strictly_reject_malformed_headers_and_framing() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
      let resp: &[u8] = if req_line.contains("/missing-colon") {
        b"HTTP/1.1 200 OK\r\nBadHeaderWithoutColon\r\nContent-Length: 2\r\n\r\nok"
      } else if req_line.contains("/obs-fold-sp") {
        b"HTTP/1.1 200 OK\r\nX-Test: a\r\n folded\r\nContent-Length: 2\r\n\r\nok"
      } else if req_line.contains("/obs-fold-tab") {
        b"HTTP/1.1 200 OK\r\nX-Test: a\r\n\tfolded\r\nContent-Length: 2\r\n\r\nok"
      } else if req_line.contains("/te-cl-conflict") {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      } else if req_line.contains("/cl-dup-conflict") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello"
      } else {
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
      };
      if sock.write_all(resp).await.is_err() {
        break;
      }
      let _ = sock.flush().await;
    }
  })
  .await;

  let direct_ctx = Context::new();
  let direct_transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let direct_http = Http::register_with(&direct_ctx, HttpConfig::default(), Arc::new(Fs::new()), direct_transport).unwrap();
  let (_proxy_ctx, proxy_http) = single_worker_proxy_http(srv.port());

  for (mode, http, base) in [("direct", &direct_http, srv.url()), ("proxy", &proxy_http, "http://example.test".to_owned())] {
    for path in ["/missing-colon", "/obs-fold-sp", "/obs-fold-tab", "/te-cl-conflict", "/cl-dup-conflict"] {
      let err = http.get(format!("{base}{path}")).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "mode={mode} path={path}, got: {err}");
      let conns_after_err = srv.accepted_conns();
      let clean = http.get(format!("{base}/clean")).send().await.unwrap().text().await.unwrap();
      assert_eq!(clean, "clean-ok");
      assert!(srv.accepted_conns() > conns_after_err, "mode={mode} path={path} socket must not be pooled");
    }
  }
}

#[tokio::test]
async fn proxy_http_interim_100_continue_does_not_corrupt_body_containing_space_slash() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let interim_sent = Arc::new(Notify::new());
  let interim_sent_srv = Arc::clone(&interim_sent);
  let seen_req_lines = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_req_lines_srv = Arc::clone(&seen_req_lines);

  let chunk1 = b"part1 ";
  let chunk2 = b"payload /not-a-path HTTP/1.1 /more";
  let expected_body: Vec<u8> = [chunk1.as_slice(), chunk2.as_slice()].concat();
  let expected_len = expected_body.len();

  let srv = spawn_raw_server(move |mut sock| {
    let interim_sent_conn = Arc::clone(&interim_sent_srv);
    let seen_conn = Arc::clone(&seen_req_lines_srv);
    async move {
      let mut leftover = Vec::new();
      while let Some((req_line, headers)) = read_http_head(&mut sock, &mut leftover).await {
        seen_conn.lock().unwrap().push(req_line.clone());
        if req_line.starts_with("POST ") {
          let cl: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).expect("Content-Length header must be present");
          assert_eq!(cl, expected_len);

          let mut tmp = [0u8; 4096];
          while leftover.len() < chunk1.len() {
            let n = sock.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before chunk 1");
            leftover.extend_from_slice(&tmp[..n]);
          }
          sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
          sock.flush().await.unwrap();
          interim_sent_conn.notify_one();

          while leftover.len() < cl {
            let n = sock.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading fixed body");
            leftover.extend_from_slice(&tmp[..n]);
          }
          let body1: Vec<u8> = leftover.drain(..cl).collect();
          let resp1 = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body1.len());
          sock.write_all(resp1.as_bytes()).await.unwrap();
          sock.write_all(&body1).await.unwrap();
          sock.flush().await.unwrap();
        } else {
          sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnext-ok").await.unwrap();
          sock.flush().await.unwrap();
          break;
        }
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(srv.port());
  let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
  let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
  let http_client = http.clone();

  let send_task = tokio::spawn(async move {
    http_client
      .post("http://example.test/upload")
      .header("content-length", expected_len.to_string())
      .body(RequestBody::stream(body_stream, Some("text/plain".into())))
      .send()
      .await
      .unwrap()
      .bytes()
      .await
      .unwrap()
  });

  tx.send(Ok(Bytes::from_static(chunk1))).unwrap();
  tokio::time::timeout(Duration::from_secs(2), interim_sent.notified()).await.expect("proxy must send 100 Continue");
  tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
  drop(tx);

  let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
  assert_eq!(echoed.as_ref(), expected_body.as_slice(), "body containing \" /\" must arrive intact without origin injection");

  let next = http.get("http://example.test/after").send().await.unwrap().text().await.unwrap();
  assert_eq!(next, "next-ok");

  let lines = seen_req_lines.lock().unwrap().clone();
  assert_eq!(lines[0], "POST http://example.test/upload HTTP/1.1");
  assert_eq!(lines[1], "GET http://example.test/after HTTP/1.1");
}

#[tokio::test]
async fn proxy_ssrf_reuses_keep_alive_across_128_hosts_beyond_pool_limit() {
  let _fd_guard = crate::common::high_fd_test_guard().await;
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let total_reqs = Arc::new(AtomicUsize::new(0));
  let total_reqs_srv = Arc::clone(&total_reqs);

  let proxy_srv = spawn_raw_server(move |mut sock| {
    let reqs = Arc::clone(&total_reqs_srv);
    async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        reqs.fetch_add(1, Ordering::SeqCst);
        assert!(req_line.contains("http://93.184.216.34/"), "SSRF proxy must rewrite request line to validated IP, got: {req_line}");
        if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() {
          break;
        }
      }
    }
  })
  .await;

  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
    if host.ends_with(".proxy-128.test") { Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]) } else { Err(format!("unexpected host: {host}")) }
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4).dns_cache(dns_cache)).unwrap());
  let ctx = Context::new();
  let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), keep_alive: Some(true), proxy: Some(ProxyConfig::http(proxy_srv.url())), ..HttpConfig::default() };
  let http = Http::register_with(&ctx, http_cfg, Arc::new(Fs::new()), transport).unwrap();

  const HOST_COUNT: usize = 128;
  let urls: Vec<String> = (0..HOST_COUNT).map(|i| format!("http://host-{i}.proxy-128.test/ping")).collect();

  for url in &urls {
    let body = http.get(url).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT);
  assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT);

  for url in &urls {
    let body = http.get(url).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT * 2);
  assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT, "all 128 SSRF proxied hosts must reuse pooled client and keep-alive connections without LRU thrashing");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_shards_distinct_origins_across_workers_and_keeps_same_origin_affine() {
  use std::collections::HashSet;

  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    while let Some((_req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() {
        break;
      }
    }
  })
  .await;

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap());
  let ctx = Context::new();
  let http = Http::register_with(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url())), Arc::new(Fs::new()), transport).unwrap();

  // Distinct origins through the same proxy must fan out across multiple worker threads.
  let seen_workers = Arc::new(Mutex::new(HashSet::<String>::new()));
  for i in 0..32 {
    let workers = Arc::clone(&seen_workers);
    let body_stream = stream::once(async move {
      if let Some(name) = std::thread::current().name() {
        workers.lock().unwrap().insert(name.to_owned());
      }
      Ok::<Bytes, HttpError>(Bytes::from_static(b"x"))
    });
    let text = http.post(format!("http://shard-{i}.proxy-shard.test/hit")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "ok");
  }
  let distinct_count = seen_workers.lock().unwrap().len();
  assert!(distinct_count >= 3, "expected 32 distinct proxied origins to spread across 4 workers, saw only {distinct_count} worker(s): {:?}", *seen_workers.lock().unwrap());

  // Same origin (case-insensitive) through the same proxy must stay affine to 1 worker and 1 TCP connection.
  let affine_workers = Arc::new(Mutex::new(HashSet::<String>::new()));
  let before_conns = proxy_srv.accepted_conns();
  for i in 0..16 {
    let host = if i % 2 == 0 { "Affine.Proxy-Shard.Test" } else { "affine.proxy-shard.test" };
    let text = http.get(format!("http://{host}/ka/{i}")).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "ok");
  }
  assert_eq!(proxy_srv.accepted_conns() - before_conns, 1, "same-origin proxied GETs must share 1 worker and 1 keep-alive connection");

  for i in 0..8 {
    let host = if i % 2 == 0 { "Affine.Proxy-Shard.Test" } else { "affine.proxy-shard.test" };
    let workers = Arc::clone(&affine_workers);
    let body_stream = stream::once(async move {
      if let Some(name) = std::thread::current().name() {
        workers.lock().unwrap().insert(name.to_owned());
      }
      Ok::<Bytes, HttpError>(Bytes::from_static(b"y"))
    });
    let text = http.post(format!("http://{host}/stream/{i}")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "ok");
  }
  assert_eq!(affine_workers.lock().unwrap().len(), 1, "same-origin proxied requests must always route to the same worker thread");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_pool_lru_eviction_closes_idle_socket_deterministically() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_a = crate::common::spawn_keep_alive_server("proxy-a").await;
  let proxy_b = crate::common::spawn_keep_alive_server("proxy-b").await;
  let proxy_c = crate::common::spawn_keep_alive_server("proxy-c").await;

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap());
  let ctx = Context::new();
  let http = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

  let pa = ProxyConfig::http(proxy_a.server.url());
  let pb = ProxyConfig::http(proxy_b.server.url());
  let pc = ProxyConfig::http(proxy_c.server.url());

  assert_eq!(http.request("http://evict.test/a", RequestConfig::new().proxy(pa.clone())).await.unwrap().text().await.unwrap(), "proxy-a");
  assert_eq!(http.request("http://evict.test/b", RequestConfig::new().proxy(pb.clone())).await.unwrap().text().await.unwrap(), "proxy-b");

  let eof_a = proxy_a.eof_notify.notified();
  assert_eq!(http.request("http://evict.test/c", RequestConfig::new().proxy(pc)).await.unwrap().text().await.unwrap(), "proxy-c");
  tokio::time::timeout(Duration::from_secs(2), eof_a).await.expect("evicting pooled proxy client A must close its idle keep-alive socket");

  assert_eq!(http.request("http://evict.test/b2", RequestConfig::new().proxy(pb)).await.unwrap().text().await.unwrap(), "proxy-b");
  assert_eq!(proxy_b.accepted_conns(), 1);

  assert_eq!(http.request("http://evict.test/a2", RequestConfig::new().proxy(pa)).await.unwrap().text().await.unwrap(), "proxy-a");
  assert_eq!(proxy_a.accepted_conns(), 2);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_ssrf_blocks_loopback_private_and_blocked_proxy_hosts() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    if read_http_request(&mut sock, &mut leftover).await.is_some() {
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }
  })
  .await;

  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| match host {
    "target.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
    "private-proxy.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
    _ => Err(format!("unexpected host: {host}")),
  });
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
  let ctx = Context::new();
  let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(false), ..HttpConfig::default() };
  let http = Http::register_with(&ctx, http_cfg, Arc::new(Fs::new()), transport).unwrap();

  for proxy_url in [proxy_srv.url(), "http://10.0.0.1:8080".to_owned(), "http://localhost:8080".to_owned(), "http://private-proxy.example:8080".to_owned()] {
    let err = http
      .request("http://target.example/check", RequestConfig::new().block_private_ips(true).proxy(ProxyConfig::all(proxy_url.clone())))
      .await
      .expect_err(&format!("HTTP request via blocked proxy {proxy_url} must fail"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "proxy {proxy_url} error: {err}");
    assert!(err.to_string().contains(SSRF_BLOCKED_PREFIX), "proxy {proxy_url} error: {err}");
  }

  #[cfg(feature = "tls")]
  {
    let err = http
      .request("https://target.example/check", RequestConfig::new().block_private_ips(true).proxy(ProxyConfig::all(proxy_srv.url())))
      .await
      .expect_err("HTTPS CONNECT request via loopback proxy must fail when allow_loopback is false");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "HTTPS proxy error: {err}");
    assert!(err.to_string().contains(SSRF_BLOCKED_PREFIX), "HTTPS proxy error: {err}");
  }

  assert_eq!(proxy_srv.accepted_conns(), 0, "blocked proxy must never be dialed");
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_ssrf_pins_proxy_hostname_via_dns_cache_without_second_lookup() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    if let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      assert!(req_line.contains("http://93.184.216.34/hello"), "unexpected proxy request line: {req_line}");
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nproxy-pinned-ok").await;
    }
  })
  .await;

  let proxy_lookups = Arc::new(AtomicUsize::new(0));
  let proxy_lookups_dns = Arc::clone(&proxy_lookups);
  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |host, _| match host {
    "corp-proxy.nonexistent.invalid" => {
      proxy_lookups_dns.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
    "target.nonexistent.invalid" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
    _ => Err(format!("unexpected host: {host}")),
  });

  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
  let ctx = Context::new();
  let proxy_url = format!("http://corp-proxy.nonexistent.invalid:{}", proxy_srv.port());
  let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), proxy: Some(ProxyConfig::all(proxy_url)), ..HttpConfig::default() };
  let http = Http::register_with(&ctx, http_cfg, Arc::new(Fs::new()), transport).unwrap();

  let body = http.get("http://target.nonexistent.invalid/hello").send().await.unwrap().text().await.unwrap();
  assert_eq!(body, "proxy-pinned-ok");
  assert_eq!(proxy_srv.accepted_conns(), 1);
  assert_eq!(proxy_lookups.load(Ordering::SeqCst), 1, "proxy hostname must be resolved once via SsrfDnsCache and dialed via pinned SocketAddr");

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn proxy_no_proxy_env_loading_debug_and_serde_defaults() {
  let upper_and_lower: HashMap<&str, &str> = HashMap::from([("HTTP_PROXY", "http://proxy.local:8080"), ("NO_PROXY", " internal.local , 10.0.0.0/8 "), ("no_proxy", "ignored.local")]);
  let cfg = ProxyConfig::from_env_with(|k| upper_and_lower.get(k).map(|v| (*v).to_owned()));
  assert_eq!(cfg.no_proxy.as_deref(), Some("internal.local , 10.0.0.0/8"));
  assert!(format!("{cfg:?}").contains("internal.local"), "Debug should include no_proxy: {cfg:?}");

  let lower_only: HashMap<&str, &str> = HashMap::from([("no_proxy", "localhost, .corp.example")]);
  let cfg_low = ProxyConfig::from_env_with(|k| lower_only.get(k).map(|v| (*v).to_owned()));
  assert_eq!(cfg_low.no_proxy.as_deref(), Some("localhost, .corp.example"));

  // Backward compatibility: serde JSON without `no_proxy` defaults to None.
  let legacy: ProxyConfig = serde_json::from_str(r#"{"http_proxy":"http://proxy.local:8080","https_proxy":null,"all_proxy":null}"#).unwrap();
  assert_eq!(legacy.no_proxy, None);
  assert_eq!(legacy.http_proxy.as_deref(), Some("http://proxy.local:8080"));
}

#[test]
fn proxy_no_proxy_matching_rules_and_validation() {
  let base = ProxyConfig::all("http://proxy.local:8080");

  // Wildcard `*` bypasses everything.
  let star = base.clone().with_no_proxy("*");
  assert!(star.resolve_for(&Url::parse("http://anything.example/").unwrap()).unwrap().is_none());
  assert!(star.resolve_for(&Url::parse("https://1.2.3.4:8443/").unwrap()).unwrap().is_none());

  // Domain suffixes (label-boundary safe, ASCII case-insensitive), exact hosts, empty entries, and ports.
  let dom = base.clone().with_no_proxy(" , example.com , .corp.test , api.port.test:8443 , exact.local:80 , ");
  assert!(dom.resolve_for(&Url::parse("http://example.com/").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("https://API.EXAMPLE.COM/v1").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("http://a.b.corp.test/").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("http://corp.test/").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("http://badexample.com/").unwrap()).unwrap().is_some(), "must enforce label boundary");
  assert!(dom.resolve_for(&Url::parse("http://notcorp.test/").unwrap()).unwrap().is_some(), "must enforce label boundary");
  assert!(dom.resolve_for(&Url::parse("https://api.port.test:8443/").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("https://sub.api.port.test:8443/").unwrap()).unwrap().is_none());
  assert!(dom.resolve_for(&Url::parse("https://api.port.test:443/").unwrap()).unwrap().is_some());
  assert!(dom.resolve_for(&Url::parse("http://exact.local/").unwrap()).unwrap().is_none(), "default port 80 matches :80");
  assert!(dom.resolve_for(&Url::parse("http://exact.local:8080/").unwrap()).unwrap().is_some());

  // IPv4, IPv6 (bracketed and unbracketed), optional ports, and CIDR blocks.
  let net = base.clone().with_no_proxy("127.0.0.1, 192.168.1.5:9000, 10.0.0.0/8, ::1, [2001:db8::1]:8443, fe80::/10");
  assert!(net.resolve_for(&Url::parse("http://127.0.0.1:1234/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("http://192.168.1.5:9000/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("http://192.168.1.5:9001/").unwrap()).unwrap().is_some());
  assert!(net.resolve_for(&Url::parse("http://10.25.30.40/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("http://11.0.0.1/").unwrap()).unwrap().is_some());
  assert!(net.resolve_for(&Url::parse("http://[::1]:8080/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("https://[2001:db8::1]:8443/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("https://[2001:db8::1]:443/").unwrap()).unwrap().is_some());
  assert!(net.resolve_for(&Url::parse("http://[fe80::1234]/").unwrap()).unwrap().is_none());
  assert!(net.resolve_for(&Url::parse("http://[2001:4860:4860::8888]/").unwrap()).unwrap().is_some());

  // CIDR /0 matches all addresses of the same family.
  let all_v4 = base.clone().with_no_proxy("0.0.0.0/0");
  assert!(all_v4.resolve_for(&Url::parse("http://93.184.216.34/").unwrap()).unwrap().is_none());
  assert!(all_v4.resolve_for(&Url::parse("http://[::1]/").unwrap()).unwrap().is_some());

  // Validation accepts valid rules and rejects invalid CIDRs and ports.
  assert!(validate_http_config(&HttpConfig::default().with_proxy(net)).is_ok());
  assert!(validate_http_config(&HttpConfig::default().with_proxy(base.clone().with_no_proxy(" , , "))).is_ok());
  for bad in ["10.0.0.0/33", "::1/129", "10.0.0.0/abc", "notanip/24", "example.com:0", "example.com:99999", "example.com:abc", "[::1", "[::1]:0", ":8080", "."] {
    let err = validate_http_config(&HttpConfig::default().with_proxy(base.clone().with_no_proxy(bad))).expect_err(&format!("expected validation error for no_proxy='{bad}'"));
    assert_eq!(err.path, "proxy.no_proxy", "wrong path for '{bad}': {err}");
  }
}

#[test]
fn proxy_no_proxy_normalizes_ipv4_mapped_ipv6_and_cidr_boundaries() {
  let base = ProxyConfig::all("http://proxy.local:8080");

  // IPv4 exact IP and CIDR rules match IPv4-mapped IPv6 targets (and vice versa).
  let v4_rules = base.clone().with_no_proxy("127.0.0.1, 10.0.0.0/8, 192.168.1.5:9000");
  assert!(v4_rules.resolve_for(&Url::parse("http://[::ffff:127.0.0.1]:8080/").unwrap()).unwrap().is_none());
  assert!(v4_rules.resolve_for(&Url::parse("http://[::ffff:10.1.2.3]/").unwrap()).unwrap().is_none());
  assert!(v4_rules.resolve_for(&Url::parse("http://[::ffff:11.0.0.1]/").unwrap()).unwrap().is_some());
  assert!(v4_rules.resolve_for(&Url::parse("http://[::ffff:192.168.1.5]:9000/").unwrap()).unwrap().is_none());
  assert!(v4_rules.resolve_for(&Url::parse("http://[::ffff:192.168.1.5]:9001/").unwrap()).unwrap().is_some());

  // IPv4-mapped IPv6 rules normalize to IPv4 and match plain IPv4 targets.
  let mapped_rules = base.clone().with_no_proxy("::ffff:10.0.0.0/104, [::ffff:192.168.1.5]:9000");
  assert!(mapped_rules.resolve_for(&Url::parse("http://10.42.0.1/").unwrap()).unwrap().is_none());
  assert!(mapped_rules.resolve_for(&Url::parse("http://[::ffff:10.42.0.1]/").unwrap()).unwrap().is_none());
  assert!(mapped_rules.resolve_for(&Url::parse("http://11.0.0.1/").unwrap()).unwrap().is_some());
  assert!(mapped_rules.resolve_for(&Url::parse("http://192.168.1.5:9000/").unwrap()).unwrap().is_none());
  assert!(mapped_rules.resolve_for(&Url::parse("http://192.168.1.5:9001/").unwrap()).unwrap().is_some());

  // CIDR /0, /32, and /128 boundary checks.
  let boundaries = base.clone().with_no_proxy("10.0.0.1/32, 2001:db8::1/128");
  assert!(boundaries.resolve_for(&Url::parse("http://10.0.0.1/").unwrap()).unwrap().is_none());
  assert!(boundaries.resolve_for(&Url::parse("http://[::ffff:10.0.0.1]/").unwrap()).unwrap().is_none());
  assert!(boundaries.resolve_for(&Url::parse("http://10.0.0.2/").unwrap()).unwrap().is_some());
  assert!(boundaries.resolve_for(&Url::parse("http://[2001:db8::1]/").unwrap()).unwrap().is_none());
  assert!(boundaries.resolve_for(&Url::parse("http://[2001:db8::2]/").unwrap()).unwrap().is_some());

  let all_v4 = base.clone().with_no_proxy("0.0.0.0/0");
  assert!(all_v4.resolve_for(&Url::parse("http://[::ffff:93.184.216.34]/").unwrap()).unwrap().is_none());
  assert!(all_v4.resolve_for(&Url::parse("http://[::1]/").unwrap()).unwrap().is_some());

  let all_v6 = base.clone().with_no_proxy("::/0");
  assert!(all_v6.resolve_for(&Url::parse("http://[::1]/").unwrap()).unwrap().is_none());
  assert!(all_v6.resolve_for(&Url::parse("http://10.0.0.1/").unwrap()).unwrap().is_some());
}

#[tokio::test]
async fn proxy_no_proxy_bypasses_initial_request_and_redirect_hop() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let origin_hits = Arc::new(AtomicUsize::new(0));
  let origin_hits_srv = Arc::clone(&origin_hits);
  let origin_srv = spawn_raw_server(move |mut sock| {
    let hits = Arc::clone(&origin_hits_srv);
    async move {
      let mut leftover = Vec::new();
      if read_http_request(&mut sock, &mut leftover).await.is_some() {
        hits.fetch_add(1, Ordering::SeqCst);
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndirect-ok").await;
      }
    }
  })
  .await;

  let redirect_target = origin_srv.url_for("/bypassed");
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let proxy_hits_srv = Arc::clone(&proxy_hits);
  let proxy_srv = spawn_raw_server(move |mut sock| {
    let hits = Arc::clone(&proxy_hits_srv);
    let loc = redirect_target.clone();
    async move {
      let mut leftover = Vec::new();
      if read_http_request(&mut sock, &mut leftover).await.is_some() {
        hits.fetch_add(1, Ordering::SeqCst);
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    }
  })
  .await;

  let ctx = Context::new();
  let proxy_cfg = ProxyConfig::http(proxy_srv.url()).with_no_proxy(format!("127.0.0.1:{}", origin_srv.port()));
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(proxy_cfg)).unwrap();

  // 1. Initial request to external.example goes through proxy, which redirects to bypassed 127.0.0.1:<origin_port>.
  let body = http.get("http://external.example/start").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
  assert_eq!(body, "direct-ok");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "only initial hop should hit proxy");
  assert_eq!(origin_hits.load(Ordering::SeqCst), 1, "redirect hop must bypass proxy and hit origin directly");

  // 2. Direct initial request to bypassed host skips proxy completely.
  let body2 = http.get(origin_srv.url_for("/direct")).send().await.unwrap().text().await.unwrap();
  assert_eq!(body2, "direct-ok");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "bypassed initial request must not hit proxy");
  assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

  ctx.fiber().dispose().await.unwrap();
}
