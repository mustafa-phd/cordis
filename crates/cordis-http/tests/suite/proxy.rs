use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cordis_core::Context;
use cordis_http::{Http, HttpConfig, HttpErrorCode, NoProxy, ProxyConfig, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX, validate_http_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

async fn read_http_request(sock: &mut TcpStream) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 4096];
  let header_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
  };
  let head_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
  let mut lines = head_text.split("\r\n");
  let req_line = lines.next()?.to_owned();
  let mut headers = Vec::new();
  let mut content_len = 0usize;
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':') {
      let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim().to_owned());
      if kl == "content-length" {
        content_len = vt.parse().unwrap_or(0);
      }
      headers.push((kl, vt));
    }
  }
  let mut body = buf[header_end..].to_vec();
  while body.len() < content_len {
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_len);
  Some((req_line, headers, body))
}

#[test]
fn validate_http_config_rejects_invalid_proxy_and_no_proxy() {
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

  for bad_rule in ["", "10.0.0.0/33", "::1/129", "notanip/24", "example.com:0", "example.com:notaport", "[::1", "bad host"] {
    let cfg = HttpConfig::default().with_proxy(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy(NoProxy::from_rules([bad_rule])));
    let err = validate_http_config(&cfg).expect_err(&format!("expected NO_PROXY rule {bad_rule:?} to fail validation"));
    assert_eq!(err.path, "proxy.no_proxy[0]");
  }

  let valid = HttpConfig::default().with_proxy(
    ProxyConfig::http("http://user:pass@127.0.0.1:8080")
      .with_https_proxy("http://127.0.0.1:8443")
      .with_no_proxy(NoProxy::from_string("localhost, .internal.example, 127.0.0.1:8080, [::1]:8443, 10.0.0.0/8, fe80::/10")),
  );
  assert!(validate_http_config(&valid).is_ok());
}

#[test]
fn no_proxy_matching_exact_suffix_port_wildcard_ip_and_cidr() {
  let wildcard = NoProxy::from_string("*");
  assert!(wildcard.matches_url(&Url::parse("https://anything.example.com/path").unwrap()));
  assert!(wildcard.matches_url(&Url::parse("http://198.51.100.10:8080/").unwrap()));

  let np = NoProxy::from_string("example.com, .corp.local, api.test:8443, 127.0.0.1, [::1]:9000, 10.0.0.0/8, 192.168.1.0/24, fe80::/10, fc00::/7");
  assert!(np.matches_url(&Url::parse("http://example.com/a").unwrap()));
  assert!(np.matches_url(&Url::parse("https://sub.EXAMPLE.com./a").unwrap()));
  assert!(!np.matches_url(&Url::parse("https://notexample.com/a").unwrap()));

  assert!(np.matches_url(&Url::parse("http://svc.corp.local/").unwrap()));
  assert!(np.matches_url(&Url::parse("http://corp.local/").unwrap()));

  assert!(np.matches_url(&Url::parse("https://api.test:8443/v1").unwrap()));
  assert!(!np.matches_url(&Url::parse("https://api.test:443/v1").unwrap()));

  assert!(np.matches_url(&Url::parse("http://127.0.0.1:1234/").unwrap()));
  assert!(np.matches_url(&Url::parse("http://[::1]:9000/").unwrap()));
  assert!(!np.matches_url(&Url::parse("http://[::1]:9001/").unwrap()));

  assert!(np.matches_url(&Url::parse("http://10.42.99.1/").unwrap()));
  assert!(np.matches_url(&Url::parse("http://192.168.1.55/").unwrap()));
  assert!(!np.matches_url(&Url::parse("http://192.168.2.55/").unwrap()));

  assert!(np.matches_url(&Url::parse("http://[fe80::1]/").unwrap()));
  assert!(np.matches_url(&Url::parse("http://[fd12:3456::1]/").unwrap()));
  assert!(!np.matches_url(&Url::parse("http://[2001:db8::1]/").unwrap()));
}

#[test]
fn proxy_config_from_env_and_scheme_precedence_and_redaction() {
  let _ = ProxyConfig::from_env();

  let env_map: HashMap<&str, &str> = HashMap::from([
    ("http_proxy", "http://alice:top-secret-pw@proxy-http.local:8080"),
    ("HTTPS_PROXY", "http://bob:https-secret@proxy-https.local:8443"),
    ("ALL_PROXY", "http://all-user:all-secret@proxy-all.local:9000"),
    ("no_proxy", "internal.local, 10.0.0.0/8"),
  ]);
  let cfg = ProxyConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()));
  assert_eq!(cfg.http_proxy.as_deref(), Some("http://alice:top-secret-pw@proxy-http.local:8080"));
  assert_eq!(cfg.https_proxy.as_deref(), Some("http://bob:https-secret@proxy-https.local:8443"));
  assert_eq!(cfg.all_proxy.as_deref(), Some("http://all-user:all-secret@proxy-all.local:9000"));
  assert_eq!(cfg.no_proxy.rules(), &["internal.local", "10.0.0.0/8"]);

  let dbg = format!("{cfg:?}");
  assert!(!dbg.contains("top-secret-pw"), "http_proxy password leaked in Debug: {dbg}");
  assert!(!dbg.contains("https-secret"), "https_proxy password leaked in Debug: {dbg}");
  assert!(!dbg.contains("all-secret"), "all_proxy password leaked in Debug: {dbg}");

  // Scheme precedence: https_proxy > all_proxy; http_proxy > all_proxy; fallback to all_proxy.
  let p_https = cfg.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_https.host, "proxy-https.local");
  assert_eq!(p_https.port, 8443);
  assert!(!format!("{p_https:?}").contains("https-secret"));

  let p_http = cfg.resolve_for(&Url::parse("http://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_http.host, "proxy-http.local");
  assert_eq!(p_http.port, 8080);

  let fallback_only = ProxyConfig::all("http://proxy-all.local:9000").with_no_proxy(NoProxy::from_string("internal.local"));
  let p_fb = fallback_only.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!(p_fb.host, "proxy-all.local");
  assert_eq!(p_fb.port, 9000);
  assert!(fallback_only.resolve_for(&Url::parse("https://sub.internal.local/").unwrap()).unwrap().is_none());
}

#[tokio::test]
async fn http_proxy_forwards_absolute_form_with_auth_body_and_no_proxy_bypass() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  // Real origin server
  let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let origin_addr = origin_listener.local_addr().unwrap();
  let origin_hits = Arc::new(AtomicUsize::new(0));
  let origin_hits_srv = Arc::clone(&origin_hits);
  let origin_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = origin_listener.accept().await else {
        break;
      };
      let hits = Arc::clone(&origin_hits_srv);
      tokio::spawn(async move {
        let Some((req_line, _headers, body)) = read_http_request(&mut sock).await else {
          return;
        };
        hits.fetch_add(1, Ordering::SeqCst);
        let payload = format!("origin:{req_line}:{}", String::from_utf8_lossy(&body));
        let frame = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len());
        let _ = sock.write_all(frame.as_bytes()).await;
      });
    }
  });

  // Real forward HTTP proxy server
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let seen_req_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let seen_proxy_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
  let (proxy_hits_srv, lines_srv, auth_srv) = (Arc::clone(&proxy_hits), Arc::clone(&seen_req_lines), Arc::clone(&seen_proxy_auth));
  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let (hits, lines, auths) = (Arc::clone(&proxy_hits_srv), Arc::clone(&lines_srv), Arc::clone(&auth_srv));
      tokio::spawn(async move {
        let Some((req_line, headers, body)) = read_http_request(&mut client_sock).await else {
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
      });
    }
  });

  let ctx = Context::new();
  let proxy_url = format!("http://alice%40corp:p%3Ass@127.0.0.1:{}", proxy_addr.port());
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(&proxy_url))).unwrap();

  // 1. GET through proxy: verifies absolute-form request target + Basic Proxy-Authorization + chunked response
  let target_get = format!("http://127.0.0.1:{}/hello?x=1", origin_addr.port());
  let body = http.get(&target_get).send().await.unwrap().text().await.unwrap();
  assert_eq!(body, "origin:GET /hello?x=1 HTTP/1.1:");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
  assert_eq!(seen_req_lines.lock().unwrap()[0], format!("GET {target_get} HTTP/1.1"));
  let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("alice@corp:p:ss"));
  assert_eq!(seen_proxy_auth.lock().unwrap()[0].as_deref(), Some(expected_auth.as_str()));

  // 2. POST with body through proxy
  let target_post = format!("http://127.0.0.1:{}/submit", origin_addr.port());
  let post_body = http.post(&target_post).body("payload-123").send().await.unwrap().text().await.unwrap();
  assert_eq!(post_body, "origin:POST /submit HTTP/1.1:payload-123");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);

  // 3. NoProxy bypass: connects directly to origin without touching proxy
  let bypassed_http = http.extend(HttpConfig::default().with_proxy(ProxyConfig::http(&proxy_url).with_no_proxy(NoProxy::from_string(&format!("127.0.0.1:{}", origin_addr.port())))));
  let direct_body = bypassed_http.get(&target_get).send().await.unwrap().text().await.unwrap();
  assert_eq!(direct_body, "origin:GET /hello?x=1 HTTP/1.1:");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 2, "bypassed request must not hit proxy");
  assert_eq!(origin_hits.load(Ordering::SeqCst), 3);

  proxy_srv.abort();
  origin_srv.abort();
}

#[tokio::test]
async fn proxy_redirect_reevaluates_no_proxy_strips_auth_and_preserves_ssrf() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  // Origin B (bypassed by NO_PROXY)
  let origin_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let origin_b_addr = origin_b_listener.local_addr().unwrap();
  let origin_b_seen_pauth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let origin_b_seen_srv = Arc::clone(&origin_b_seen_pauth);
  let origin_b_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = origin_b_listener.accept().await else {
        break;
      };
      let seen = Arc::clone(&origin_b_seen_srv);
      tokio::spawn(async move {
        let Some((_, headers, _)) = read_http_request(&mut sock).await else {
          return;
        };
        let pauth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
        seen.lock().unwrap().push(pauth);
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\norigin-b").await;
      });
    }
  });

  // Origin A (proxied, redirects to Origin B)
  let origin_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let origin_a_addr = origin_a_listener.local_addr().unwrap();
  let redirect_target = format!("http://127.0.0.1:{}/final", origin_b_addr.port());
  let redirect_target_srv = redirect_target.clone();
  let origin_a_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = origin_a_listener.accept().await else {
        break;
      };
      let loc = redirect_target_srv.clone();
      tokio::spawn(async move {
        let Some(_) = read_http_request(&mut sock).await else {
          return;
        };
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });

  // Forward proxy
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let proxy_hits_srv = Arc::clone(&proxy_hits);
  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let hits = Arc::clone(&proxy_hits_srv);
      tokio::spawn(async move {
        let Some((req_line, _, _)) = read_http_request(&mut client_sock).await else {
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
      });
    }
  });

  let ctx = Context::new();
  let proxy_cfg = ProxyConfig::http(format!("http://user:pw@127.0.0.1:{}", proxy_addr.port())).with_no_proxy(NoProxy::from_string(&format!("127.0.0.1:{}", origin_b_addr.port())));
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(proxy_cfg.clone())).unwrap();

  // Hop 1 hits Origin A via proxy; Hop 2 redirects to Origin B which matches NO_PROXY -> direct!
  let body = http
    .get(format!("http://127.0.0.1:{}/start", origin_a_addr.port()))
    .header("proxy-authorization", "Basic explicit-header")
    .redirect(RedirectMode::Follow)
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(body, "origin-b");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "only hop 1 should go through proxy");
  assert_eq!(origin_b_seen_pauth.lock().unwrap().as_slice(), &[None], "proxy-authorization must be stripped on cross-host redirect");

  // SSRF check: block_private_ips=true (allow_loopback=false) still blocks private/loopback targets even with proxy configured.
  let ssrf_err = http.request(&format!("http://127.0.0.1:{}/start", origin_a_addr.port()), RequestConfig::new().block_private_ips(true).proxy(proxy_cfg)).await.unwrap_err();
  assert_eq!(ssrf_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(ssrf_err.message().starts_with(SSRF_BLOCKED_PREFIX));
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "SSRF-blocked request must not touch proxy");

  proxy_srv.abort();
  origin_a_srv.abort();
  origin_b_srv.abort();
}

#[cfg(feature = "tls")]
mod https_connect_tests {
  use std::io::Cursor;

  use cordis_http::{HttpTlsConfig, pq_crypto_provider};
  use rustls::ServerConfig;
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer};

  use super::*;

  // ECDSA P-256 test PKI (SAN: localhost, 127.0.0.1)
  const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBkTCCATegAwIBAgICEAAwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HjEcMBoGA1UEAwwTQ29yZGlzIFRlc3QgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABFdmQXCTd3l16drTeHdSRKE24rBTmO6psqyxTIskyTIU8zR98eO/
vaZkIqt/Q4zVRmJsqsWlZ+tOm46vCu5/ZEOjYzBhMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAf
BgNVHSMEGDAWgBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAKBggqhkjOPQQDAgNIADBF
AiANIIBnlwLeBl7hsKDYR3KJvDLR8cgtqOhPpuzldFDJ3AIhANLWOKl9UrNIPKYK
wL/EuADw1qAxPMgGn8+QO60Kwsnu
-----END CERTIFICATE-----
";

  const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgICEAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
gr6T+CCV/Uaz6nGSZZGY5NuZ1pezXWRhslpRj6qt4bkWqPhi6eFfKBkJ3AnV802g
zO6sBTk8CB340ZuCrSg/t6OBjzCBjDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8A
AAEwHQYDVR0OBBYEFP8xKw7EfjD+enx6KXwqVx8/eBlLMB8GA1UdIwQYMBaAFJI+
nS8OFEC2ZM7P8OTHQRrSw8OyMAoGCCqGSM49BAMCA0kAMEYCIQDV2rfOxhZdx9wS
tdqLaM6DnHrJUnHda0Hy5+VNE4OfyQIhAN5+ckcdIlOT9cAlRyCkgkT7TdOlFs+1
vMEhMH/hWubw
-----END CERTIFICATE-----
";

  const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGCb3MLXVALgGgvfO
54QBfHWwe1/V27lR6Y74AN5AiyihRANCAASCvpP4IJX9RrPqcZJlkZjk25nWl7Nd
ZGGyWlGPqq3huRao+GLp4V8oGQncCdXzTaDM7qwFOTwIHfjRm4KtKD+3
-----END PRIVATE KEY-----
";

  fn build_tls_server_config() -> Arc<ServerConfig> {
    let mut cert_reader = Cursor::new(TEST_SERVER_CERT_PEM.as_bytes());
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_reader).map(Result::unwrap).collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();
    let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false)).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(certs, key).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  #[tokio::test]
  async fn https_connect_tunnel_over_rustls_and_non_200_error_redaction() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let server_tls = build_tls_server_config();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_saw_pauth = Arc::new(AtomicUsize::new(0));
    let origin_saw_srv = Arc::clone(&origin_saw_pauth);

    let origin_srv = tokio::spawn(async move {
      loop {
        let Ok((sock, _)) = origin_listener.accept().await else {
          break;
        };
        let tls_cfg = Arc::clone(&server_tls);
        let saw_pauth = Arc::clone(&origin_saw_srv);
        tokio::spawn(async move {
          let std_sock = sock.into_std().unwrap();
          std_sock.set_nonblocking(false).unwrap();
          let _ = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let conn = rustls::ServerConnection::new(tls_cfg).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, std_sock);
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
            let req_text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            if req_text.contains("proxy-authorization") {
              saw_pauth.fetch_add(1, Ordering::SeqCst);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntunnel-ok!");
            let _ = stream.flush();
          })
          .await;
        });
      }
    });

    // Real CONNECT proxy server
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("proxyuser:very-secret-pass"));
    let expected_auth_srv = expected_auth.clone();
    let connect_count = Arc::new(AtomicUsize::new(0));
    let connect_count_srv = Arc::clone(&connect_count);

    let proxy_srv = tokio::spawn(async move {
      loop {
        let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
          break;
        };
        let exp_auth = expected_auth_srv.clone();
        let cnt = Arc::clone(&connect_count_srv);
        tokio::spawn(async move {
          let Some((req_line, headers, _)) = read_http_request(&mut client_sock).await else {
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
        });
      }
    });

    let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default().with_tls(tls.clone()).with_proxy(ProxyConfig::https(format!("http://proxyuser:very-secret-pass@127.0.0.1:{}", proxy_addr.port())))).unwrap();

    // 1. Successful HTTPS request over CONNECT tunnel
    let text = http.get(format!("https://127.0.0.1:{}/secure", origin_addr.port())).send().await.unwrap().text().await.unwrap();
    assert_eq!(text, "tunnel-ok!");
    assert_eq!(connect_count.load(Ordering::SeqCst), 1);
    assert_eq!(origin_saw_pauth.load(Ordering::SeqCst), 0, "Proxy-Authorization must not be leaked to HTTPS origin");

    // 2. Non-200 CONNECT response (407) fails cleanly without leaking proxy password
    let bad_http = http.extend(HttpConfig::default().with_tls(tls).with_proxy(ProxyConfig::https(format!("http://proxyuser:wrong-secret-pass@127.0.0.1:{}", proxy_addr.port()))));
    let err = bad_http.get(format!("https://127.0.0.1:{}/secure", origin_addr.port())).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert!(err.message().contains("407"), "expected 407 in error message: {}", err.message());
    assert!(!err.message().contains("wrong-secret-pass"), "proxy password leaked in CONNECT error: {}", err.message());

    proxy_srv.abort();
    origin_srv.abort();
  }

  #[tokio::test]
  async fn concurrent_https_proxy_connect_errors_are_isolated_per_request() {
    use cordis_fs::Fs;
    use cordis_http::{NtexHttpTransport, NtexTransportConfig};
    use tokio::sync::Notify;

    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let stall_entered = Arc::new(Notify::new());
    let stall_entered_srv = Arc::clone(&stall_entered);

    let proxy_srv = tokio::spawn(async move {
      loop {
        let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
          break;
        };
        let gate = Arc::clone(&stall_entered_srv);
        tokio::spawn(async move {
          let Some((req_line, _headers, _)) = read_http_request(&mut client_sock).await else {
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
        });
      }
    });

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with(
      &ctx,
      HttpConfig::default().with_proxy(ProxyConfig::https(format!("http://proxyuser:secret-concurrent-pass@127.0.0.1:{}", proxy_addr.port()))),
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
    proxy_srv.abort();
  }
}

#[tokio::test]
async fn ipv6_http_proxy_url_strips_brackets_and_forwards_requests() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let proxy_listener = match TcpListener::bind("[::1]:0").await {
    Ok(l) => l,
    Err(_) => return,
  };
  let proxy_port = proxy_listener.local_addr().unwrap().port();
  let proxy_url = format!("http://[::1]:{proxy_port}");

  let resolved = cordis_http::ResolvedProxy::from_url(&proxy_url).expect("IPv6 proxy URL must parse");
  assert_eq!(resolved.host, "::1", "IPv6 proxy host must strip surrounding brackets");
  assert_eq!(resolved.port, proxy_port);

  let seen_req_line = Arc::new(Mutex::new(String::new()));
  let seen_srv = Arc::clone(&seen_req_line);
  let proxy_srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = proxy_listener.accept().await else {
      return;
    };
    let Some((req_line, _headers, _body)) = read_http_request(&mut sock).await else {
      return;
    };
    *seen_srv.lock().unwrap() = req_line;
    let body = b"via-ipv6-proxy";
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
  });

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy_url))).unwrap();
  let text = http.get("http://example.invalid/ipv6-check").send().await.expect("IPv6 proxy request must succeed").text().await.unwrap();
  assert_eq!(text, "via-ipv6-proxy");
  assert_eq!(*seen_req_line.lock().unwrap(), "GET http://example.invalid/ipv6-check HTTP/1.1");

  ctx.fiber().dispose().await.unwrap();
  proxy_srv.abort();
}
