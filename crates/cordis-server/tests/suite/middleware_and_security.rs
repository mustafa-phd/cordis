use std::sync::Arc;
use std::time::Duration;

use crate::common::{TestRequest, send, start_server};
use cordis_core::Context;
#[cfg(feature = "tls")]
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
#[cfg(feature = "tls")]
use cordis_server::ServerTlsConfig;
#[cfg(feature = "tls")]
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{BodyLimit, FinalizedBody, Headers, HttpError, HttpResponseData, Request, RouteHooks, RouteOptions, Server, ServerConfig, async_handler, async_middleware};
#[cfg(feature = "tls")]
use ntex::SharedCfg;
#[cfg(feature = "tls")]
use ntex::client::Client;
#[cfg(feature = "tls")]
use ntex::http::Method;
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
#[cfg(feature = "tls")]
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// CORS, ACL, Forwarded / TrustProxy, Rate-Limit
// ---------------------------------------------------------------------------

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preflight_and_origin_policies() {
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};

  let ctx = Context::new();
  assert!(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Any, credentials: true, ..CorsConfig::default() }).is_err());

  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(
    &ctx,
    CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-custom".into()], max_age: Some(600), ..CorsConfig::default() },
  )
  .unwrap();
  server.get(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let pre = send(
    &server,
    TestRequest::new("OPTIONS", "/api").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "authorization"),
  )
  .await;
  assert_eq!(pre.status, 204);
  assert_eq!(pre.headers().get("access-control-allow-origin").as_deref(), Some("https://app.example"));
  assert_eq!(pre.headers().get("access-control-allow-credentials").as_deref(), Some("true"));
  assert_eq!(pre.headers().get("access-control-allow-headers").as_deref(), Some("authorization"));
  assert_eq!(pre.headers().get("access-control-max-age").as_deref(), Some("600"));
  let pre_vary = pre.headers().get_all("vary");
  assert_eq!(pre_vary.iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1, "Vary: Origin must appear once: {pre_vary:?}");
  assert!(pre_vary.iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")), "reflected preflight must include Vary: Access-Control-Request-Headers: {pre_vary:?}");

  // Reflected preflight without Access-Control-Request-Headers still emits Vary: Access-Control-Request-Headers
  let pre_no_hdr = send(&server, TestRequest::new("OPTIONS", "/api").header("origin", "https://app.example").header("access-control-request-method", "POST")).await;
  assert_eq!(pre_no_hdr.status, 204);
  assert!(pre_no_hdr.headers().get("access-control-allow-headers").is_none());
  assert!(pre_no_hdr.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

  // Missing Origin and disallowed Origin under non-wildcard policy must still emit Vary: Origin
  let no_origin = send(&server, TestRequest::get("/api")).await;
  assert_eq!(no_origin.status, 200);
  assert!(no_origin.headers().get("access-control-allow-origin").is_none());
  assert_eq!(no_origin.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);

  let other = send(&server, TestRequest::get("/api").header("origin", "https://evil.example")).await;
  assert_eq!(other.status, 200);
  assert!(other.headers().get("access-control-allow-origin").is_none());
  assert_eq!(other.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);

  // Control characters / CRLF in Access-Control-Request-Headers are rejected cleanly
  let bad_tab = send(
    &server,
    TestRequest::new("OPTIONS", "/api").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-good\tx-bad"),
  )
  .await;
  assert_eq!(bad_tab.status, 400);
  assert!(bad_tab.headers().get("access-control-allow-headers").is_none());

  for bad_val in ["x-foo\x00bar", "x-foo\x0bbar", "x-foo\x7fbar", "x-foo\rbar", "x-foo\nbar", "x-foo\r\nX-Injected: evil"] {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
    let raw_req = format!(
      "OPTIONS /api HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {bad_val}\r\n\r\n",
      server.port()
    );
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let raw_resp = String::from_utf8_lossy(&buf);
    assert!(!raw_resp.to_ascii_lowercase().contains("x-injected"), "CRLF injection leaked into response: {raw_resp:?}");
    if !bad_val.contains("\r\n") {
      assert!(raw_resp.starts_with("HTTP/1.1 400"), "control-char preflight {bad_val:?} must be rejected with 400, got: {raw_resp:?}");
    }
  }

  ctx.fiber().dispose().await.unwrap();

  // Static allowed_headers must NOT emit Vary: Access-Control-Request-Headers
  let ctx_static = Context::new();
  let srv_static = start_server(&ctx_static, ServerConfig::default()).await;
  cors::register(&ctx_static, CorsConfig { origin: OriginPolicy::List(vec!["https://a.example".into()]), allowed_headers: Some(vec!["content-type".into()]), ..CorsConfig::default() }).unwrap();
  srv_static.get(&ctx_static, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let pre_static =
    send(&srv_static, TestRequest::new("OPTIONS", "/api").header("origin", "https://a.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-custom"))
      .await;
  assert_eq!(pre_static.status, 204);
  assert_eq!(pre_static.headers().get("access-control-allow-headers").as_deref(), Some("content-type"));
  assert!(pre_static.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  assert!(!pre_static.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));
  ctx_static.fiber().dispose().await.unwrap();

  // Wildcard OriginPolicy::Any must NOT emit Vary: Origin
  let ctx_any = Context::new();
  let srv_any = start_server(&ctx_any, ServerConfig::default()).await;
  cors::register(&ctx_any, CorsConfig { origin: OriginPolicy::Any, ..CorsConfig::default() }).unwrap();
  srv_any.get(&ctx_any, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let any_resp = send(&srv_any, TestRequest::get("/api").header("origin", "https://any.example")).await;
  assert_eq!(any_resp.status, 200);
  assert_eq!(any_resp.headers().get("access-control-allow-origin").as_deref(), Some("*"));
  assert!(!any_resp.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  ctx_any.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_host_allow_and_deny() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into()])), deny_hosts: vec!["blocked.example.com".into()] }).unwrap();
  server.get(&ctx, "/secret", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let ok = send(&server, TestRequest::get("/secret").header("host", "api.example.com:8080")).await;
  assert_eq!(ok.status, 200);

  let denied = send(&server, TestRequest::get("/secret").header("host", "blocked.example.com")).await;
  assert_eq!(denied.status, 404);

  let unlisted = send(&server, TestRequest::get("/secret").header("host", "other.org")).await;
  assert_eq!(unlisted.status, 404);

  let ctx2 = Context::new();
  let server2 = start_server(&ctx2, ServerConfig::default()).await;
  let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
  acl::register(&ctx2, deny_cfg.clone()).unwrap();
  server2.get(&ctx2, "/internal-status", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
    assert!(!deny_cfg.allows_host(bypass), "AclConfig::allows_host({bypass:?}) must be false");
    let resp = send(&server2, TestRequest::get("/internal-status").header("host", bypass)).await;
    assert!(matches!(resp.status, 400 | 404), "host {bypass:?} must be denied, got {}", resp.status);
  }

  let ok2 = send(&server2, TestRequest::get("/internal-status").header("host", "public.example.com.")).await;
  assert_eq!(ok2.status, 200);

  let allow_cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com.".into(), "[::1]".into()])), deny_hosts: vec![] };
  assert!(allow_cfg.allows_host("api.example.com."));
  assert!(allow_cfg.allows_host("api.example.com.:8443"));
  assert!(allow_cfg.allows_host("[::1]:8080"));
  assert!(!allow_cfg.allows_host("example.com."));
  assert!(!allow_cfg.allows_host(""));
  assert!(!allow_cfg.allows_host("."));

  ctx2.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_allows_host_ipv6_ports_wildcards_and_malformed() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};

  let cfg = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["[::1]:9000".into(), "2001:0db8::1".into(), "*.example.com".into(), "127.0.0.1:8080".into()])),
    deny_hosts: vec!["[2001:db8::bad]:443".into(), "blocked.example.com:8443".into()],
  };

  assert!(cfg.allows_host("[::1]:8080"));
  assert!(cfg.allows_host("[::1]"));
  assert!(cfg.allows_host("::1"));
  assert!(cfg.allows_host("[0:0:0:0:0:0:0:1]:8080"));
  assert!(cfg.allows_host("[2001:db8::1]:443"));
  assert!(cfg.allows_host("[2001:0DB8::1]:443"));
  assert!(cfg.allows_host("2001:db8::1"));
  assert!(!cfg.allows_host("[2001:db8::2]:443"));

  assert!(cfg.allows_host("api.example.com:8080"));
  assert!(cfg.allows_host("a.b.example.com"));
  assert!(!cfg.allows_host("example.com"));
  assert!(!cfg.allows_host("evil-example.com"));
  assert!(!cfg.allows_host("blocked.example.com"));
  assert!(!cfg.allows_host("blocked.example.com:443"));
  assert!(cfg.allows_host("127.0.0.1"));
  assert!(cfg.allows_host("127.0.0.1:3000"));

  assert!(!cfg.allows_host("[::1"));
  assert!(!cfg.allows_host("[::1]evil"));
  assert!(!cfg.allows_host("[not-an-ip]:8080"));

  let mut many_wildcards: Vec<String> = (0..256).map(|i| format!("*.tenant-{i}.service.internal")).collect();
  many_wildcards.push("*.sub.example.org".into());
  let large_matcher = AclConfig { allowed_hosts: Some(AllowedHosts::List(many_wildcards)), deny_hosts: vec!["*.blocked.tenant-42.service.internal".into()] }.compile();
  assert!(large_matcher.allows_host("api.tenant-42.service.internal"));
  assert!(large_matcher.allows_host("a.b.c.tenant-255.service.internal:8443"));
  assert!(large_matcher.allows_host("deep.sub.example.org."));
  assert!(!large_matcher.allows_host("tenant-42.service.internal"));
  assert!(!large_matcher.allows_host("evil-tenant-42.service.internal"));
  assert!(!large_matcher.allows_host("x.blocked.tenant-42.service.internal"));
  assert!(!cfg.allows_host("api.example.com:notaport"));

  let deny_v6 = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["[::1]".into(), "[2001:db8::1]:443".into()] };
  assert!(!deny_v6.allows_host("[::1]:8080"));
  assert!(!deny_v6.allows_host("::1"));
  assert!(!deny_v6.allows_host("[2001:db8::1]:443"));
  assert!(!deny_v6.allows_host("2001:db8::1"));
  assert!(deny_v6.allows_host("[2001:db8::2]:443"));
  assert!(!deny_v6.allows_host("[::1"));

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["[::1]".into()])), deny_hosts: vec![] }).unwrap();
  server.get(&ctx, "/v6", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let ok = send(&server, TestRequest::get("/v6").header("host", "[::1]:8080")).await;
  assert_eq!(ok.status, 200);

  let denied = send(&server, TestRequest::get("/v6").header("host", "[2001:db8::1]:443")).await;
  assert_eq!(denied.status, 404);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_normalizes_ipv4_mapped_ipv6_hosts() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};

  let mapped_loopback_forms = [
    "[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "::ffff:127.0.0.1", "[::ffff:7f00:1]", "[::ffff:7f00:1]:8080", "::ffff:7f00:1", "[::FFFF:7F00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]",
    "[0:0:0:0:0:ffff:127.0.0.1]:8080", "0:0:0:0:0:ffff:7f00:1",
  ];

  // IPv4 deny_hosts blocks all IPv4-mapped IPv6 representations while preserving pure IPv6 and other IPv4 hosts
  let deny_v4 = AclConfig { allowed_hosts: None, deny_hosts: vec!["127.0.0.1".into()] };
  for host in mapped_loopback_forms {
    assert!(!deny_v4.allows_host(host), "IPv4 deny_hosts must block mapped IPv6 host {host:?}");
  }
  assert!(deny_v4.allows_host("[::ffff:10.0.0.1]:8080"));
  assert!(deny_v4.allows_host("[::1]:8080"));
  assert!(deny_v4.allows_host("::1"));
  assert!(deny_v4.allows_host("[2001:db8::1]:443"));
  assert!(deny_v4.allows_host("2001:db8::1"));
  for malformed in ["[::ffff:127.0.0.1", "[::ffff:127.0.0.1]:bad", "[::ffff:127.0.0.1]evil"] {
    assert!(!deny_v4.allows_host(malformed), "malformed mapped IPv6 literal {malformed:?} must be denied");
  }

  // IPv4 allowed_hosts accepts all IPv4-mapped IPv6 representations of the allowed IPv4 address
  let allow_v4 = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["127.0.0.1:8080".into()])), deny_hosts: vec![] };
  for host in mapped_loopback_forms {
    assert!(allow_v4.allows_host(host), "IPv4 allowed_hosts must allow mapped IPv6 host {host:?}");
  }
  assert!(!allow_v4.allows_host("[::ffff:10.0.0.1]"));
  assert!(!allow_v4.allows_host("[::1]:8080"));
  assert!(!allow_v4.allows_host("[2001:db8::1]:443"));

  // Symmetric: mapped-IPv6 rules in deny_hosts and allowed_hosts match IPv4 requests
  let deny_mapped = AclConfig { allowed_hosts: None, deny_hosts: vec!["[::ffff:127.0.0.1]:8080".into()] };
  assert!(!deny_mapped.allows_host("127.0.0.1"));
  assert!(!deny_mapped.allows_host("127.0.0.1:8080"));
  assert!(!deny_mapped.allows_host("[::ffff:7f00:1]:443"));
  assert!(deny_mapped.allows_host("10.0.0.1"));
  assert!(deny_mapped.allows_host("[::1]"));

  let allow_mapped = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["::ffff:7f00:1".into()])), deny_hosts: vec![] };
  assert!(allow_mapped.allows_host("127.0.0.1"));
  assert!(allow_mapped.allows_host("127.0.0.1:3000"));
  assert!(allow_mapped.allows_host("[::ffff:127.0.0.1]:8080"));
  assert!(!allow_mapped.allows_host("10.0.0.1"));
  assert!(!allow_mapped.allows_host("::1"));

  // Live HTTP integration through acl::register: IPv4 deny_hosts rejects mapped IPv6 Host headers
  let ctx_deny = Context::new();
  let srv_deny = start_server(&ctx_deny, ServerConfig::default()).await;
  acl::register(&ctx_deny, deny_v4).unwrap();
  srv_deny.get(&ctx_deny, "/check", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  for host in ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]"] {
    let resp = send(&srv_deny, TestRequest::get("/check").header("host", host)).await;
    assert_eq!(resp.status, 404, "live HTTP request with Host {host:?} must be denied by IPv4 deny_hosts");
  }
  assert_eq!(send(&srv_deny, TestRequest::get("/check").header("host", "[::1]:8080")).await.status, 200);
  assert_eq!(send(&srv_deny, TestRequest::get("/check").header("host", "10.0.0.1:8080")).await.status, 200);
  ctx_deny.fiber().dispose().await.unwrap();

  // Live HTTP integration through acl::register: IPv4 allowed_hosts accepts mapped IPv6 Host headers
  let ctx_allow = Context::new();
  let srv_allow = start_server(&ctx_allow, ServerConfig::default()).await;
  acl::register(&ctx_allow, allow_v4).unwrap();
  srv_allow.get(&ctx_allow, "/check", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  for host in ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]"] {
    let resp = send(&srv_allow, TestRequest::get("/check").header("host", host)).await;
    assert_eq!(resp.status, 200, "live HTTP request with Host {host:?} must be allowed by IPv4 allowed_hosts");
  }
  assert_eq!(send(&srv_allow, TestRequest::get("/check").header("host", "[::ffff:10.0.0.1]:8080")).await.status, 404);
  assert_eq!(send(&srv_allow, TestRequest::get("/check").header("host", "[::1]:8080")).await.status, 404);
  ctx_allow.fiber().dispose().await.unwrap();

  // Live HTTP integration through acl::register: mapped IPv6 deny_hosts rejects IPv4 Host headers
  let ctx_sym = Context::new();
  let srv_sym = start_server(&ctx_sym, ServerConfig::default()).await;
  acl::register(&ctx_sym, deny_mapped).unwrap();
  srv_sym.get(&ctx_sym, "/check", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  assert_eq!(send(&srv_sym, TestRequest::get("/check").header("host", "127.0.0.1:8080")).await.status, 404);
  assert_eq!(send(&srv_sym, TestRequest::get("/check").header("host", "10.0.0.1:8080")).await.status, 200);
  ctx_sym.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_blocks_disallowed_hosts_on_fallbacks_and_health_routes_and_route_check_applies_to_fallbacks() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};
  use cordis_server::{RoutePatternDescriptor, ServerRouteCheckEvent};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
  server.get(&ctx, "/explicit", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "explicit-ok"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/healthz", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "health-ok"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/readyz", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "internal-db-canary"))) })), RouteOptions::new()).unwrap();
  server.prefix_fallback(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "API_FALLBACK_CANARY"))) })), RouteOptions::new()).unwrap();
  server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  for (method, path) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
    let resp = send(&server, TestRequest::new(method, path).header("host", "evil.example")).await;
    assert_eq!(resp.status, 404, "{method} {path} with disallowed host must return 404");
    assert!(resp.headers().get("allow").is_none(), "{method} {path} must not leak Allow header");
    let body = resp.text();
    assert!(!body.contains("FALLBACK_CANARY"));
    assert!(!body.contains("API_FALLBACK_CANARY"));
    assert!(!body.contains("internal-db-canary"));
  }

  assert_eq!(send(&server, TestRequest::get("/explicit").header("host", "app.example")).await.text(), "explicit-ok");
  assert_eq!(send(&server, TestRequest::get("/healthz").header("host", "app.example")).await.text(), "health-ok");
  assert_eq!(send(&server, TestRequest::get("/readyz").header("host", "app.example")).await.text(), "internal-db-canary");
  assert_eq!(send(&server, TestRequest::get("/api/unmatched").header("host", "app.example")).await.text(), "API_FALLBACK_CANARY");
  assert_eq!(send(&server, TestRequest::get("/unmatched").header("host", "app.example")).await.text(), "FALLBACK_CANARY");

  ctx.fiber().dispose().await.unwrap();

  let ctx2 = Context::new();
  let server2 = start_server(&ctx2, ServerConfig::default()).await;
  ctx2
    .events()
    .on::<ServerRouteCheckEvent, _>(
      |p| {
        let RoutePatternDescriptor::Pattern { ref full_pattern, .. } = p.route.pattern;
        if p.req.header("x-skip-all").is_some() {
          return Ok(Some(true));
        }
        Ok((full_pattern == "/api" && p.req.header("x-skip-api").is_some()).then_some(true))
      },
      Default::default(),
    )
    .unwrap();
  server2.prefix_fallback(&ctx2, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "api-fb"))) })), RouteOptions::new()).unwrap();
  server2.fallback(&ctx2, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "root-fb"))) }))).unwrap();

  let normal = send(&server2, TestRequest::get("/api/miss")).await;
  assert_eq!(normal.status, 200);
  assert_eq!(normal.text(), "api-fb");

  let skipped_api = send(&server2, TestRequest::get("/api/miss").header("x-skip-api", "1")).await;
  assert_eq!(skipped_api.status, 200);
  assert_eq!(skipped_api.text(), "root-fb");

  let skipped_all = send(&server2, TestRequest::get("/api/miss").header("x-skip-all", "1")).await;
  assert_eq!(skipped_all.status, 404);
  assert!(!skipped_all.text().contains("fb"));

  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(feature = "forwarded")]
#[test]
fn forwarded_ip_range_and_trust_proxy() {
  use cordis_server::forwarded::{IpRange, TrustProxyConfig};
  use std::net::IpAddr;

  let r = IpRange::parse("10.0.0.0/8").unwrap();
  assert!(r.contains("10.1.2.3".parse::<IpAddr>().unwrap()));
  assert!(!r.contains("192.168.1.1".parse::<IpAddr>().unwrap()));
  assert!(r.contains("::ffff:10.0.0.5".parse::<IpAddr>().unwrap()));

  let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
  let resolved = cfg.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9, 10.0.0.2"));
  assert_eq!(resolved, "203.0.113.9".parse::<IpAddr>().unwrap());

  let untrusted = TrustProxyConfig::None.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9"));
  assert_eq!(untrusted, "127.0.0.1".parse::<IpAddr>().unwrap());
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_cidr_edge_prefixes_and_ipv4_mapped_v6() {
  use cordis_server::forwarded::{IpRange, TrustProxyConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  let exact_v4 = TrustProxyConfig::Ranges(vec!["198.51.100.42/32".into(), "203.0.113.7".into(), "10.9.8.7/24".into()]).compile();
  assert_eq!(exact_v4.resolve_client_ip(ip("198.51.100.42"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("198.51.100.43"), Some("1.2.3.4")), ip("198.51.100.43"));
  assert_eq!(exact_v4.resolve_client_ip(ip("203.0.113.7"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("10.9.8.250"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("10.9.9.1"), Some("1.2.3.4")), ip("10.9.9.1"));
  assert_eq!(exact_v4.resolve_client_ip(ip("::ffff:198.51.100.42"), Some("1.2.3.4")), ip("1.2.3.4"));

  let exact_v6 = TrustProxyConfig::Ranges(vec!["2001:db8::1/128".into(), "2001:db8::2".into(), "2001:db8:abcd::ffff/48".into()]).compile();
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::3"), Some("198.51.100.9")), ip("2001:db8::3"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::2"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8:abcd:9999::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8:abce::1"), Some("198.51.100.9")), ip("2001:db8:abce::1"));

  let all_v4 = TrustProxyConfig::Ranges(vec!["0.0.0.0/0".into()]).compile();
  assert_eq!(all_v4.resolve_client_ip(ip("198.51.100.1"), Some("2001:db8::99, 10.0.0.1")), ip("2001:db8::99"));
  assert_eq!(all_v4.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(all_v4.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("2001:db8::1"));

  let all_v6 = TrustProxyConfig::Ranges(vec!["::/0".into()]).compile();
  assert_eq!(all_v6.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9, 2001:db8::2")), ip("198.51.100.9"));
  assert_eq!(all_v6.resolve_client_ip(ip("198.51.100.1"), Some("1.2.3.4")), ip("198.51.100.1"));
  assert_eq!(all_v6.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("1.2.3.4")), ip("198.51.100.1"));

  let mapped_104 = IpRange::parse("::ffff:10.0.0.0/104").expect("valid /104 mapped CIDR");
  assert_eq!(mapped_104, IpRange::parse("10.0.0.0/8").unwrap());
  assert!(mapped_104.contains(ip("10.1.2.3")));
  assert!(mapped_104.contains(ip("::ffff:10.1.2.3")));
  assert!(!mapped_104.contains(ip("11.0.0.1")));
  assert!(!mapped_104.contains(ip("2001:db8::1")));
  let mapped_104_matcher = TrustProxyConfig::Ranges(vec!["::ffff:10.0.0.0/104".into()]).compile();
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("10.1.2.3"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("::ffff:10.1.2.3"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("11.0.0.1"), Some("1.2.3.4")), ip("11.0.0.1"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("2001:db8::1"), Some("1.2.3.4")), ip("2001:db8::1"));

  let mapped_128 = IpRange::parse("::ffff:127.0.0.1/128").expect("valid /128 mapped CIDR");
  let mapped_bare = IpRange::parse("::ffff:127.0.0.1").expect("valid bare mapped IP");
  assert_eq!(mapped_128, IpRange::parse("127.0.0.1/32").unwrap());
  assert_eq!(mapped_bare, mapped_128);
  for range_str in ["::ffff:127.0.0.1/128", "::ffff:127.0.0.1"] {
    let matcher = TrustProxyConfig::Ranges(vec![range_str.into()]).compile();
    assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4")), ip("1.2.3.4"));
    assert_eq!(matcher.resolve_client_ip(ip("::ffff:127.0.0.1"), Some("1.2.3.4")), ip("1.2.3.4"));
    assert_eq!(matcher.resolve_client_ip(ip("127.0.0.2"), Some("1.2.3.4")), ip("127.0.0.2"));
  }

  let mapped_96 = IpRange::parse("::ffff:0.0.0.0/96").expect("valid /96 mapped CIDR");
  assert_eq!(mapped_96, IpRange::parse("0.0.0.0/0").unwrap());
  assert!(mapped_96.contains(ip("198.51.100.1")));
  assert!(mapped_96.contains(ip("::ffff:198.51.100.1")));
  assert!(!mapped_96.contains(ip("2001:db8::1")));
  let mapped_96_matcher = TrustProxyConfig::Ranges(vec!["::ffff:0.0.0.0/96".into()]).compile();
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("2001:db8::1"));

  let mapped_8 = IpRange::parse("::ffff:10.0.0.0/8").expect("valid /8 mapped CIDR");
  assert_eq!(mapped_8, IpRange::parse("::/8").unwrap());
  assert!(!mapped_8.contains(ip("10.0.0.1")));
  assert!(!mapped_8.contains(ip("1.2.3.4")));
  assert!(!mapped_8.contains(ip("::ffff:10.0.0.1")));
  assert!(mapped_8.contains(ip("::1")));
  assert!(mapped_8.contains(ip("00ff::1")));
  assert!(!mapped_8.contains(ip("0100::1")));
  let mapped_8_matcher = TrustProxyConfig::Ranges(vec!["::ffff:10.0.0.0/8".into()]).compile();
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("10.0.0.1"), Some("198.51.100.9")), ip("10.0.0.1"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("1.2.3.4"), Some("198.51.100.9")), ip("1.2.3.4"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("::ffff:10.0.0.1"), Some("198.51.100.9")), ip("10.0.0.1"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("00ff::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("0100::1"), Some("198.51.100.9")), ip("0100::1"));

  assert_eq!(IpRange::parse("::ffff:10.0.0.0/129"), None);
  let invalid = TrustProxyConfig::Ranges(vec!["not-an-ip".into(), "10.0.0.0/33".into(), "::1/129".into(), "::ffff:10.0.0.0/129".into()]).compile();
  assert_eq!(invalid.resolve_client_ip(ip("10.0.0.1"), Some("1.2.3.4")), ip("10.0.0.1"));
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_presets_loopback_linklocal_and_uniquelocal() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  let loopback = TrustProxyConfig::Ranges(vec!["LoopBack".into()]).compile();
  assert_eq!(loopback.resolve_client_ip(ip("127.0.0.1"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("127.255.255.254"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("::1"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("128.0.0.1"), Some("198.51.100.5")), ip("128.0.0.1"));
  assert_eq!(loopback.resolve_client_ip(ip("::2"), Some("198.51.100.5")), ip("::2"));

  let linklocal = TrustProxyConfig::Ranges(vec!["LINKLOCAL".into()]).compile();
  assert_eq!(linklocal.resolve_client_ip(ip("169.254.0.1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("169.254.255.254"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("169.255.0.1"), Some("198.51.100.6")), ip("169.255.0.1"));
  assert_eq!(linklocal.resolve_client_ip(ip("fe80::1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("febf:ffff::1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("fec0::1"), Some("198.51.100.6")), ip("fec0::1"));

  let uniquelocal = TrustProxyConfig::Ranges(vec!["UniqueLocal".into()]).compile();
  assert_eq!(uniquelocal.resolve_client_ip(ip("10.0.0.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.16.0.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.31.255.254"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.32.0.1"), Some("198.51.100.7")), ip("172.32.0.1"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("192.168.1.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("192.169.1.1"), Some("198.51.100.7")), ip("192.169.1.1"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fc00::1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fdff::1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fe00::1"), Some("198.51.100.7")), ip("fe00::1"));
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_large_rule_set_o1_lookup() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  let mut rules = Vec::with_capacity(6_000);
  for b in 0..16u8 {
    for c in 0..=255u8 {
      rules.push(format!("100.{b}.{c}.0/24"));
    }
  }
  for i in 0..1_000u32 {
    let c = (i / 250) as u8;
    let d = (i % 250) as u8;
    rules.push(format!("198.18.{c}.{d}/32"));
  }
  for i in 0..1_000u16 {
    rules.push(format!("2001:db8:{i:x}::/48"));
  }

  let matcher = TrustProxyConfig::Ranges(rules).compile();
  let client_ip: IpAddr = "203.0.113.200".parse().unwrap();

  for b in [0u8, 7, 15] {
    for c in [0u8, 128, 255] {
      let peer = IpAddr::V4(Ipv4Addr::new(100, b, c, 42));
      assert_eq!(matcher.resolve_client_ip(peer, Some("203.0.113.200")), client_ip);
    }
  }
  let miss_v4 = IpAddr::V4(Ipv4Addr::new(100, 16, 0, 1));
  assert_eq!(matcher.resolve_client_ip(miss_v4, Some("203.0.113.200")), miss_v4);

  let exact_hit = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 249));
  let exact_miss = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 250));
  assert_eq!(matcher.resolve_client_ip(exact_hit, Some("203.0.113.200")), client_ip);
  assert_eq!(matcher.resolve_client_ip(exact_miss, Some("203.0.113.200")), exact_miss);

  let v6_hit = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 999, 0x1234, 0, 0, 0, 1));
  let v6_miss = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1000, 0, 0, 0, 0, 1));
  assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200")), client_ip);
  assert_eq!(matcher.resolve_client_ip(v6_miss, Some("203.0.113.200")), v6_miss);

  assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200, 198.18.0.1, 100.15.255.9")), client_ip);
}

#[cfg(all(feature = "acl", feature = "forwarded"))]
#[test]
fn precompiled_acl_and_trust_proxy_matchers_and_serde_schemas() {
  use cordis_server::acl::{AclConfig, AllowedHosts};
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  let acl_cfg = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into(), "*.svc.example.com.".into(), "[2001:0db8::1]:8443".into(), "127.0.0.1:3000".into()])),
    deny_hosts: vec!["admin.svc.example.com".into(), "*.blocked.svc.example.com".into()],
  };
  let acl_json = serde_json::to_string(&acl_cfg).unwrap();
  let acl_roundtrip: AclConfig = serde_json::from_str(&acl_json).unwrap();
  assert_eq!(acl_roundtrip, acl_cfg);

  let acl_matcher = acl_cfg.compile();
  assert!(acl_matcher.allows_host("API.EXAMPLE.COM:443"));
  assert!(acl_matcher.allows_host("api.example.com."));
  assert!(acl_matcher.allows_host("v1.svc.example.com"));
  assert!(acl_matcher.allows_host("[2001:db8::1]:443"));
  assert!(acl_matcher.allows_host("2001:db8::1"));
  assert!(acl_matcher.allows_host("127.0.0.1:8080"));
  assert!(!acl_matcher.allows_host("svc.example.com"));
  assert!(!acl_matcher.allows_host("admin.svc.example.com"));
  assert!(!acl_matcher.allows_host("x.blocked.svc.example.com"));
  assert!(!acl_matcher.allows_host("unlisted.example.com"));

  let tp_cfg = TrustProxyConfig::Ranges(vec!["LoopBack".into(), "linklocal".into(), "uniquelocal".into(), "2001:db8:abcd::/48".into()]);
  let tp_json = serde_json::to_string(&tp_cfg).unwrap();
  let tp_roundtrip: TrustProxyConfig = serde_json::from_str(&tp_json).unwrap();
  assert_eq!(tp_roundtrip, tp_cfg);

  let tp_matcher = tp_cfg.compile();
  assert_eq!(tp_matcher.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5")), "198.51.100.7".parse::<IpAddr>().unwrap());
  assert_eq!(tp_matcher.resolve_client_ip("::1".parse().unwrap(), Some("2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1")), "2606:2800:220:1::1".parse::<IpAddr>().unwrap());
  assert_eq!(tp_matcher.resolve_client_ip("169.254.10.20".parse().unwrap(), Some("203.0.113.42")), "203.0.113.42".parse::<IpAddr>().unwrap());
  assert_eq!(tp_matcher.resolve_client_ip("203.0.113.5".parse().unwrap(), Some("198.51.100.99")), "203.0.113.5".parse::<IpAddr>().unwrap());
}

#[cfg(all(feature = "acl", feature = "cors", feature = "forwarded"))]
#[tokio::test]
async fn tagged_serde_roundtrips_json_and_postcard_for_acl_cors_and_trust_proxy() {
  use cordis_server::acl::{AclConfig, AllowedHosts};
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};
  use cordis_server::forwarded::TrustProxyConfig;

  fn assert_roundtrip<T>(val: &T)
  where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
  {
    let json = serde_json::to_string(val).unwrap();
    let from_json: T = serde_json::from_str(&json).unwrap();
    assert_eq!(&from_json, val, "JSON round-trip mismatch for {json}");

    let bin = postcard::to_allocvec(val).unwrap();
    let from_bin: T = postcard::from_bytes(&bin).unwrap();
    assert_eq!(&from_bin, val, "postcard round-trip mismatch");
  }

  let acl_none = AclConfig { allowed_hosts: None, deny_hosts: vec![] };
  let acl_any = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["bad.example".into()] };
  let acl_list = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into(), "*.svc.example".into()])), deny_hosts: vec![] };
  assert_roundtrip(&acl_none);
  assert_roundtrip(&acl_any);
  assert_roundtrip(&acl_list);
  assert_ne!(serde_json::to_string(&acl_none.allowed_hosts).unwrap(), serde_json::to_string(&acl_any.allowed_hosts).unwrap());

  for origin in [OriginPolicy::Any, OriginPolicy::Reflect, OriginPolicy::Exact("https://app.example".into()), OriginPolicy::List(vec!["https://a.example".into(), "https://b.example".into()])] {
    assert_roundtrip(&origin);
  }

  for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::All(false), TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()])] {
    assert_roundtrip(&tp);
  }

  let cors_cfg = CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() };
  let cors_json = serde_json::to_string(&cors_cfg).unwrap();
  let cors_from_json: CorsConfig = serde_json::from_str(&cors_json).unwrap();
  assert_eq!(cors_from_json, cors_cfg);
  let cors_bin = postcard::to_allocvec(&cors_cfg).unwrap();
  let cors_from_bin: CorsConfig = postcard::from_bytes(&cors_bin).unwrap();
  assert_eq!(cors_from_bin, cors_cfg);

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(&ctx, cors_from_bin).unwrap();
  server.get(&ctx, "/reflect", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/reflect").header("origin", "https://browser.example")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers().get("access-control-allow-origin").as_deref(), Some("https://browser.example"));
  assert_eq!(resp.headers().get("access-control-allow-credentials").as_deref(), Some("true"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_enforces_quota_and_headers() {
  use cordis_server::rate_limit::{self, RateLimitConfig};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
  server.get(&ctx, "/rl", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let r1 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers().get("x-ratelimit-remaining").as_deref(), Some("1"));

  let r2 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers().get("x-ratelimit-remaining").as_deref(), Some("0"));

  let r3 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!(r3.status, 429);
  assert!(r3.headers().has("retry-after"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_store_prunes_expired_front_keys_before_eviction() {
  use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
  use std::time::Instant;

  let t0 = Instant::now();
  let store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 40, max_keys: 64, ..RateLimitConfig::default() });

  for i in 0..128 {
    assert!(store.check_at(&format!("old-{i}"), t0).allowed);
  }

  let t1 = t0 + Duration::from_millis(25);
  assert!(store.check_at("active-client", t1).allowed);
  assert!(!store.check_at("active-client", t1).allowed);

  let t2 = t0 + Duration::from_millis(50);
  for i in 0..16 {
    assert!(store.check_at(&format!("new-{i}"), t2).allowed);
  }

  assert!(!store.check_at("active-client", t2).allowed);

  let t3 = t0 + Duration::from_millis(65);
  assert!(store.check_at("active-client", t3).allowed);
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_store_saturation_eviction_and_expiry_reset() {
  use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};

  let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });

  let r1 = store.check("hot-client");
  assert!(r1.allowed);
  assert_eq!(r1.limit, 2);
  assert_eq!(r1.remaining, 1);
  assert!(r1.reset_secs >= 1);

  let r2 = store.check("hot-client");
  assert!(r2.allowed);
  assert_eq!(r2.remaining, 0);

  let r3 = store.check("hot-client");
  assert!(!r3.allowed);
  assert_eq!(r3.remaining, 0);

  for i in 0..512 {
    let key = format!("flood-client-{i}");
    let first = store.check(&key);
    assert!(first.allowed);
    assert_eq!(first.remaining, 1);
    let second = store.check(&key);
    assert!(second.allowed);
    assert_eq!(second.remaining, 0);
    let third = store.check(&key);
    assert!(!third.allowed);
  }

  let readmitted = store.check("hot-client");
  assert!(readmitted.allowed);
  assert_eq!(readmitted.remaining, 1);

  let t0 = std::time::Instant::now();
  let short_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 25, max_keys: 16, ..RateLimitConfig::default() });
  assert!(short_store.check_at("ephemeral", t0).allowed);
  assert!(!short_store.check_at("ephemeral", t0).allowed);
  let reset = short_store.check_at("ephemeral", t0 + Duration::from_millis(25));
  assert!(reset.allowed);
  assert_eq!(reset.remaining, 0);
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_concurrent_burst_and_eviction_under_contention() {
  use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitStore};
  use futures_util::future::join_all;
  use std::collections::BTreeSet;
  use std::sync::Barrier;

  const THREADS: usize = 32;
  const BURST: u64 = 10;

  let store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: BURST, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }));
  let barrier = Arc::new(Barrier::new(THREADS));

  let handles: Vec<_> = (0..THREADS)
    .map(|_| {
      let store = Arc::clone(&store);
      let barrier = Arc::clone(&barrier);
      std::thread::spawn(move || {
        barrier.wait();
        store.check("burst-hot-key")
      })
    })
    .collect();

  let mut allowed_remaining = BTreeSet::new();
  let mut allowed_count = 0u64;
  let mut rejected_count = 0u64;
  for h in handles {
    let res = h.join().expect("burst worker thread");
    assert_eq!(res.limit, BURST);
    assert!(res.reset_secs >= 1);
    if res.allowed {
      allowed_count += 1;
      assert!(allowed_remaining.insert(res.remaining), "duplicate remaining value {} indicates race condition", res.remaining);
    } else {
      rejected_count += 1;
      assert_eq!(res.remaining, 0);
    }
  }
  assert_eq!(allowed_count, BURST);
  assert_eq!(rejected_count, THREADS as u64 - BURST);
  assert_eq!(allowed_remaining, (0..BURST).collect::<BTreeSet<u64>>(), "allowed calls must observe exact remaining sequence 0..BURST");

  let evict_store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() }));

  let canaries: Vec<String> = (0..8).map(|i| format!("canary-{i}")).collect();
  for key in &canaries {
    assert!(evict_store.check(key).allowed);
    assert!(evict_store.check(key).allowed);
    assert!(!evict_store.check(key).allowed);
  }

  const FLOOD_THREADS: usize = 16;
  const KEYS_PER_THREAD: usize = 64;
  let flood_barrier = Arc::new(Barrier::new(FLOOD_THREADS));
  let flood_handles: Vec<_> = (0..FLOOD_THREADS)
    .map(|tid| {
      let store = Arc::clone(&evict_store);
      let barrier = Arc::clone(&flood_barrier);
      std::thread::spawn(move || {
        barrier.wait();
        for k in 0..KEYS_PER_THREAD {
          let key = format!("flood-{tid}-{k}");
          for _ in 0..3 {
            let r = store.check(&key);
            assert_eq!(r.limit, 2);
            assert!(r.remaining <= 2);
            assert!(r.reset_secs >= 1);
            if !r.allowed {
              assert_eq!(r.remaining, 0);
            }
          }
        }
      })
    })
    .collect();
  for h in flood_handles {
    h.join().expect("flood eviction thread");
  }

  for key in &canaries {
    let readmitted = evict_store.check(key);
    assert!(readmitted.allowed, "canary {key} should have been evicted by concurrent flood");
    assert_eq!(readmitted.remaining, 1);
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 8, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }).unwrap();
  server.get(&ctx, "/burst", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let responses = join_all((0..24).map(|_| {
    let srv = server.clone();
    async move { send(&srv, TestRequest::get("/burst")).await }
  }))
  .await;

  let ok_count = responses.iter().filter(|r| r.status == 200).count();
  let limited_count = responses.iter().filter(|r| r.status == 429).count();
  assert_eq!(ok_count, 8, "exactly 8 concurrent HTTP requests allowed");
  assert_eq!(limited_count, 16, "remaining 16 concurrent HTTP requests must receive 429");
  for r in responses.iter().filter(|r| r.status == 429) {
    assert!(r.headers().has("retry-after"));
    assert_eq!(r.headers().get("x-ratelimit-remaining").as_deref(), Some("0"));
  }

  let t0 = std::time::Instant::now();
  let expiry_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 30, max_keys: 16, ..RateLimitConfig::default() });
  assert!(expiry_store.check_at("win-key", t0).allowed);
  assert!(!expiry_store.check_at("win-key", t0).allowed);
  assert!(expiry_store.check_at("win-key", t0 + Duration::from_millis(30)).allowed);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "forwarded", feature = "rate-limit"))]
#[tokio::test]
async fn forwarded_malformed_xff_tokens_stop_traversal_and_prevent_rate_limit_bypass() {
  use cordis_server::forwarded::TrustProxyConfig;
  use cordis_server::rate_limit::{self, RateLimitConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  let hops2 = TrustProxyConfig::Hops(2).compile();
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, not-an-ip")), ip("127.0.0.1"));
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, ")), ip("127.0.0.1"));
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, not-an-ip, 10.0.0.2")), ip("10.0.0.2"));
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, , 10.0.0.2")), ip("10.0.0.2"));
  assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some("not-an-ip")), ip("127.0.0.1"));

  let ranges = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
  assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus")), ip("127.0.0.1"));
  assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus, 10.0.0.2")), ip("10.0.0.2"));
  assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some("bogus, 198.51.100.7, 10.0.0.2")), ip("198.51.100.7"));

  let all = TrustProxyConfig::All(true).compile();
  assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus, 10.0.0.2")), ip("10.0.0.2"));
  assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus")), ip("127.0.0.1"));

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Hops(2), ..RateLimitConfig::default() }).unwrap();
  server.get(&ctx, "/limited", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let r1 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "203.0.113.1, bogus")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers().get("x-ratelimit-remaining").as_deref(), Some("1"));

  let r2 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "203.0.113.2, invalid-token")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers().get("x-ratelimit-remaining").as_deref(), Some("0"));

  let r3 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "203.0.113.3, ")).await;
  assert_eq!(r3.status, 429, "malformed XFF token must not allow spoofing a fresh IP to bypass rate_limit");

  let t1 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "198.51.100.1, bogus, 10.0.0.2")).await;
  assert_eq!(t1.status, 200);
  let t2 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "198.51.100.2, bad-ip, 10.0.0.2")).await;
  assert_eq!(t2.status, 200);
  let t3 = send(&server, TestRequest::get("/limited").header("x-forwarded-for", "198.51.100.3, , 10.0.0.2")).await;
  assert_eq!(t3.status, 429, "malformed XFF token before trusted hop must not allow spoofing a fresh IP");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "forwarded", feature = "rate-limit"))]
#[tokio::test]
async fn forwarded_malformed_bracketed_ipv6_tokens_are_rejected_and_stop_proxy_traversal() {
  use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
  use cordis_server::rate_limit::{self, RateLimitConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  assert_eq!(parse_ip("[::1]"), Some(ip("::1")));
  assert_eq!(parse_ip("[::1]:8080"), Some(ip("::1")));
  assert_eq!(parse_ip("\"[::1]:443\""), Some(ip("::1")));
  assert_eq!(parse_ip("[::ffff:10.0.0.2]:8080"), Some(ip("10.0.0.2")));

  let malformed_tokens = ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80", "[::1][::2]", "[::1", "[]", "\"[::1]garbage\""];
  for token in malformed_tokens {
    assert_eq!(parse_ip(token), None, "expected malformed bracketed IPv6 token {token:?} to be rejected");
  }

  let ranges = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
  let hops2 = TrustProxyConfig::Hops(2).compile();
  let all = TrustProxyConfig::All(true).compile();

  assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, [::1]:8080")), ip("203.0.113.9"));

  for token in ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80"] {
    let direct_xff = format!("203.0.113.99, {token}");
    assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(&direct_xff)), ip("127.0.0.1"), "ranges must stop at peer for {token:?}");
    assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(&direct_xff)), ip("127.0.0.1"), "hops must stop at peer for {token:?}");
    assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some(&direct_xff)), ip("127.0.0.1"), "all must stop at peer for {token:?}");

    let behind_trusted_xff = format!("203.0.113.99, {token}, 10.0.0.2");
    assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(&behind_trusted_xff)), ip("10.0.0.2"), "ranges must stop at right-side trusted hop for {token:?}");
    assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(&behind_trusted_xff)), ip("10.0.0.2"), "hops must stop at right-side trusted hop for {token:?}");
    assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some(&behind_trusted_xff)), ip("10.0.0.2"), "all must stop at right-side trusted hop for {token:?}");
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), ..RateLimitConfig::default() }).unwrap();
  server.get(&ctx, "/v6-limited", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let r1 = send(&server, TestRequest::get("/v6-limited").header("x-forwarded-for", "203.0.113.10, [::1]garbage")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers().get("x-ratelimit-remaining").as_deref(), Some("1"));

  let r2 = send(&server, TestRequest::get("/v6-limited").header("x-forwarded-for", "203.0.113.11, [::1]:notaport")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers().get("x-ratelimit-remaining").as_deref(), Some("0"));

  let r3 = send(&server, TestRequest::get("/v6-limited").header("x-forwarded-for", "203.0.113.12, [::1]:8080garbage")).await;
  assert_eq!(r3.status, 429, "malformed bracketed IPv6 XFF token must not allow spoofing leftward IPs to bypass rate_limit");

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// Connection & Slowloris Hardening
// ---------------------------------------------------------------------------

#[tokio::test]
async fn slowloris_incomplete_headers_triggers_client_request_timeout() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { workers: Some(1), client_request_timeout_ms: 1000, ..ServerConfig::default() }).await;
  server.get(&ctx, "/slow", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let mut stream = TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
  // Send incomplete HTTP/1.1 headers without terminating CRLFCRLF
  stream.write_all(b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ").await.unwrap();
  stream.flush().await.unwrap();

  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("server must close slowloris connection before timeout").unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(!text.contains("200 OK"), "incomplete slowloris request must not succeed: {text:?}");
  assert!(text.is_empty() || text.starts_with("HTTP/1.1 408"), "expected EOF or 408 Request Timeout, got: {text:?}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn http1_max_connections_enforces_connection_limit() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { workers: Some(1), max_connections: 1, ..ServerConfig::default() }).await;

  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let entered_h = Arc::clone(&entered);
  let release_h = Arc::clone(&release);

  server
    .get(
      &ctx,
      "/hold",
      Arc::new(move |_, _, _| {
        let entered = Arc::clone(&entered_h);
        let release = Arc::clone(&release_h);
        Box::pin(async move {
          entered.notify_one();
          release.notified().await;
          Ok(Some(HttpResponseData::text(200, "held-ok")))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server.get(&ctx, "/fast", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "fast-ok"))) })), RouteOptions::new()).unwrap();

  let port = server.port();
  let hold_srv = server.clone();
  let hold_task = tokio::spawn(async move { send(&hold_srv, TestRequest::get("/hold")).await });
  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("first connection did not enter handler");

  // Second HTTP/1.1 connection cannot be served while the single connection slot is held
  let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  second.write_all(format!("GET /fast HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
  let mut probe = [0u8; 64];
  let blocked = tokio::time::timeout(Duration::from_millis(250), second.read(&mut probe)).await;
  assert!(blocked.is_err(), "second connection must be blocked while max_connections=1 slot is occupied");

  // Releasing the first connection frees the slot so the second connection completes
  release.notify_one();
  let hold_resp = hold_task.await.unwrap();
  assert_eq!(hold_resp.status, 200);
  assert_eq!(hold_resp.text(), "held-ok");

  let mut rest = Vec::new();
  tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut rest)).await.expect("second connection should complete once slot frees").unwrap();
  let second_text = String::from_utf8_lossy(&rest);
  assert!(second_text.starts_with("HTTP/1.1 200") && second_text.ends_with("fast-ok"), "unexpected second response: {second_text:?}");

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// TLS & mTLS
// ---------------------------------------------------------------------------

#[cfg(feature = "tls")]
#[test]
fn tls_config_validation() {
  let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  let cfg = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), cert.signing_key.serialize_pem().into_bytes());
  assert!(build_ntex_tls_server_config(&cfg).is_ok());

  // Mismatched certificate and private key (PEM and DER) must be rejected
  let other_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  let mismatched_pem = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), other_cert.signing_key.serialize_pem().into_bytes());
  assert!(build_ntex_tls_server_config(&mismatched_pem).is_err(), "mismatched PEM cert/key must be rejected");

  let mismatched_der = ServerTlsConfig { cert_chain_der: vec![cert.cert.der().to_vec()], private_key_der: Some(other_cert.signing_key.serialize_der()), ..ServerTlsConfig::default() };
  assert!(build_ntex_tls_server_config(&mismatched_der).is_err(), "mismatched DER cert/key must be rejected");

  let mut bad_mtls = cfg.clone();
  bad_mtls.require_client_cert = true;
  assert!(build_ntex_tls_server_config(&bad_mtls).is_err());

  assert!(build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());
}

#[cfg(feature = "tls")]
struct CertBundle {
  cert_pem: Vec<u8>,
  cert_der: Vec<u8>,
  key_pem: Vec<u8>,
  key_der: Vec<u8>,
}

#[cfg(feature = "tls")]
struct MtlsFixture {
  ca: CertBundle,
  server: CertBundle,
  trusted_client: CertBundle,
  untrusted_client: CertBundle,
}

#[cfg(feature = "tls")]
fn generate_ca(common_name: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
  let key = KeyPair::generate().expect("generate CA key");
  let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
  let mut dn = DistinguishedName::new();
  dn.push(DnType::CommonName, common_name);
  params.distinguished_name = dn;
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
  let cert = params.self_signed(&key).expect("self-sign CA");
  let bundle = CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() };
  let issuer = Issuer::new(params, key);
  (bundle, issuer)
}

#[cfg(feature = "tls")]
fn generate_leaf(sans: Vec<String>, common_name: &str, eku: ExtendedKeyUsagePurpose, issuer: &Issuer<'static, KeyPair>) -> CertBundle {
  let key = KeyPair::generate().expect("generate leaf key");
  let mut params = CertificateParams::new(sans).expect("leaf params");
  let mut dn = DistinguishedName::new();
  dn.push(DnType::CommonName, common_name);
  params.distinguished_name = dn;
  params.extended_key_usages = vec![eku];
  let cert = params.signed_by(&key, issuer).expect("sign leaf cert");
  CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }
}

#[cfg(feature = "tls")]
fn build_mtls_fixture() -> MtlsFixture {
  let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
  let (_rogue_ca, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
  let server = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
  let trusted_client = generate_leaf(vec!["client.cordis.test".into()], "trusted-client", ExtendedKeyUsagePurpose::ClientAuth, &trusted_issuer);
  let untrusted_client = generate_leaf(vec!["rogue.cordis.test".into()], "untrusted-client", ExtendedKeyUsagePurpose::ClientAuth, &rogue_issuer);
  MtlsFixture { ca, server, trusted_client, untrusted_client }
}

#[cfg(feature = "tls")]
async fn send_tls_get(port: u16, tls_cfg: HttpTlsConfig) -> Result<(u16, String), String> {
  let rustls_cfg = build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).map_err(|e| e.to_string())?;
  tokio::task::spawn_blocking(move || {
    let sys = ntex::rt::System::new("mtls-test-client", ntex::rt::DefaultRuntime);
    sys.block_on(async move {
      let client = Client::builder().tls_connector(TlsConnector::from(rustls_cfg)).build(SharedCfg::new("mtls-test-client"));
      let resp = client.request(Method::GET, format!("https://localhost:{port}/whoami")).send().await.map_err(|e| e.to_string())?;
      let status = resp.status().as_u16();
      let body = resp.body().await.map_err(|e| e.to_string())?;
      Ok((status, String::from_utf8_lossy(&body).into_owned()))
    })
  })
  .await
  .map_err(|e| e.to_string())?
}

#[cfg(feature = "tls")]
async fn run_mtls_matrix(use_der_ca: bool, require_client_cert: bool) {
  let fixture = build_mtls_fixture();
  let ctx = Context::new();

  let mut tls_cfg = ServerTlsConfig::from_pem(fixture.server.cert_pem.clone(), fixture.server.key_pem.clone());
  if use_der_ca {
    tls_cfg.client_ca_der = vec![fixture.ca.cert_der.clone()];
  } else {
    tls_cfg.client_ca_pem = vec![fixture.ca.cert_pem.clone()];
  }
  tls_cfg.require_client_cert = require_client_cert;

  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start mTLS server");
  let port = server.port();

  server
    .get(
      &ctx,
      "/whoami",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let remote = req.remote_addr().unwrap_or("none").to_owned();
          Ok(Some(HttpResponseData::text(200, format!("peer={remote}"))))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let base_client_tls = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(fixture.ca.cert_pem.clone());

  let valid_pem_res = send_tls_get(port, base_client_tls().with_client_identity_pem(fixture.trusted_client.cert_pem.clone(), fixture.trusted_client.key_pem.clone())).await;
  let (status, body) = valid_pem_res.expect("valid PEM client cert must succeed");
  assert_eq!(status, 200);
  assert!(body == "peer=127.0.0.1" || body == "peer=::1", "unexpected peer identity body: {body}");

  let valid_der_res = send_tls_get(port, base_client_tls().with_client_identity_der(vec![fixture.trusted_client.cert_der.clone()], fixture.trusted_client.key_der.clone())).await;
  let (der_status, _) = valid_der_res.expect("valid DER client cert must succeed");
  assert_eq!(der_status, 200);

  let no_cert_res = send_tls_get(port, base_client_tls()).await;
  if require_client_cert {
    assert!(no_cert_res.is_err(), "missing client cert must be rejected when ClientAuth::Required (der_ca={use_der_ca})");
  } else {
    let (opt_status, _) = no_cert_res.expect("missing client cert must be allowed when ClientAuth::Optional");
    assert_eq!(opt_status, 200);
  }

  let untrusted_res = send_tls_get(port, base_client_tls().with_client_identity_pem(fixture.untrusted_client.cert_pem.clone(), fixture.untrusted_client.key_pem.clone())).await;
  assert!(untrusted_res.is_err(), "untrusted client cert must be rejected (require={require_client_cert}, der_ca={use_der_ca})");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn live_server_mtls_required_pem_and_der_ca_bundles() {
  run_mtls_matrix(false, true).await;
  run_mtls_matrix(true, true).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn live_server_mtls_optional_pem_and_der_ca_bundles() {
  run_mtls_matrix(false, false).await;
  run_mtls_matrix(true, false).await;
}

#[tokio::test]
async fn route_group_and_hooks_wrapping_middleware() {
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let inner_hits = Arc::new(AtomicUsize::new(0));

  // Route outside the group must remain isolated from group middlewares.
  server
    .get_async(&ctx, "/public", |_req, res| async move {
      res.text("public");
      Ok(())
    })
    .unwrap();

  let t_pre = Arc::clone(&trace);
  let t_outer = Arc::clone(&trace);
  let t_onsend = Arc::clone(&trace);
  let api = server
    .group(&ctx, "/api")
    .pre_handler(move |_req, _res| {
      let t = Arc::clone(&t_pre);
      Box::pin(async move {
        t.lock().unwrap().push("pre".into());
        Ok(None)
      })
    })
    .wrap(move |req, res, next| {
      let t = Arc::clone(&t_outer);
      async move {
        let local_tag = format!("outer:{}", req.path());
        t.lock().unwrap().push("outer:before".into());
        if req.header("x-short-circuit").as_deref() == Some("1") {
          t.lock().unwrap().push("outer:short".into());
          return Ok(Some(HttpResponseData::text(401, "short-circuited")));
        }
        let out = match next().await {
          Ok(v) => v,
          Err(e) if req.header("x-recover").as_deref() == Some("1") => {
            t.lock().unwrap().push("outer:recovered".into());
            res.status(200).text(format!("recovered:{e}"));
            None
          }
          Err(e) => return Err(e),
        };
        res.set_header("x-outer-tag", local_tag);
        t.lock().unwrap().push("outer:after".into());
        Ok(out)
      }
    })
    .on_send(move |_req, res| {
      let t = Arc::clone(&t_onsend);
      Box::pin(async move {
        res.set_header("x-on-send", "ran");
        t.lock().unwrap().push("on_send".into());
        Ok(())
      })
    });

  let t_child = Arc::clone(&trace);
  let child_mw = async_middleware(move |_req, res, next| {
    let t = Arc::clone(&t_child);
    async move {
      t.lock().unwrap().push("child:before".into());
      let out = next().await?;
      res.set_header("x-child-mw", "1");
      t.lock().unwrap().push("child:after".into());
      Ok(out)
    }
  });
  let v1 = api.group("/v1").middleware(child_mw);

  let t_route_mw = Arc::clone(&trace);
  let t_handler = Arc::clone(&trace);
  let hits = Arc::clone(&inner_hits);
  let route_hooks = RouteHooks::new().wrap(move |_req, res, next| {
    let t = Arc::clone(&t_route_mw);
    async move {
      t.lock().unwrap().push("route:before".into());
      let out = next().await?;
      res.set_header("x-route-mw", "1");
      t.lock().unwrap().push("route:after".into());
      Ok(out)
    }
  });

  v1.register_http_with_hooks(
    "GET",
    "/items",
    async_handler(move |req, res| {
      let t = Arc::clone(&t_handler);
      let hits = Arc::clone(&hits);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        t.lock().unwrap().push("handler".into());
        if req.header("x-fail").as_deref() == Some("1") {
          return Err(HttpError::new(500, Some("boom")).into());
        }
        res.text("items-ok");
        Ok(())
      }
    }),
    RouteOptions::new(),
    route_hooks,
  )
  .unwrap();

  v1.fallback_async(|req, res| async move {
    res.status(404).text(format!("v1-fb:{}", req.path()));
    Ok(())
  })
  .unwrap();

  // 1. Full nested ordering: pre -> outer -> child -> route -> handler -> route -> child -> outer -> on_send
  let ok = send(&server, TestRequest::get("/api/v1/items")).await;
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.text(), "items-ok");
  assert_eq!(ok.headers().get("x-outer-tag").as_deref(), Some("outer:/api/v1/items"));
  assert_eq!(ok.headers().get("x-child-mw").as_deref(), Some("1"));
  assert_eq!(ok.headers().get("x-route-mw").as_deref(), Some("1"));
  assert_eq!(ok.headers().get("x-on-send").as_deref(), Some("ran"));
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "child:before", "route:before", "handler", "route:after", "child:after", "outer:after", "on_send"]);
  assert_eq!(inner_hits.load(Ordering::SeqCst), 1);

  // 2. Short-circuiting skips inner middlewares and handler, while on_send still runs.
  trace.lock().unwrap().clear();
  let short = send(&server, TestRequest::get("/api/v1/items").header("x-short-circuit", "1")).await;
  assert_eq!(short.status(), 401);
  assert_eq!(short.text(), "short-circuited");
  assert_eq!(short.headers().get("x-on-send").as_deref(), Some("ran"));
  assert!(short.headers().get("x-child-mw").is_none());
  assert_eq!(inner_hits.load(Ordering::SeqCst), 1);
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "outer:short", "on_send"]);

  // 3. Error interception and recovery in outer wrapping middleware.
  trace.lock().unwrap().clear();
  let rec = send(&server, TestRequest::get("/api/v1/items").header("x-fail", "1").header("x-recover", "1")).await;
  assert_eq!(rec.status(), 200);
  assert_eq!(rec.text(), "recovered:boom");
  assert_eq!(rec.headers().get("x-outer-tag").as_deref(), Some("outer:/api/v1/items"));
  assert_eq!(rec.headers().get("x-on-send").as_deref(), Some("ran"));
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "child:before", "route:before", "handler", "outer:recovered", "outer:after", "on_send"]);

  // 4. Fallback inherits group wrapping middlewares.
  let fb = send(&server, TestRequest::get("/api/v1/nope")).await;
  assert_eq!(fb.status(), 404);
  assert_eq!(fb.text(), "v1-fb:/api/v1/nope");
  assert_eq!(fb.headers().get("x-outer-tag").as_deref(), Some("outer:/api/v1/nope"));
  assert_eq!(fb.headers().get("x-child-mw").as_deref(), Some("1"));
  assert_eq!(fb.headers().get("x-on-send").as_deref(), Some("ran"));

  // 5. Isolation: route outside group does not run group middlewares.
  let pub_res = send(&server, TestRequest::get("/public")).await;
  assert_eq!(pub_res.status(), 200);
  assert_eq!(pub_res.text(), "public");
  assert!(pub_res.headers().get("x-outer-tag").is_none());
  assert!(pub_res.headers().get("x-child-mw").is_none());
  assert!(pub_res.headers().get("x-on-send").is_none());

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_chain_indexed_dispatch_via_inject_covers_fast_paths_hooks_errors_and_fallback() {
  use std::sync::Mutex;

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let trace = Arc::new(Mutex::new(Vec::<String>::new()));

  let inject_get = |srv: &Server, path: &str, hdrs: &[(&str, &str)]| {
    let mut headers = Headers::new();
    for (k, v) in hdrs {
      headers.set(*k, *v);
    }
    let req = Request::new("GET", path, headers, None, BodyLimit::default());
    let srv = srv.clone();
    async move { srv.inject(req).await }
  };
  let body_text = |resp: &HttpResponseData| -> String {
    match &resp.body {
      FinalizedBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
      FinalizedBody::NativeBytes(b) => String::from_utf8_lossy(b).into_owned(),
      FinalizedBody::Empty => String::new(),
      other => panic!("unexpected body variant: {}", std::any::type_name_of_val(other)),
    }
  };

  // 1. Middleware-only fast path (no pre_handler, no on_send) with stacked middlewares and repeated next() support.
  let mut mw_group = server.group(&ctx, "/mw-only");
  for idx in 0..4usize {
    let t = Arc::clone(&trace);
    mw_group = mw_group.wrap(move |req, res, next| {
      let t = Arc::clone(&t);
      async move {
        t.lock().unwrap().push(format!("m{idx}:in"));
        if idx == 1 && req.header("x-double-next").as_deref() == Some("1") {
          let _ = next().await?;
        }
        let out = next().await?;
        res.set_header(format!("x-m{idx}"), "1");
        t.lock().unwrap().push(format!("m{idx}:out"));
        Ok(out)
      }
    });
  }
  let t_leaf = Arc::clone(&trace);
  mw_group
    .get(
      "/hit",
      async_handler(move |_req, res| {
        let t = Arc::clone(&t_leaf);
        async move {
          t.lock().unwrap().push("leaf".into());
          res.text("mw-only-ok");
          Ok(())
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let r1 = inject_get(&server, "/mw-only/hit", &[]).await;
  assert_eq!(r1.status, 200);
  assert_eq!(body_text(&r1), "mw-only-ok");
  for idx in 0..4 {
    assert_eq!(r1.headers.get(&format!("x-m{idx}")).as_deref(), Some("1"));
  }
  assert_eq!(*trace.lock().unwrap(), vec!["m0:in", "m1:in", "m2:in", "m3:in", "leaf", "m3:out", "m2:out", "m1:out", "m0:out"]);

  // Repeated next() call re-enters downstream middlewares cleanly.
  trace.lock().unwrap().clear();
  let r1_dup = inject_get(&server, "/mw-only/hit", &[("x-double-next", "1")]).await;
  assert_eq!(r1_dup.status, 200);
  assert_eq!(trace.lock().unwrap().iter().filter(|s| s.as_str() == "leaf").count(), 2);

  // 2. Full RouteChain with multiple pre_handlers, middlewares, on_send hooks, and fallback.
  let t_p1 = Arc::clone(&trace);
  let t_p2 = Arc::clone(&trace);
  let t_m = Arc::clone(&trace);
  let t_s1 = Arc::clone(&trace);
  let t_s2 = Arc::clone(&trace);
  let hooked = server
    .group(&ctx, "/hooked")
    .pre_handler(move |req, res| {
      let t = Arc::clone(&t_p1);
      Box::pin(async move {
        t.lock().unwrap().push("pre1".into());
        if req.header("x-pre-data").as_deref() == Some("1") {
          return Ok(Some(HttpResponseData::text(403, "pre-data")));
        }
        if req.header("x-pre-final").as_deref() == Some("1") {
          res.status(401).text("pre-final");
          return Ok(None);
        }
        if req.header("x-pre-err").as_deref() == Some("1") {
          return Err(HttpError::new(400, Some("pre-err")).into());
        }
        Ok(None)
      })
    })
    .pre_handler(move |_req, _res| {
      let t = Arc::clone(&t_p2);
      Box::pin(async move {
        t.lock().unwrap().push("pre2".into());
        Ok(None)
      })
    })
    .wrap(move |req, _res, next| {
      let t = Arc::clone(&t_m);
      async move {
        t.lock().unwrap().push("mw".into());
        if req.header("x-mw-err").as_deref() == Some("1") {
          return Err(HttpError::new(502, Some("mw-err")).into());
        }
        next().await
      }
    })
    .on_send(move |_req, res| {
      let t = Arc::clone(&t_s1);
      Box::pin(async move {
        res.set_header("x-s1", "1");
        t.lock().unwrap().push("send1".into());
        Ok(())
      })
    })
    .on_send(move |_req, res| {
      let t = Arc::clone(&t_s2);
      Box::pin(async move {
        res.set_header("x-s2", "1");
        t.lock().unwrap().push("send2".into());
        Ok(())
      })
    });

  let t_h = Arc::clone(&trace);
  hooked
    .get(
      "/ok",
      async_handler(move |_req, res| {
        let t = Arc::clone(&t_h);
        async move {
          t.lock().unwrap().push("handler".into());
          res.text("hooked-ok");
          Ok(())
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let t_fb = Arc::clone(&trace);
  hooked
    .fallback(async_handler(move |_req, res| {
      let t = Arc::clone(&t_fb);
      async move {
        t.lock().unwrap().push("fallback".into());
        res.status(404).text("hooked-fb");
        Ok(())
      }
    }))
    .unwrap();

  // Normal path runs all hooks in order.
  trace.lock().unwrap().clear();
  let ok = inject_get(&server, "/hooked/ok", &[]).await;
  assert_eq!(ok.status, 200);
  assert_eq!(body_text(&ok), "hooked-ok");
  assert_eq!(ok.headers.get("x-s1").as_deref(), Some("1"));
  assert_eq!(ok.headers.get("x-s2").as_deref(), Some("1"));
  assert_eq!(*trace.lock().unwrap(), vec!["pre1", "pre2", "mw", "handler", "send1", "send2"]);

  // pre_handler returning Some(data) skips pre2/mw/handler, still runs on_send.
  trace.lock().unwrap().clear();
  let pre_data = inject_get(&server, "/hooked/ok", &[("x-pre-data", "1")]).await;
  assert_eq!(pre_data.status, 403);
  assert_eq!(body_text(&pre_data), "pre-data");
  assert_eq!(*trace.lock().unwrap(), vec!["pre1", "send1", "send2"]);

  // pre_handler finalizing res skips pre2/mw/handler, still runs on_send.
  trace.lock().unwrap().clear();
  let pre_final = inject_get(&server, "/hooked/ok", &[("x-pre-final", "1")]).await;
  assert_eq!(pre_final.status, 401);
  assert_eq!(body_text(&pre_final), "pre-final");
  assert_eq!(*trace.lock().unwrap(), vec!["pre1", "send1", "send2"]);

  // pre_handler error skips remaining hooks including on_send.
  trace.lock().unwrap().clear();
  let pre_err = inject_get(&server, "/hooked/ok", &[("x-pre-err", "1")]).await;
  assert_eq!(pre_err.status, 400);
  assert_eq!(*trace.lock().unwrap(), vec!["pre1"]);

  // middleware error skips handler and on_send.
  trace.lock().unwrap().clear();
  let mw_err = inject_get(&server, "/hooked/ok", &[("x-mw-err", "1")]).await;
  assert_eq!(mw_err.status, 502);
  assert_eq!(*trace.lock().unwrap(), vec!["pre1", "pre2", "mw"]);

  // Group fallback inherits RouteChain hooks and middlewares.
  trace.lock().unwrap().clear();
  let fb = inject_get(&server, "/hooked/missing", &[]).await;
  assert_eq!(fb.status, 404);
  assert_eq!(body_text(&fb), "hooked-fb");
  assert_eq!(*trace.lock().unwrap(), vec!["pre1", "pre2", "mw", "fallback", "send1", "send2"]);

  ctx.fiber().dispose().await.unwrap();
}
