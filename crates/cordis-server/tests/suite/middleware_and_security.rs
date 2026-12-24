use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "tls")]
use crate::common::run_tls_client;
#[cfg(feature = "cors")]
use crate::common::send_raw;
use crate::common::{TestRequest, inject_req, open_raw, open_raw_get, send, start_server};
use cordis_core::Context;
#[cfg(feature = "tls")]
use cordis_http::HttpTlsConfig;
#[cfg(feature = "tls")]
use cordis_server::ServerTlsConfig;
#[cfg(feature = "tls")]
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{HttpError, HttpResponseData, RouteHooks, RouteOptions, Server, ServerConfig, async_handler, async_middleware};
#[cfg(feature = "tls")]
use ntex::http::Method;
#[cfg(feature = "tls")]
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;

fn ok_route(server: &Server, ctx: &Context, path: &str) {
  server
    .get_async(ctx, path, |_, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
}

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
  ok_route(&server, &ctx, "/api");

  let pre =
    send(&server, TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "authorization")).await;
  assert_eq!(
    (
      pre.status,
      pre.header("access-control-allow-origin").as_deref(),
      pre.header("access-control-allow-credentials").as_deref(),
      pre.header("access-control-allow-headers").as_deref(),
      pre.header("access-control-max-age").as_deref()
    ),
    (204, Some("https://app.example"), Some("true"), Some("authorization"), Some("600"))
  );
  let pre_vary = pre.headers().get_all("vary");
  assert_eq!(pre_vary.iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);
  assert!(pre_vary.iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

  let pre_no_hdr = send(&server, TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST")).await;
  assert_eq!((pre_no_hdr.status, pre_no_hdr.header("access-control-allow-headers")), (204, None));
  assert!(pre_no_hdr.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));

  for origin in [None, Some("https://evil.example")] {
    let req = match origin {
      Some(o) => TestRequest::get("/api").header("origin", o),
      None => TestRequest::get("/api"),
    };
    let r = send(&server, req).await;
    assert_eq!((r.status, r.header("access-control-allow-origin")), (200, None));
    assert_eq!(r.headers().get_all("vary").iter().filter(|v| v.eq_ignore_ascii_case("origin")).count(), 1);
  }

  let bad_tab =
    send(&server, TestRequest::options("/api").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-good\tx-bad")).await;
  assert_eq!((bad_tab.status, bad_tab.header("access-control-allow-headers")), (400, None));

  for bad_val in ["x-foo\x00bar", "x-foo\x0bbar", "x-foo\x7fbar", "x-foo\rbar", "x-foo\nbar", "x-foo\r\nX-Injected: evil"] {
    let raw_req = format!(
      "OPTIONS /api HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {bad_val}\r\n\r\n",
      server.port()
    );
    let raw_resp = String::from_utf8_lossy(&send_raw(&server, raw_req.as_bytes()).await).into_owned();
    assert!(raw_resp.starts_with("HTTP/1.1 "), "expected HTTP/1.1 response for {bad_val:?}, got: {raw_resp:?}");
    assert!(!raw_resp.to_ascii_lowercase().contains("x-injected"), "CRLF injection leaked: {raw_resp:?}");
    if !bad_val.contains("\r\n") {
      assert!(raw_resp.starts_with("HTTP/1.1 400"), "control-char preflight {bad_val:?} got: {raw_resp:?}");
    }
  }
  ctx.fiber().dispose().await.unwrap();

  // Static allowed_headers must NOT emit Vary: Access-Control-Request-Headers
  let ctx_static = Context::new();
  let srv_static = start_server(&ctx_static, ServerConfig::default()).await;
  cors::register(&ctx_static, CorsConfig { origin: OriginPolicy::List(vec!["https://a.example".into()]), allowed_headers: Some(vec!["content-type".into()]), ..CorsConfig::default() }).unwrap();
  ok_route(&srv_static, &ctx_static, "/api");
  let pre_static =
    send(&srv_static, TestRequest::options("/api").header("origin", "https://a.example").header("access-control-request-method", "POST").header("access-control-request-headers", "x-custom")).await;
  assert_eq!((pre_static.status, pre_static.header("access-control-allow-headers").as_deref()), (204, Some("content-type")));
  assert!(pre_static.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  assert!(!pre_static.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("access-control-request-headers")));
  ctx_static.fiber().dispose().await.unwrap();

  // Wildcard OriginPolicy::Any must NOT emit Vary: Origin
  let ctx_any = Context::new();
  let srv_any = start_server(&ctx_any, ServerConfig::default()).await;
  cors::register(&ctx_any, CorsConfig { origin: OriginPolicy::Any, ..CorsConfig::default() }).unwrap();
  ok_route(&srv_any, &ctx_any, "/api");
  let any_resp = send(&srv_any, TestRequest::get("/api").header("origin", "https://any.example")).await;
  assert_eq!((any_resp.status, any_resp.header("access-control-allow-origin").as_deref()), (200, Some("*")));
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
  ok_route(&server, &ctx, "/secret");

  for (host, expected) in [("api.example.com:8080", 200), ("blocked.example.com", 404), ("other.org", 404)] {
    assert_eq!(send(&server, TestRequest::get("/secret").header("host", host)).await.status, expected);
  }

  let ctx2 = Context::new();
  let server2 = start_server(&ctx2, ServerConfig::default()).await;
  let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
  acl::register(&ctx2, deny_cfg.clone()).unwrap();
  ok_route(&server2, &ctx2, "/internal-status");

  for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
    assert!(!deny_cfg.allows_host(bypass), "bypass={bypass:?}");
    let resp = send(&server2, TestRequest::get("/internal-status").header("host", bypass)).await;
    assert!(matches!(resp.status, 400 | 404), "host {bypass:?} got {}", resp.status);
  }
  assert_eq!(send(&server2, TestRequest::get("/internal-status").header("host", "public.example.com.")).await.status, 200);

  let allow_cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com.".into(), "[::1]".into()])), deny_hosts: vec![] };
  for (h, ok) in [("api.example.com.", true), ("api.example.com.:8443", true), ("[::1]:8080", true), ("example.com.", false), ("", false), (".", false)] {
    assert_eq!(allow_cfg.allows_host(h), ok, "host={h:?}");
  }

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
  for (host, expected) in [
    ("[::1]:8080", true),
    ("[::1]", true),
    ("::1", true),
    ("[0:0:0:0:0:0:0:1]:8080", true),
    ("[2001:db8::1]:443", true),
    ("[2001:0DB8::1]:443", true),
    ("2001:db8::1", true),
    ("[2001:db8::2]:443", false),
    ("api.example.com:8080", true),
    ("a.b.example.com", true),
    ("example.com", false),
    ("evil-example.com", false),
    ("blocked.example.com", false),
    ("blocked.example.com:443", false),
    ("127.0.0.1", true),
    ("127.0.0.1:3000", true),
    ("[::1", false),
    ("[::1]evil", false),
    ("[not-an-ip]:8080", false),
    ("api.example.com:notaport", false),
  ] {
    assert_eq!(cfg.allows_host(host), expected, "host={host:?}");
  }

  let mut many_wildcards: Vec<String> = (0..256).map(|i| format!("*.tenant-{i}.service.internal")).collect();
  many_wildcards.push("*.sub.example.org".into());
  let large_matcher = AclConfig { allowed_hosts: Some(AllowedHosts::List(many_wildcards)), deny_hosts: vec!["*.blocked.tenant-42.service.internal".into()] }.compile();
  for (host, expected) in [
    ("api.tenant-42.service.internal", true),
    ("a.b.c.tenant-255.service.internal:8443", true),
    ("deep.sub.example.org.", true),
    ("tenant-42.service.internal", false),
    ("evil-tenant-42.service.internal", false),
    ("x.blocked.tenant-42.service.internal", false),
  ] {
    assert_eq!(large_matcher.allows_host(host), expected, "large host={host:?}");
  }

  let deny_v6 = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["[::1]".into(), "[2001:db8::1]:443".into()] };
  for (host, expected) in [("[::1]:8080", false), ("::1", false), ("[2001:db8::1]:443", false), ("2001:db8::1", false), ("[2001:db8::2]:443", true), ("[::1", false)] {
    assert_eq!(deny_v6.allows_host(host), expected, "deny_v6 host={host:?}");
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["[::1]".into()])), deny_hosts: vec![] }).unwrap();
  ok_route(&server, &ctx, "/v6");
  assert_eq!(send(&server, TestRequest::get("/v6").header("host", "[::1]:8080")).await.status, 200);
  assert_eq!(send(&server, TestRequest::get("/v6").header("host", "[2001:db8::1]:443")).await.status, 404);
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

  let deny_v4 = AclConfig { allowed_hosts: None, deny_hosts: vec!["127.0.0.1".into()] };
  for host in mapped_loopback_forms {
    assert!(!deny_v4.allows_host(host), "deny_v4 host={host:?}");
  }
  for host in ["[::ffff:10.0.0.1]:8080", "[::1]:8080", "::1", "[2001:db8::1]:443", "2001:db8::1"] {
    assert!(deny_v4.allows_host(host), "deny_v4 allow={host:?}");
  }
  for malformed in ["[::ffff:127.0.0.1", "[::ffff:127.0.0.1]:bad", "[::ffff:127.0.0.1]evil"] {
    assert!(!deny_v4.allows_host(malformed), "malformed={malformed:?}");
  }

  let allow_v4 = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["127.0.0.1:8080".into()])), deny_hosts: vec![] };
  for host in mapped_loopback_forms {
    assert!(allow_v4.allows_host(host), "allow_v4 host={host:?}");
  }
  for host in ["[::ffff:10.0.0.1]", "[::1]:8080", "[2001:db8::1]:443"] {
    assert!(!allow_v4.allows_host(host), "allow_v4 deny={host:?}");
  }

  let deny_mapped = AclConfig { allowed_hosts: None, deny_hosts: vec!["[::ffff:127.0.0.1]:8080".into()] };
  for (host, ok) in [("127.0.0.1", false), ("127.0.0.1:8080", false), ("[::ffff:7f00:1]:443", false), ("10.0.0.1", true), ("[::1]", true)] {
    assert_eq!(deny_mapped.allows_host(host), ok, "deny_mapped={host:?}");
  }

  let allow_mapped = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["::ffff:7f00:1".into()])), deny_hosts: vec![] };
  for (host, ok) in [("127.0.0.1", true), ("127.0.0.1:3000", true), ("[::ffff:127.0.0.1]:8080", true), ("10.0.0.1", false), ("::1", false)] {
    assert_eq!(allow_mapped.allows_host(host), ok, "allow_mapped={host:?}");
  }

  let live_mapped = ["[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080", "[0:0:0:0:0:ffff:7f00:1]"];
  for (cfg, checks) in [
    (deny_v4, vec![(live_mapped[0], 404), (live_mapped[1], 404), (live_mapped[2], 404), (live_mapped[3], 404), ("[::1]:8080", 200), ("10.0.0.1:8080", 200)]),
    (allow_v4, vec![(live_mapped[0], 200), (live_mapped[1], 200), (live_mapped[2], 200), (live_mapped[3], 200), ("[::ffff:10.0.0.1]:8080", 404), ("[::1]:8080", 404)]),
    (deny_mapped, vec![("127.0.0.1:8080", 404), ("10.0.0.1:8080", 200)]),
  ] {
    let ctx = Context::new();
    let srv = start_server(&ctx, ServerConfig::default()).await;
    acl::register(&ctx, cfg).unwrap();
    ok_route(&srv, &ctx, "/check");
    for (host, expected) in checks {
      assert_eq!(send(&srv, TestRequest::get("/check").header("host", host)).await.status, expected, "host={host:?}");
    }
    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_blocks_disallowed_hosts_on_fallbacks_and_health_routes_and_route_check_applies_to_fallbacks() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};
  use cordis_server::{RoutePatternDescriptor, ServerRouteCheckEvent};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
  for (path, body) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary")] {
    server
      .get_async(&ctx, path, move |_, res| async move {
        res.text(body);
        Ok(())
      })
      .unwrap();
  }
  server.prefix_fallback(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "API_FALLBACK_CANARY"))) })), RouteOptions::new()).unwrap();
  server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  for (method, path) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
    let resp = send(&server, TestRequest::new(method, path).header("host", "evil.example")).await;
    assert_eq!((resp.status, resp.header("allow")), (404, None), "{method} {path}");
    let body = resp.text();
    assert!(!body.contains("FALLBACK_CANARY") && !body.contains("API_FALLBACK_CANARY") && !body.contains("internal-db-canary"));
  }
  for (path, expected) in [("/explicit", "explicit-ok"), ("/healthz", "health-ok"), ("/readyz", "internal-db-canary"), ("/api/unmatched", "API_FALLBACK_CANARY"), ("/unmatched", "FALLBACK_CANARY")] {
    assert_eq!(send(&server, TestRequest::get(path).header("host", "app.example")).await.text(), expected);
  }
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
  assert_eq!((normal.status, normal.text().as_str()), (200, "api-fb"));
  let skipped_api = send(&server2, TestRequest::get("/api/miss").header("x-skip-api", "1")).await;
  assert_eq!((skipped_api.status, skipped_api.text().as_str()), (200, "root-fb"));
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

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  let r = IpRange::parse("10.0.0.0/8").unwrap();
  assert!(r.contains(ip("10.1.2.3")) && !r.contains(ip("192.168.1.1")) && r.contains(ip("::ffff:10.0.0.5")));

  let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
  assert_eq!(cfg.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, 10.0.0.2")), ip("203.0.113.9"));
  assert_eq!(TrustProxyConfig::None.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9")), ip("127.0.0.1"));
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_cidr_edge_prefixes_and_ipv4_mapped_v6() {
  use cordis_server::forwarded::{IpRange, TrustProxyConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  let check_cases = |ranges: &[&str], cases: &[(&str, &str, &str)]| {
    let m = TrustProxyConfig::Ranges(ranges.iter().map(|&s| s.into()).collect()).compile();
    for &(peer, xff, expected) in cases {
      assert_eq!(m.resolve_client_ip(ip(peer), Some(xff)), ip(expected), "ranges={ranges:?} peer={peer} xff={xff}");
    }
  };

  check_cases(
    &["198.51.100.42/32", "203.0.113.7", "10.9.8.7/24"],
    &[
      ("198.51.100.42", "1.2.3.4", "1.2.3.4"),
      ("198.51.100.43", "1.2.3.4", "198.51.100.43"),
      ("203.0.113.7", "1.2.3.4", "1.2.3.4"),
      ("10.9.8.250", "1.2.3.4", "1.2.3.4"),
      ("10.9.9.1", "1.2.3.4", "10.9.9.1"),
      ("::ffff:198.51.100.42", "1.2.3.4", "1.2.3.4"),
    ],
  );
  check_cases(
    &["2001:db8::1/128", "2001:db8::2", "2001:db8:abcd::ffff/48"],
    &[
      ("2001:db8::1", "198.51.100.9", "198.51.100.9"),
      ("2001:db8::3", "198.51.100.9", "2001:db8::3"),
      ("2001:db8::2", "198.51.100.9", "198.51.100.9"),
      ("2001:db8:abcd:9999::1", "198.51.100.9", "198.51.100.9"),
      ("2001:db8:abce::1", "198.51.100.9", "2001:db8:abce::1"),
    ],
  );
  check_cases(&["0.0.0.0/0"], &[("198.51.100.1", "2001:db8::99, 10.0.0.1", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);
  check_cases(&["::/0"], &[("2001:db8::1", "198.51.100.9, 2001:db8::2", "198.51.100.9"), ("198.51.100.1", "1.2.3.4", "198.51.100.1"), ("::ffff:198.51.100.1", "1.2.3.4", "198.51.100.1")]);

  let mapped_104 = IpRange::parse("::ffff:10.0.0.0/104").unwrap();
  assert_eq!(mapped_104, IpRange::parse("10.0.0.0/8").unwrap());
  assert!(mapped_104.contains(ip("10.1.2.3")) && mapped_104.contains(ip("::ffff:10.1.2.3")) && !mapped_104.contains(ip("11.0.0.1")) && !mapped_104.contains(ip("2001:db8::1")));
  check_cases(
    &["::ffff:10.0.0.0/104"],
    &[("10.1.2.3", "1.2.3.4", "1.2.3.4"), ("::ffff:10.1.2.3", "1.2.3.4", "1.2.3.4"), ("11.0.0.1", "1.2.3.4", "11.0.0.1"), ("2001:db8::1", "1.2.3.4", "2001:db8::1")],
  );

  let mapped_128 = IpRange::parse("::ffff:127.0.0.1/128").unwrap();
  assert_eq!(mapped_128, IpRange::parse("127.0.0.1/32").unwrap());
  assert_eq!(IpRange::parse("::ffff:127.0.0.1").unwrap(), mapped_128);
  for range_str in ["::ffff:127.0.0.1/128", "::ffff:127.0.0.1"] {
    check_cases(&[range_str], &[("127.0.0.1", "1.2.3.4", "1.2.3.4"), ("::ffff:127.0.0.1", "1.2.3.4", "1.2.3.4"), ("127.0.0.2", "1.2.3.4", "127.0.0.2")]);
  }

  let mapped_96 = IpRange::parse("::ffff:0.0.0.0/96").unwrap();
  assert_eq!(mapped_96, IpRange::parse("0.0.0.0/0").unwrap());
  assert!(mapped_96.contains(ip("198.51.100.1")) && mapped_96.contains(ip("::ffff:198.51.100.1")) && !mapped_96.contains(ip("2001:db8::1")));
  check_cases(&["::ffff:0.0.0.0/96"], &[("198.51.100.1", "2001:db8::99", "2001:db8::99"), ("::ffff:198.51.100.1", "2001:db8::99", "2001:db8::99"), ("2001:db8::1", "198.51.100.9", "2001:db8::1")]);

  let mapped_8 = IpRange::parse("::ffff:10.0.0.0/8").unwrap();
  assert_eq!(mapped_8, IpRange::parse("::/8").unwrap());
  assert!(!mapped_8.contains(ip("10.0.0.1")) && !mapped_8.contains(ip("1.2.3.4")) && mapped_8.contains(ip("::ffff:10.0.0.1")));
  assert!(mapped_8.contains(ip("::1")) && mapped_8.contains(ip("00ff::1")) && !mapped_8.contains(ip("0100::1")));
  check_cases(
    &["::ffff:10.0.0.0/8"],
    &[
      ("10.0.0.1", "198.51.100.9", "10.0.0.1"),
      ("1.2.3.4", "198.51.100.9", "1.2.3.4"),
      ("::ffff:10.0.0.1", "198.51.100.9", "10.0.0.1"),
      ("::1", "198.51.100.9", "198.51.100.9"),
      ("00ff::1", "198.51.100.9", "198.51.100.9"),
      ("0100::1", "198.51.100.9", "0100::1"),
    ],
  );

  assert_eq!(IpRange::parse("::ffff:10.0.0.0/129"), None);
  check_cases(&["not-an-ip", "10.0.0.0/33", "::1/129", "::ffff:10.0.0.0/129"], &[("10.0.0.1", "1.2.3.4", "10.0.0.1")]);
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_presets_loopback_linklocal_and_uniquelocal() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  type PresetCase<'a> = (&'a str, &'a str, &'a [(&'a str, bool)]);
  let presets: &[PresetCase<'_>] = &[
    ("LoopBack", "198.51.100.5", &[("127.0.0.1", true), ("127.255.255.254", true), ("::1", true), ("128.0.0.1", false), ("::2", false)]),
    ("LINKLOCAL", "198.51.100.6", &[("169.254.0.1", true), ("169.254.255.254", true), ("169.255.0.1", false), ("fe80::1", true), ("febf:ffff::1", true), ("fec0::1", false)]),
    (
      "UniqueLocal",
      "198.51.100.7",
      &[
        ("10.0.0.1", true),
        ("172.16.0.1", true),
        ("172.31.255.254", true),
        ("172.32.0.1", false),
        ("192.168.1.1", true),
        ("192.169.1.1", false),
        ("fc00::1", true),
        ("fdff::1", true),
        ("fe00::1", false),
      ],
    ),
  ];
  for &(preset, client, cases) in presets {
    let m = TrustProxyConfig::Ranges(vec![preset.into()]).compile();
    for &(peer, trusted) in cases {
      let expected = if trusted { client } else { peer };
      assert_eq!(m.resolve_client_ip(ip(peer), Some(client)), ip(expected), "preset={preset} peer={peer}");
    }
  }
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
    rules.push(format!("198.18.{}.{}/32", (i / 250) as u8, (i % 250) as u8));
  }
  for i in 0..1_000u16 {
    rules.push(format!("2001:db8:{i:x}::/48"));
  }

  let matcher = TrustProxyConfig::Ranges(rules).compile();
  let client_ip: IpAddr = "203.0.113.200".parse().unwrap();

  for b in [0u8, 7, 15] {
    for c in [0u8, 128, 255] {
      assert_eq!(matcher.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(100, b, c, 42)), Some("203.0.113.200")), client_ip);
    }
  }
  let miss_v4 = IpAddr::V4(Ipv4Addr::new(100, 16, 0, 1));
  assert_eq!(matcher.resolve_client_ip(miss_v4, Some("203.0.113.200")), miss_v4);
  assert_eq!(matcher.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 3, 249)), Some("203.0.113.200")), client_ip);
  let exact_miss = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 250));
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
  assert_eq!(serde_json::from_str::<AclConfig>(&serde_json::to_string(&acl_cfg).unwrap()).unwrap(), acl_cfg);

  let acl_matcher = acl_cfg.compile();
  for (host, ok) in [
    ("API.EXAMPLE.COM:443", true),
    ("api.example.com.", true),
    ("v1.svc.example.com", true),
    ("[2001:db8::1]:443", true),
    ("2001:db8::1", true),
    ("127.0.0.1:8080", true),
    ("svc.example.com", false),
    ("admin.svc.example.com", false),
    ("x.blocked.svc.example.com", false),
    ("unlisted.example.com", false),
  ] {
    assert_eq!(acl_matcher.allows_host(host), ok, "host={host:?}");
  }

  let tp_cfg = TrustProxyConfig::Ranges(vec!["LoopBack".into(), "linklocal".into(), "uniquelocal".into(), "2001:db8:abcd::/48".into()]);
  assert_eq!(serde_json::from_str::<TrustProxyConfig>(&serde_json::to_string(&tp_cfg).unwrap()).unwrap(), tp_cfg);

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  let tp_matcher = tp_cfg.compile();
  for (peer, xff, expected) in [
    ("127.0.0.1", "198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5", "198.51.100.7"),
    ("::1", "2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1", "2606:2800:220:1::1"),
    ("169.254.10.20", "203.0.113.42", "203.0.113.42"),
    ("203.0.113.5", "198.51.100.99", "203.0.113.5"),
  ] {
    assert_eq!(tp_matcher.resolve_client_ip(ip(peer), Some(xff)), ip(expected));
  }
}

#[cfg(all(feature = "acl", feature = "cors", feature = "forwarded"))]
#[tokio::test]
async fn tagged_serde_roundtrips_json_and_postcard_for_acl_cors_and_trust_proxy() {
  use cordis_server::acl::{AclConfig, AllowedHosts};
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};
  use cordis_server::forwarded::TrustProxyConfig;

  fn assert_roundtrip<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(val: &T) {
    assert_eq!(&serde_json::from_str::<T>(&serde_json::to_string(val).unwrap()).unwrap(), val);
    assert_eq!(&postcard::from_bytes::<T>(&postcard::to_allocvec(val).unwrap()).unwrap(), val);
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
  assert_roundtrip(&cors_cfg);
  let cors_from_bin: CorsConfig = postcard::from_bytes(&postcard::to_allocvec(&cors_cfg).unwrap()).unwrap();

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(&ctx, cors_from_bin).unwrap();
  ok_route(&server, &ctx, "/reflect");

  let resp = send(&server, TestRequest::get("/reflect").header("origin", "https://browser.example")).await;
  assert_eq!((resp.status, resp.header("access-control-allow-origin").as_deref(), resp.header("access-control-allow-credentials").as_deref()), (200, Some("https://browser.example"), Some("true")));
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_enforces_quota_and_headers() {
  use cordis_server::rate_limit::{self, RateLimitConfig};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/rl");

  let r1 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!((r1.status, r1.header("x-ratelimit-remaining").as_deref()), (200, Some("1")));
  let r2 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!((r2.status, r2.header("x-ratelimit-remaining").as_deref()), (200, Some("0")));
  let r3 = send(&server, TestRequest::get("/rl")).await;
  assert_eq!((r3.status, r3.headers().has("retry-after")), (429, true));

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
  assert!(store.check_at("active-client", t0 + Duration::from_millis(65)).allowed);
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_store_saturation_eviction_and_expiry_reset() {
  use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};

  let store = RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() });
  let r1 = store.check("hot-client");
  assert!(r1.allowed && r1.limit == 2 && r1.remaining == 1 && r1.reset_secs >= 1);
  let r2 = store.check("hot-client");
  assert!(r2.allowed && r2.remaining == 0);
  let r3 = store.check("hot-client");
  assert!(!r3.allowed && r3.remaining == 0);

  for i in 0..512 {
    let key = format!("flood-client-{i}");
    let (a, b, c) = (store.check(&key), store.check(&key), store.check(&key));
    assert!(a.allowed && a.remaining == 1 && b.allowed && b.remaining == 0 && !c.allowed);
  }
  let readmitted = store.check("hot-client");
  assert!(readmitted.allowed && readmitted.remaining == 1);

  let t0 = std::time::Instant::now();
  let short_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 25, max_keys: 16, ..RateLimitConfig::default() });
  assert!(short_store.check_at("ephemeral", t0).allowed && !short_store.check_at("ephemeral", t0).allowed);
  let reset = short_store.check_at("ephemeral", t0 + Duration::from_millis(25));
  assert!(reset.allowed && reset.remaining == 0);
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
      let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
      std::thread::spawn(move || {
        barrier.wait();
        store.check("burst-hot-key")
      })
    })
    .collect();

  let mut allowed_remaining = BTreeSet::new();
  let (mut allowed_count, mut rejected_count) = (0u64, 0u64);
  for h in handles {
    let res = h.join().unwrap();
    assert!(res.limit == BURST && res.reset_secs >= 1);
    if res.allowed {
      allowed_count += 1;
      assert!(allowed_remaining.insert(res.remaining));
    } else {
      rejected_count += 1;
      assert_eq!(res.remaining, 0);
    }
  }
  assert_eq!((allowed_count, rejected_count), (BURST, THREADS as u64 - BURST));
  assert_eq!(allowed_remaining, (0..BURST).collect::<BTreeSet<u64>>());

  let evict_store = Arc::new(RateLimitStore::new(&RateLimitConfig { max: 2, window_ms: 60_000, max_keys: 32, ..RateLimitConfig::default() }));
  let canaries: Vec<String> = (0..8).map(|i| format!("canary-{i}")).collect();
  for key in &canaries {
    assert!(evict_store.check(key).allowed && evict_store.check(key).allowed && !evict_store.check(key).allowed);
  }

  let flood_barrier = Arc::new(Barrier::new(16));
  let flood_handles: Vec<_> = (0..16)
    .map(|tid| {
      let (store, barrier) = (Arc::clone(&evict_store), Arc::clone(&flood_barrier));
      std::thread::spawn(move || {
        barrier.wait();
        for k in 0..64 {
          let key = format!("flood-{tid}-{k}");
          for _ in 0..3 {
            let r = store.check(&key);
            assert!(r.limit == 2 && r.remaining <= 2 && r.reset_secs >= 1 && (r.allowed || r.remaining == 0));
          }
        }
      })
    })
    .collect();
  for h in flood_handles {
    h.join().unwrap();
  }
  for key in &canaries {
    let r = evict_store.check(key);
    assert!(r.allowed && r.remaining == 1, "canary {key} should be evicted");
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 8, window_ms: 60_000, max_keys: 64, ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/burst");

  let responses = join_all((0..24).map(|_| {
    let srv = server.clone();
    async move { send(&srv, TestRequest::get("/burst")).await }
  }))
  .await;
  assert_eq!(responses.iter().filter(|r| r.status == 200).count(), 8);
  assert_eq!(responses.iter().filter(|r| r.status == 429).count(), 16);
  for r in responses.iter().filter(|r| r.status == 429) {
    assert!(r.headers().has("retry-after") && r.header("x-ratelimit-remaining").as_deref() == Some("0"));
  }

  let t0 = std::time::Instant::now();
  let expiry_store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 30, max_keys: 16, ..RateLimitConfig::default() });
  assert!(expiry_store.check_at("win-key", t0).allowed && !expiry_store.check_at("win-key", t0).allowed && expiry_store.check_at("win-key", t0 + Duration::from_millis(30)).allowed);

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
  for (xff, expected) in
    [("1.2.3.4, not-an-ip", "127.0.0.1"), ("1.2.3.4, ", "127.0.0.1"), ("1.2.3.4, not-an-ip, 10.0.0.2", "10.0.0.2"), ("1.2.3.4, , 10.0.0.2", "10.0.0.2"), ("not-an-ip", "127.0.0.1")]
  {
    assert_eq!(hops2.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(expected));
  }
  let ranges = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
  for (xff, expected) in [("1.2.3.4, bogus", "127.0.0.1"), ("1.2.3.4, bogus, 10.0.0.2", "10.0.0.2"), ("bogus, 198.51.100.7, 10.0.0.2", "198.51.100.7")] {
    assert_eq!(ranges.resolve_client_ip(ip("127.0.0.1"), Some(xff)), ip(expected));
  }
  let all = TrustProxyConfig::All(true).compile();
  assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus, 10.0.0.2")), ip("10.0.0.2"));
  assert_eq!(all.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4, bogus")), ip("127.0.0.1"));

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Hops(2), ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/limited");

  for (xff, status, rem) in [
    ("203.0.113.1, bogus", 200, Some("1")),
    ("203.0.113.2, invalid-token", 200, Some("0")),
    ("203.0.113.3, ", 429, Some("0")),
    ("198.51.100.1, bogus, 10.0.0.2", 200, Some("1")),
    ("198.51.100.2, bad-ip, 10.0.0.2", 200, Some("0")),
    ("198.51.100.3, , 10.0.0.2", 429, Some("0")),
  ] {
    let r = send(&server, TestRequest::get("/limited").header("x-forwarded-for", xff)).await;
    assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "forwarded", feature = "rate-limit"))]
#[tokio::test]
async fn forwarded_malformed_bracketed_ipv6_tokens_are_rejected_and_stop_proxy_traversal() {
  use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
  use cordis_server::rate_limit::{self, RateLimitConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();
  for (tok, expected) in [("[::1]", "::1"), ("[::1]:8080", "::1"), ("\"[::1]:443\"", "::1"), ("[::ffff:10.0.0.2]:8080", "10.0.0.2")] {
    assert_eq!(parse_ip(tok), Some(ip(expected)));
  }
  for tok in ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80", "[::1][::2]", "[::1", "[]", "\"[::1]garbage\""] {
    assert_eq!(parse_ip(tok), None, "tok={tok:?}");
  }

  let matchers = [TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile(), TrustProxyConfig::Hops(2).compile(), TrustProxyConfig::All(true).compile()];
  assert_eq!(matchers[0].resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, [::1]:8080")), ip("203.0.113.9"));
  for tok in ["[::1]garbage", "[::1]:notaport", "[::1]:8080garbage", "[::1]:", "[::1]:70000", "[::1]:99999", "[::1]:+80"] {
    for m in &matchers {
      assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}"))), ip("127.0.0.1"));
      assert_eq!(m.resolve_client_ip(ip("127.0.0.1"), Some(&format!("203.0.113.99, {tok}, 10.0.0.2"))), ip("10.0.0.2"));
    }
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: TrustProxyConfig::Ranges(vec!["loopback".into()]), ..RateLimitConfig::default() }).unwrap();
  ok_route(&server, &ctx, "/v6-limited");

  for (xff, status, rem) in [("203.0.113.10, [::1]garbage", 200, Some("1")), ("203.0.113.11, [::1]:notaport", 200, Some("0")), ("203.0.113.12, [::1]:8080garbage", 429, Some("0"))] {
    let r = send(&server, TestRequest::get("/v6-limited").header("x-forwarded-for", xff)).await;
    assert_eq!((r.status, r.header("x-ratelimit-remaining").as_deref()), (status, rem), "xff={xff}");
  }
  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// Connection & Slowloris Hardening
// ---------------------------------------------------------------------------

#[tokio::test]
async fn slowloris_incomplete_headers_triggers_client_request_timeout() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { workers: Some(1), client_request_timeout_ms: 1000, ..ServerConfig::default() }).await;
  ok_route(&server, &ctx, "/slow");

  let mut stream = open_raw(&server, b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ").await;
  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await.expect("slowloris timeout").unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(!text.contains("200 OK") && (text.is_empty() || text.starts_with("HTTP/1.1 408")), "got: {text:?}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn http1_max_connections_enforces_connection_limit() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { workers: Some(1), max_connections: 1, ..ServerConfig::default() }).await;

  let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (entered_h, release_h) = (Arc::clone(&entered), Arc::clone(&release));
  server
    .get_async(&ctx, "/hold", move |_, res| {
      let (entered, release) = (Arc::clone(&entered_h), Arc::clone(&release_h));
      async move {
        entered.notify_one();
        release.notified().await;
        res.text("held-ok");
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/fast", |_, res| async move {
      res.text("fast-ok");
      Ok(())
    })
    .unwrap();

  let hold_srv = server.clone();
  let hold_task = tokio::spawn(async move { send(&hold_srv, TestRequest::get("/hold")).await });
  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("first connection entered");

  let mut second = open_raw_get(&server, "/fast").await;
  let mut probe = [0u8; 64];
  assert!(tokio::time::timeout(Duration::from_millis(250), second.read(&mut probe)).await.is_err());

  release.notify_one();
  let hold_resp = hold_task.await.unwrap();
  assert_eq!((hold_resp.status, hold_resp.text().as_str()), (200, "held-ok"));

  let mut rest = Vec::new();
  tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut rest)).await.expect("second completes").unwrap();
  let second_text = String::from_utf8_lossy(&rest);
  assert!(second_text.starts_with("HTTP/1.1 200") && second_text.ends_with("fast-ok"), "got: {second_text:?}");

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

  let other_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  assert!(build_ntex_tls_server_config(&ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), other_cert.signing_key.serialize_pem().into_bytes())).is_err());
  assert!(
    build_ntex_tls_server_config(&ServerTlsConfig { cert_chain_der: vec![cert.cert.der().to_vec()], private_key_der: Some(other_cert.signing_key.serialize_der()), ..ServerTlsConfig::default() })
      .is_err()
  );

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
fn generate_ca(cn: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
  let key = KeyPair::generate().unwrap();
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  let mut dn = DistinguishedName::new();
  dn.push(DnType::CommonName, cn);
  params.distinguished_name = dn;
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
  let cert = params.self_signed(&key).unwrap();
  let bundle = CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() };
  (bundle, Issuer::new(params, key))
}

#[cfg(feature = "tls")]
fn generate_leaf(sans: Vec<String>, cn: &str, eku: ExtendedKeyUsagePurpose, issuer: &Issuer<'static, KeyPair>) -> CertBundle {
  let key = KeyPair::generate().unwrap();
  let mut params = CertificateParams::new(sans).unwrap();
  let mut dn = DistinguishedName::new();
  dn.push(DnType::CommonName, cn);
  params.distinguished_name = dn;
  params.extended_key_usages = vec![eku];
  let cert = params.signed_by(&key, issuer).unwrap();
  CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }
}

#[cfg(feature = "tls")]
async fn send_tls_get(port: u16, tls_cfg: HttpTlsConfig) -> Result<(u16, String), String> {
  run_tls_client(tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "mtls-test-client", move |client| async move {
    let resp = client.request(Method::GET, format!("https://localhost:{port}/whoami")).send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp.body().await.map_err(|e| e.to_string())?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
  })
  .await?
}

#[cfg(feature = "tls")]
async fn run_mtls_matrix(use_der_ca: bool, require_client_cert: bool) {
  let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
  let (_, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
  let server_cert = generate_leaf(vec!["localhost".into(), "127.0.0.1".into()], "localhost", ExtendedKeyUsagePurpose::ServerAuth, &trusted_issuer);
  let trusted_client = generate_leaf(vec!["client.cordis.test".into()], "trusted-client", ExtendedKeyUsagePurpose::ClientAuth, &trusted_issuer);
  let untrusted_client = generate_leaf(vec!["rogue.cordis.test".into()], "untrusted-client", ExtendedKeyUsagePurpose::ClientAuth, &rogue_issuer);

  let ctx = Context::new();
  let mut tls_cfg = ServerTlsConfig::from_pem(server_cert.cert_pem, server_cert.key_pem);
  if use_der_ca {
    tls_cfg.client_ca_der = vec![ca.cert_der];
  } else {
    tls_cfg.client_ca_pem = vec![ca.cert_pem.clone()];
  }
  tls_cfg.require_client_cert = require_client_cert;

  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start mTLS server");
  let port = server.port();
  server
    .get_async(&ctx, "/whoami", |req, res| async move {
      res.text(format!("peer={}", req.remote_addr().unwrap_or("none")));
      Ok(())
    })
    .unwrap();

  let base = || HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(ca.cert_pem.clone());

  let (status, body) = send_tls_get(port, base().with_client_identity_pem(trusted_client.cert_pem, trusted_client.key_pem)).await.expect("valid PEM client");
  assert!(status == 200 && (body == "peer=127.0.0.1" || body == "peer=::1"), "body={body}");
  let (der_status, _) = send_tls_get(port, base().with_client_identity_der(vec![trusted_client.cert_der], trusted_client.key_der)).await.expect("valid DER client");
  assert_eq!(der_status, 200);

  let no_cert = send_tls_get(port, base()).await;
  if require_client_cert {
    assert!(no_cert.is_err());
  } else {
    assert_eq!(no_cert.expect("optional client cert").0, 200);
  }
  assert!(send_tls_get(port, base().with_client_identity_pem(untrusted_client.cert_pem, untrusted_client.key_pem)).await.is_err());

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

// ---------------------------------------------------------------------------
// RouteGroup, RouteHooks & RouteChain
// ---------------------------------------------------------------------------

#[tokio::test]
async fn route_group_and_hooks_wrapping_middleware() {
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  let trace = Arc::new(Mutex::new(Vec::<String>::new()));
  let inner_hits = Arc::new(AtomicUsize::new(0));

  server
    .get_async(&ctx, "/public", |_, res| async move {
      res.text("public");
      Ok(())
    })
    .unwrap();

  let (t_pre, t_outer, t_onsend) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
  let api = server
    .group(&ctx, "/api")
    .pre_handler(move |_, _| {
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
    .on_send(move |_, res| {
      let t = Arc::clone(&t_onsend);
      Box::pin(async move {
        res.set_header("x-on-send", "ran");
        t.lock().unwrap().push("on_send".into());
        Ok(())
      })
    });

  let (t_child, t_route_mw, t_handler, hits) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&inner_hits));
  let v1 = api.group("/v1").middleware(async_middleware(move |_, res, next| {
    let t = Arc::clone(&t_child);
    async move {
      t.lock().unwrap().push("child:before".into());
      let out = next().await?;
      res.set_header("x-child-mw", "1");
      t.lock().unwrap().push("child:after".into());
      Ok(out)
    }
  }));
  let route_hooks = RouteHooks::new().wrap(move |_, res, next| {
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
      let (t, hits) = (Arc::clone(&t_handler), Arc::clone(&hits));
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

  let ok = send(&server, TestRequest::get("/api/v1/items")).await;
  assert_eq!(
    (ok.status(), ok.text().as_str(), ok.header("x-outer-tag").as_deref(), ok.header("x-child-mw").as_deref(), ok.header("x-route-mw").as_deref(), ok.header("x-on-send").as_deref()),
    (200, "items-ok", Some("outer:/api/v1/items"), Some("1"), Some("1"), Some("ran"))
  );
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "child:before", "route:before", "handler", "route:after", "child:after", "outer:after", "on_send"]);
  assert_eq!(inner_hits.load(Ordering::SeqCst), 1);

  trace.lock().unwrap().clear();
  let short = send(&server, TestRequest::get("/api/v1/items").header("x-short-circuit", "1")).await;
  assert_eq!((short.status(), short.text().as_str(), short.header("x-on-send").as_deref(), short.header("x-child-mw")), (401, "short-circuited", Some("ran"), None));
  assert_eq!(inner_hits.load(Ordering::SeqCst), 1);
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "outer:short", "on_send"]);

  trace.lock().unwrap().clear();
  let rec = send(&server, TestRequest::get("/api/v1/items").header("x-fail", "1").header("x-recover", "1")).await;
  assert_eq!((rec.status(), rec.text().as_str(), rec.header("x-outer-tag").as_deref(), rec.header("x-on-send").as_deref()), (200, "recovered:boom", Some("outer:/api/v1/items"), Some("ran")));
  assert_eq!(*trace.lock().unwrap(), vec!["pre", "outer:before", "child:before", "route:before", "handler", "outer:recovered", "outer:after", "on_send"]);

  let fb = send(&server, TestRequest::get("/api/v1/nope")).await;
  assert_eq!(
    (fb.status(), fb.text().as_str(), fb.header("x-outer-tag").as_deref(), fb.header("x-child-mw").as_deref(), fb.header("x-on-send").as_deref()),
    (404, "v1-fb:/api/v1/nope", Some("outer:/api/v1/nope"), Some("1"), Some("ran"))
  );

  let pub_res = send(&server, TestRequest::get("/public")).await;
  assert_eq!((pub_res.status(), pub_res.text().as_str(), pub_res.header("x-outer-tag"), pub_res.header("x-child-mw"), pub_res.header("x-on-send")), (200, "public", None, None, None));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn route_chain_indexed_dispatch_via_inject_covers_fast_paths_hooks_errors_and_fallback() {
  use std::sync::Mutex;

  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let trace = Arc::new(Mutex::new(Vec::<String>::new()));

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
    .get_async("/hit", move |_, res| {
      let t = Arc::clone(&t_leaf);
      async move {
        t.lock().unwrap().push("leaf".into());
        res.text("mw-only-ok");
        Ok(())
      }
    })
    .unwrap();

  let (status, hdrs, body) = inject_req(&server, "GET", "/mw-only/hit", &[], b"").await;
  assert_eq!((status, String::from_utf8_lossy(&body).as_ref()), (200, "mw-only-ok"));
  for idx in 0..4 {
    assert_eq!(hdrs.get(&format!("x-m{idx}")).as_deref(), Some("1"));
  }
  assert_eq!(*trace.lock().unwrap(), vec!["m0:in", "m1:in", "m2:in", "m3:in", "leaf", "m3:out", "m2:out", "m1:out", "m0:out"]);

  trace.lock().unwrap().clear();
  assert_eq!(inject_req(&server, "GET", "/mw-only/hit", &[("x-double-next", "1")], b"").await.0, 200);
  assert_eq!(trace.lock().unwrap().iter().filter(|s| s.as_str() == "leaf").count(), 2);

  let (t_p1, t_p2, t_m, t_s1, t_s2, t_h, t_fb) = (Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace), Arc::clone(&trace));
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
    .pre_handler(move |_, _| {
      let t = Arc::clone(&t_p2);
      Box::pin(async move {
        t.lock().unwrap().push("pre2".into());
        Ok(None)
      })
    })
    .wrap(move |req, _, next| {
      let t = Arc::clone(&t_m);
      async move {
        t.lock().unwrap().push("mw".into());
        if req.header("x-mw-err").as_deref() == Some("1") {
          return Err(HttpError::new(502, Some("mw-err")).into());
        }
        next().await
      }
    })
    .on_send(move |_, res| {
      let t = Arc::clone(&t_s1);
      Box::pin(async move {
        res.set_header("x-s1", "1");
        t.lock().unwrap().push("send1".into());
        Ok(())
      })
    })
    .on_send(move |_, res| {
      let t = Arc::clone(&t_s2);
      Box::pin(async move {
        res.set_header("x-s2", "1");
        t.lock().unwrap().push("send2".into());
        Ok(())
      })
    });
  hooked
    .get_async("/ok", move |_, res| {
      let t = Arc::clone(&t_h);
      async move {
        t.lock().unwrap().push("handler".into());
        res.text("hooked-ok");
        Ok(())
      }
    })
    .unwrap();
  hooked
    .fallback_async(move |_, res| {
      let t = Arc::clone(&t_fb);
      async move {
        t.lock().unwrap().push("fallback".into());
        res.status(404).text("hooked-fb");
        Ok(())
      }
    })
    .unwrap();

  type HookCase<'a> = (&'a str, &'a [(&'a str, &'a str)], u16, Option<&'a str>, &'a [&'a str]);
  let cases: &[HookCase<'_>] = &[
    ("/hooked/ok", &[], 200, Some("hooked-ok"), &["pre1", "pre2", "mw", "handler", "send1", "send2"]),
    ("/hooked/ok", &[("x-pre-data", "1")], 403, Some("pre-data"), &["pre1", "send1", "send2"]),
    ("/hooked/ok", &[("x-pre-final", "1")], 401, Some("pre-final"), &["pre1", "send1", "send2"]),
    ("/hooked/ok", &[("x-pre-err", "1")], 400, None, &["pre1"]),
    ("/hooked/ok", &[("x-mw-err", "1")], 502, None, &["pre1", "pre2", "mw"]),
    ("/hooked/missing", &[], 404, Some("hooked-fb"), &["pre1", "pre2", "mw", "fallback", "send1", "send2"]),
  ];
  for &(path, hdrs, expected_status, expected_body, expected_trace) in cases {
    trace.lock().unwrap().clear();
    let (status, resp_hdrs, body) = inject_req(&server, "GET", path, hdrs, b"").await;
    assert_eq!(status, expected_status, "path={path} hdrs={hdrs:?}");
    if let Some(exp) = expected_body {
      assert_eq!(String::from_utf8_lossy(&body), exp);
    }
    if expected_trace.contains(&"send1") {
      assert_eq!((resp_hdrs.get("x-s1").as_deref(), resp_hdrs.get("x-s2").as_deref()), (Some("1"), Some("1")));
    }
    assert_eq!(*trace.lock().unwrap(), expected_trace);
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn error_reset_retains_only_allowlisted_cors_and_vary_headers() {
  use cordis_server::ServerError;

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let set_all_headers = |res: &cordis_server::Response| {
    res
      .set_header("access-control-allow-origin", "https://app.example")
      .set_header("access-control-allow-credentials", "true")
      .set_header("access-control-expose-headers", "x-exposed")
      .set_header("access-control-allow-methods", "GET, POST")
      .set_header("access-control-allow-headers", "authorization")
      .set_header("access-control-max-age", "600")
      .set_header("vary", "Origin")
      .set_header("cache-control", "public, max-age=3600")
      .set_header("set-cookie", "session=leaked; Path=/; HttpOnly")
      .set_header("location", "https://evil.example/redirect")
      .set_header("content-disposition", "attachment; filename=\"secret.txt\"")
      .set_header("expires", "Wed, 21 Oct 2026 07:28:00 GMT")
      .set_header("pragma", "cache")
      .set_header("x-handler-secret", "should-not-leak");
  };

  server
    .get_async(&ctx, "/err-4xx", move |_, res| async move {
      set_all_headers(&res);
      Err(HttpError::new(429, Some("slow down")).with_header("retry-after", "30").with_header("www-authenticate", "Bearer").into())
    })
    .unwrap();
  server
    .get_async(&ctx, "/err-500", move |_, res| async move {
      set_all_headers(&res);
      Err(ServerError::internal("boom"))
    })
    .unwrap();
  server
    .get_async(&ctx, "/err-panic", move |_, res| async move {
      set_all_headers(&res);
      panic!("handler panic after setting headers");
    })
    .unwrap();

  for (path, expected_status) in [("/err-4xx", 429), ("/err-500", 500), ("/err-panic", 500)] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!(r.status, expected_status, "path={path}");
    assert_eq!(r.header("access-control-allow-origin").as_deref(), Some("https://app.example"), "path={path}");
    assert_eq!(r.header("access-control-allow-credentials").as_deref(), Some("true"), "path={path}");
    assert_eq!(r.header("access-control-expose-headers").as_deref(), Some("x-exposed"), "path={path}");
    assert_eq!(r.header("access-control-allow-methods").as_deref(), Some("GET, POST"), "path={path}");
    assert_eq!(r.header("access-control-allow-headers").as_deref(), Some("authorization"), "path={path}");
    assert_eq!(r.header("access-control-max-age").as_deref(), Some("600"), "path={path}");
    assert_eq!(r.header("vary").as_deref(), Some("Origin"), "path={path}");
    for stripped in ["cache-control", "set-cookie", "location", "content-disposition", "expires", "pragma", "x-handler-secret"] {
      assert_eq!(r.header(stripped), None, "path={path} leaked {stripped}");
    }
    assert!(r.headers().has("x-request-id"), "path={path} missing x-request-id");
    assert_eq!(r.header("x-content-type-options").as_deref(), Some("nosniff"), "path={path}");
    if expected_status == 429 {
      assert_eq!(r.header("retry-after").as_deref(), Some("30"));
      assert_eq!(r.header("www-authenticate").as_deref(), Some("Bearer"));
    }
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn error_reset_preserves_cors_middleware_headers_while_stripping_handler_headers() {
  use cordis_server::ServerError;
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-exposed".into()], ..CorsConfig::default() }).unwrap();

  server
    .get_async(&ctx, "/cors-fail", |_, res| async move {
      res.set_header("cache-control", "public, max-age=600").set_header("set-cookie", "sid=abc").set_header("location", "/next").set_header("content-disposition", "inline");
      Err(ServerError::internal("downstream failure"))
    })
    .unwrap();

  let r = send(&server, TestRequest::get("/cors-fail").header("origin", "https://app.example")).await;
  assert_eq!(r.status, 500);
  assert_eq!(r.header("access-control-allow-origin").as_deref(), Some("https://app.example"));
  assert_eq!(r.header("access-control-allow-credentials").as_deref(), Some("true"));
  assert_eq!(r.header("access-control-expose-headers").as_deref(), Some("x-exposed"));
  assert!(r.headers().get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  for stripped in ["cache-control", "set-cookie", "location", "content-disposition"] {
    assert_eq!(r.header(stripped), None, "leaked {stripped}");
  }
  assert!(r.headers().has("x-request-id"));
  assert_eq!(r.header("x-content-type-options").as_deref(), Some("nosniff"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn accept_header_rejects_invalid_parameter_values_and_controls() {
  use cordis_server::accept::negotiate_media_type;

  let invalid_ranges = [
    "text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; version=(1)", "text/html; k=a=b", "text/html; charset=utf\x008", "text/html; charset=utf\x7f8",
    "text/html; charset=utf\r\n8", "text/html; note=\"bad\x00val\"", "text/html; note=\"bad\x0bval\"", "text/html; note=\"bad\x7fval\"", "text/html; note=\"bad\r\nval\"",
    "text/html; note=\"unterminated", "text/html; note=\"trailing\"junk", r#"text/html; note="dangling\"#,
  ];
  for bad in invalid_ranges {
    assert_eq!(negotiate_media_type(Some(bad), &["text/html", "text/html; charset=utf-8"]), None, "bad Accept must not match: {bad:?}");
    let with_fallback = format!("{bad}, text/plain; q=0.5");
    if bad.bytes().filter(|&b| b == b'"').count().is_multiple_of(2) {
      assert_eq!(negotiate_media_type(Some(&with_fallback), &["text/html", "text/plain"]), Some("text/plain"), "fallback must win over malformed range: {with_fallback:?}");
    }
  }

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  server
    .get_async(&ctx, "/accept-check", |req, res| async move {
      match req.accepts(&["text/html; charset=utf-8", "text/plain"]) {
        Some(mt) => {
          res.text(mt);
        }
        None => {
          res.status(406).text("Not Acceptable");
        }
      }
      Ok(())
    })
    .unwrap();

  for bad in ["text/html; charset=utf 8", r#"text/html; charset=utf"8"#, "text/html; profile=a/b", "text/html; note=\"trailing\"junk"] {
    let r = send(&server, TestRequest::get("/accept-check").header("accept", bad)).await;
    assert_eq!(r.status, 406, "malformed Accept {bad:?} must return 406");
  }
  let valid = send(&server, TestRequest::get("/accept-check").header("accept", r#"text/html; charset="utf-8""#)).await;
  assert_eq!((valid.status, valid.text().as_str()), (200, "text/html; charset=utf-8"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_csp_nonce_rejects_malformed_and_injection_values() {
  use cordis_ssr::{RenderOptions, h};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  let bad_nonces: &[(&str, &str)] = &[
    ("empty", ""),
    ("quote", "abc' 'unsafe-inline"),
    ("semicolon", "abc; default-src *"),
    ("space", "abc def"),
    ("tab", "abc\tdef"),
    ("crlf", "abc\r\nX-Injected: evil"),
    ("lf", "abc\ndef"),
    ("nul", "abc\x00def"),
    ("del", "abc\x7fdef"),
  ];

  for &(name, bad_nonce) in bad_nonces {
    let buffered_path = format!("/csp-buf/{name}");
    let stream_path = format!("/csp-stream/{name}");
    server
      .get_async(&ctx, buffered_path, move |_, res| {
        let mut opts = RenderOptions::new();
        opts.nonce = Some(bad_nonce.to_owned());
        async move {
          res.set_html_with_options("<p>hi</p>", &opts);
          Ok(())
        }
      })
      .unwrap();
    server
      .get_async(&ctx, stream_path, move |_, res| {
        let mut opts = RenderOptions::new();
        opts.nonce = Some(bad_nonce.to_owned());
        async move {
          res.set_html_stream_with_options(h("p").text("hi"), opts);
          Ok(())
        }
      })
      .unwrap();
  }

  server
    .get_async(&ctx, "/csp-valid", |_, res| {
      let mut opts = RenderOptions::new();
      opts.nonce = Some("validNonce_123-abc".to_owned());
      async move {
        res.set_html_with_options("<p>ok</p>", &opts);
        Ok(())
      }
    })
    .unwrap();

  for &(name, _) in bad_nonces {
    for path in [format!("/csp-buf/{name}"), format!("/csp-stream/{name}")] {
      let resp = send(&server, TestRequest::get(&path)).await;
      assert_eq!(resp.status, 200, "path={path}");
      assert_eq!(resp.header("content-security-policy"), None, "malicious nonce {name} must not emit CSP on {path}");
      assert_eq!(resp.header("x-injected"), None, "malicious nonce {name} leaked injected header on {path}");
    }
  }

  let valid = send(&server, TestRequest::get("/csp-valid")).await;
  assert_eq!((valid.status, valid.header("content-security-policy").as_deref()), (200, Some("script-src 'nonce-validNonce_123-abc'")));

  ctx.fiber().dispose().await.unwrap();
}
