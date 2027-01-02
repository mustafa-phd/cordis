use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_http::{DnsCacheConfig, FetchInit, HttpConfig, HttpError, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, SSRF_BLOCKED_PREFIX, SsrfDnsCache, SsrfError};
use tokio::sync::{Notify, mpsc};
use url::Url;

#[cfg(feature = "tls")]
use crate::common::tls_pki::{build_default_tls_server_config, spawn_tls_keep_alive_server, spawn_tls_raw_server, test_tls_config};
use crate::common::*;

fn write_canary_file(name: &str) -> (TempDir, std::path::PathBuf) {
  let dir = TempDir::new("http-ssrf");
  let path = dir.write_file(name, "cordis-ssrf-canary-do-not-leak-9f8e7d6c");
  (dir, path)
}

#[test]
fn host_normalization_ip_range_and_acl_patterns() {
  use cordis_http::{HostPatternSet, IpRange, is_blocked_hostname, normalize_hostname, split_host_port};
  assert!(req().config.block_private_ips.is_none() && req().config.allow_loopback.is_none());
  let rc = req().block_private_ips(true).allow_loopback(true);
  assert_eq!((rc.config.block_private_ips, rc.config.allow_loopback), (Some(true), Some(true)));
  for (a, b) in [
    ("::ffff:10.0.0.0/80", "::/80"),
    ("10.0.0.1/8", "10.0.0.0/8"),
    ("10.0.0.1/0", "0.0.0.0/0"),
    ("::ffff:10.0.0.1/104", "10.0.0.0/8"),
    ("::ffff:10.0.0.1/96", "0.0.0.0/0"),
    ("2001:db8::1/32", "2001:db8::/32"),
    ("::ffff:10.0.0.0/8", "::/8"),
  ] {
    assert_eq!(IpRange::parse(a), IpRange::parse(b));
  }
  for (cidr, yes, no) in [
    ("::ffff:10.0.0.0/80", &["::1", "0:0:0:0:0:1::1", "::ffff:10.0.0.1"][..], &["2001:db8::1", "0:0:0:0:1::1", "10.0.0.1"][..]),
    ("::ffff:10.0.0.0/96", &["10.0.0.1", "::ffff:10.0.0.1"], &["::1"]),
    ("::ffff:10.0.0.0/104", &["10.0.0.1", "::ffff:10.0.0.1"], &["11.0.0.1", "::ffff:11.0.0.1"]),
    ("::ffff:10.0.0.1/128", &["10.0.0.1", "::ffff:10.0.0.1"], &["10.0.0.2", "::ffff:10.0.0.2"]),
  ] {
    let r = IpRange::parse(cidr).unwrap();
    for ip in yes {
      assert!(r.contains(ip.parse().unwrap()));
    }
    for ip in no {
      assert!(!r.contains(ip.parse().unwrap()));
    }
  }
  assert!(IpRange::parse("10.0.0.0/33").is_none() && IpRange::parse("::1/129").is_none() && split_host_port("host:65536").is_none());

  for (raw, exp) in [
    ("\u{00a0}localhost\u{00a0}", "localhost"),
    ("\u{2000}127.0.0.1\u{3000}", "127.0.0.1"),
    ("\u{00a0}[::1]\u{00a0}.", "::1"),
    ("\u{2003}Metadata.Google.Internal.\u{00a0}", "metadata.google.internal"),
    ("\u{3000}sub.localhost.\u{2009}", "sub.localhost"),
  ] {
    assert!(normalize_hostname(raw) == exp && is_blocked_hostname(raw));
  }
  let acl = HostPatternSet::from_acl_patterns(&["*.valid.example".into(), "*.*.bad.example".into(), "foo*bar.example".into(), "bad\u{00a0}host.example".into(), "exact.example".into()]);
  assert!(
    acl.matches_host("api.valid.example")
      && !acl.matches_host("valid.example")
      && acl.matches_host("exact.example")
      && !acl.matches_host("a.b.bad.example")
      && !acl.matches_host("foo*bar.example")
      && !acl.matches_host("fooxbar.example")
      && !acl.matches_host("bad\u{00a0}host.example")
  );

  // Leading-dot ACL patterns match both apex and subdomains while rejecting invalid forms and preserving wildcard subdomain-only semantics.
  let dot_acl = HostPatternSet::from_acl_patterns(&[
    ".example.com".into(),
    ".UPPER.TEST.".into(),
    "*.wild.example".into(),
    ".".into(),
    "..".into(),
    "..double.example".into(),
    ".*".into(),
    ".*.star.example".into(),
    ".foo*bar.example".into(),
  ]);
  for hit in ["example.com", "example.com.", "EXAMPLE.COM", "sub.example.com", "a.b.example.com:8443", "upper.test", "sub.upper.test", "sub.wild.example", "a.b.wild.example:443"] {
    assert!(dot_acl.matches_host(hit), "expected leading-dot/wildcard ACL match for {hit}");
  }
  for miss in [
    "evil-example.com", "notexample.com", "wild.example", "wild.example.", "double.example", "sub.double.example", "..double.example", "star.example", "sub.star.example", "fooxbar.example",
    "foo*bar.example",
  ] {
    assert!(!dot_acl.matches_host(miss), "expected leading-dot/wildcard ACL rejection for {miss}");
  }
  let deny_dot = HostPatternSet::from_acl_patterns(&[".blocked.example.com".into()]);
  assert!(HostPatternSet::allows_host(&dot_acl, Some(&deny_dot), "api.example.com"));
  assert!(!HostPatternSet::allows_host(&dot_acl, Some(&deny_dot), "blocked.example.com"));
  assert!(!HostPatternSet::allows_host(&dot_acl, Some(&deny_dot), "sub.blocked.example.com"));
}

#[test]
fn ip_range_cidr_edge_cases_parity() {
  use cordis_http::{HostPatternSet, IpRange};

  // IPv4 /0, /1, /31, /32 and bare IP (no prefix)
  let any_v4 = IpRange::parse("255.255.255.255/0").unwrap();
  assert_eq!(any_v4.parts(), (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
  assert_eq!(any_v4, IpRange::parse("0.0.0.0/0").unwrap());
  assert!(any_v4.contains(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
  assert!(any_v4.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
  assert!(any_v4.contains("::ffff:192.0.2.1".parse().unwrap()));
  assert!(!any_v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

  let low_half_v4 = IpRange::parse("127.255.255.255/1").unwrap();
  assert_eq!(low_half_v4.parts(), (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1));
  assert!(low_half_v4.contains("127.255.255.255".parse().unwrap()));
  assert!(!low_half_v4.contains("128.0.0.0".parse().unwrap()));

  let slash31 = IpRange::parse("192.0.2.3/31").unwrap();
  assert_eq!(slash31.parts(), (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 31));
  assert!(slash31.contains("192.0.2.2".parse().unwrap()) && slash31.contains("192.0.2.3".parse().unwrap()));
  assert!(!slash31.contains("192.0.2.1".parse().unwrap()) && !slash31.contains("192.0.2.4".parse().unwrap()));

  let exact_v4 = IpRange::parse("255.255.255.255/32").unwrap();
  assert_eq!(exact_v4.parts(), (IpAddr::V4(Ipv4Addr::BROADCAST), 32));
  assert_eq!(exact_v4, IpRange::parse("255.255.255.255").unwrap());
  assert!(exact_v4.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
  assert!(!exact_v4.contains("255.255.255.254".parse().unwrap()));

  // IPv6 /0, /1, /64, /96, /127, /128, bracketed form, and bare IP
  let any_v6 = IpRange::parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/0").unwrap();
  assert_eq!(any_v6.parts(), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
  assert_eq!(any_v6, IpRange::parse("::/0").unwrap());
  assert!(any_v6.contains(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
  assert!(any_v6.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
  assert!(!any_v6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));

  let hi_half_v6 = IpRange::parse("8000::1/1").unwrap();
  assert_eq!(hi_half_v6.parts(), ("8000::".parse().unwrap(), 1));
  assert!(hi_half_v6.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
  assert!(!hi_half_v6.contains("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));

  let bracketed_v6 = IpRange::parse("[2001:db8:abcd:ef01::ffff]/48").unwrap();
  assert_eq!(bracketed_v6.parts(), ("2001:db8:abcd::".parse().unwrap(), 48));
  assert!(bracketed_v6.contains("2001:db8:abcd:ffff::1".parse().unwrap()));
  assert!(!bracketed_v6.contains("2001:db8:abce::1".parse().unwrap()));

  let slash127 = IpRange::parse("2001:db8::1/127").unwrap();
  assert_eq!(slash127.parts(), ("2001:db8::".parse().unwrap(), 127));
  assert!(slash127.contains("2001:db8::".parse().unwrap()) && slash127.contains("2001:db8::1".parse().unwrap()));
  assert!(!slash127.contains("2001:db8::2".parse().unwrap()));

  let exact_v6 = IpRange::parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128").unwrap();
  assert_eq!(exact_v6.parts(), (IpAddr::V6(Ipv6Addr::from(u128::MAX)), 128));
  assert_eq!(exact_v6, IpRange::parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap());
  assert!(exact_v6.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
  assert!(!exact_v6.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX - 1))));

  // Host-bit truncation and IPv4-mapped IPv6 normalization
  assert_eq!(IpRange::parse("192.168.1.255/24").unwrap().parts(), (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24));
  assert_eq!(IpRange::parse("::ffff:192.168.1.255/120").unwrap().parts(), (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24));
  assert_eq!(IpRange::parse("::ffff:10.20.30.40/96").unwrap().parts(), (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

  // IpRange::new clamps out-of-range prefixes, truncates host bits, and normalizes IPv4-mapped IPv6 ranges
  assert_eq!(IpRange::new("10.1.2.3".parse().unwrap(), 64).parts(), ("10.1.2.3".parse().unwrap(), 32));
  assert_eq!(IpRange::new("10.1.2.3".parse().unwrap(), 8).parts(), ("10.0.0.0".parse().unwrap(), 8));
  assert_eq!(IpRange::new("10.1.2.3".parse().unwrap(), 0).parts(), ("0.0.0.0".parse().unwrap(), 0));
  assert_eq!(IpRange::new("2001:db8::1".parse().unwrap(), 200).parts(), ("2001:db8::1".parse().unwrap(), 128));
  assert_eq!(IpRange::new("2001:db8::1".parse().unwrap(), 0).parts(), ("::".parse().unwrap(), 0));

  let mapped_120 = IpRange::new("::ffff:192.168.1.255".parse().unwrap(), 120);
  assert_eq!(mapped_120, IpRange::parse("::ffff:192.168.1.255/120").unwrap());
  assert_eq!(mapped_120.parts(), (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), 24));
  assert!(mapped_120.contains("192.168.1.42".parse().unwrap()) && mapped_120.contains("::ffff:192.168.1.42".parse().unwrap()));
  assert!(!mapped_120.contains("192.168.2.1".parse().unwrap()) && !mapped_120.contains("::1".parse().unwrap()));
  let mapped_120_set = HostPatternSet::from_ip_ranges([mapped_120]);
  assert!(mapped_120_set.matches_cidr_ip("192.168.1.42".parse().unwrap()) && mapped_120_set.matches_cidr_ip("::ffff:192.168.1.42".parse().unwrap()));
  assert!(!mapped_120_set.matches_cidr_ip("192.168.2.1".parse().unwrap()));

  let mapped_96 = IpRange::new("::ffff:10.20.30.40".parse().unwrap(), 96);
  assert_eq!(mapped_96, IpRange::parse("::ffff:10.20.30.40/96").unwrap());
  assert_eq!(mapped_96.parts(), (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
  assert!(mapped_96.contains("1.2.3.4".parse().unwrap()) && mapped_96.contains("::ffff:1.2.3.4".parse().unwrap()));
  assert!(!mapped_96.contains("::1".parse().unwrap()));
  let mapped_96_set = HostPatternSet::from_ip_ranges([mapped_96]);
  assert!(mapped_96_set.matches_cidr_ip("1.2.3.4".parse().unwrap()) && mapped_96_set.matches_cidr_ip("::ffff:1.2.3.4".parse().unwrap()));
  assert!(!mapped_96_set.matches_cidr_ip("::1".parse().unwrap()));

  let mapped_clamped = IpRange::new("::ffff:192.168.1.255".parse().unwrap(), 200);
  assert_eq!(mapped_clamped.parts(), (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)), 32));
  assert!(mapped_clamped.contains("192.168.1.255".parse().unwrap()) && mapped_clamped.contains("::ffff:192.168.1.255".parse().unwrap()));
  assert!(!mapped_clamped.contains("192.168.1.254".parse().unwrap()));
  let mapped_clamped_set = HostPatternSet::from_ip_ranges([mapped_clamped]);
  assert!(mapped_clamped_set.matches_cidr_ip("192.168.1.255".parse().unwrap()) && mapped_clamped_set.matches_cidr_ip("::ffff:192.168.1.255".parse().unwrap()));
  assert!(!mapped_clamped_set.matches_cidr_ip("192.168.1.254".parse().unwrap()));

  let mapped_lt96 = IpRange::new("::ffff:192.168.1.255".parse().unwrap(), 80);
  assert_eq!(mapped_lt96, IpRange::parse("::ffff:192.168.1.255/80").unwrap());
  assert_eq!(mapped_lt96.parts(), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80));
  assert!(mapped_lt96.contains("::1".parse().unwrap()) && !mapped_lt96.contains("192.168.1.255".parse().unwrap()));
  let mapped_lt96_set = HostPatternSet::from_ip_ranges([mapped_lt96]);
  assert!(mapped_lt96_set.matches_cidr_ip("::1".parse().unwrap()) && !mapped_lt96_set.matches_cidr_ip("2001:db8::1".parse().unwrap()));

  // Invalid prefixes and malformed CIDRs
  for bad in ["10.0.0.0/33", "10.0.0.0/255", "10.0.0.0/256", "10.0.0.0/-1", "10.0.0.0/", "10.0.0.0/abc", "10.0.0.0/8/16", "::1/129", "::1/255", "::1/", "not-an-ip/24", ""] {
    assert!(IpRange::parse(bad).is_none(), "expected None for invalid CIDR '{bad}'");
  }

  // HostPatternSet range merging including u32::MAX / u128::MAX boundary
  let merged = HostPatternSet::from_ip_ranges([
    IpRange::parse("192.0.2.0/25").unwrap(),
    IpRange::parse("192.0.2.128/25").unwrap(),
    IpRange::parse("255.255.255.255/32").unwrap(),
    IpRange::parse("2001:db8::/127").unwrap(),
    IpRange::parse("2001:db8::2/127").unwrap(),
    IpRange::parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128").unwrap(),
  ]);
  for hit in ["192.0.2.0", "192.0.2.127", "192.0.2.128", "192.0.2.255", "255.255.255.255", "2001:db8::", "2001:db8::3", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"] {
    assert!(merged.matches_cidr_ip(hit.parse().unwrap()), "expected hit for {hit}");
  }
  for miss in ["192.0.1.255", "192.0.3.0", "255.255.255.254", "2001:db8::4", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"] {
    assert!(!merged.matches_cidr_ip(miss.parse().unwrap()), "expected miss for {miss}");
  }
}

// Pinned direct connection pooling & isolation
http_test!(pinned_direct_pooling_isolation_keep_alive_and_fail_closed, {
  let srv = spawn_keep_alive_server("pooled-ok").await;
  let t = single_worker_transport();
  for i in 0..20 {
    let host = if i % 2 == 0 { "Pinned.Cordis.Invalid" } else { "pinned.cordis.invalid" };
    let url = Url::parse(&format!("http://{host}:{}/req/{i}", srv.addr().port())).unwrap();
    let addrs = if i % 3 == 0 { vec![srv.addr(), srv.addr()] } else { vec![srv.addr()] };
    assert_eq!(fetch_text(&t, url, direct_fetch_init(Some(addrs), false, false, None)).await, "pooled-ok");
  }
  assert_eq!((srv.total_reqs.load(Ordering::SeqCst), srv.accepted_conns(), srv.close_headers_seen.load(Ordering::SeqCst)), (20, 1, 0));
  let url_close = Url::parse(&format!("http://close-test.cordis.invalid:{}/probe", srv.addr().port())).unwrap();
  for _ in 0..3 {
    assert_eq!(fetch_text(&t, url_close.clone(), direct_fetch_init(Some(vec![srv.addr()]), false, false, Some(false))).await, "pooled-ok");
  }
  assert_eq!((srv.close_headers_seen.load(Ordering::SeqCst), srv.accepted_conns()), (3, 4));

  // Same hostname across IP sets & fail closed
  let (srv_a, srv_b, srv_c) = (spawn_keep_alive_server("srv-a").await, spawn_keep_alive_server("srv-b").await, spawn_keep_alive_server("srv-c").await);
  let url = Url::parse(&format!("http://same-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();
  for (addr, exp) in [(srv_a.addr(), "srv-a"), (srv_a.addr(), "srv-a"), (srv_b.addr(), "srv-b"), (srv_b.addr(), "srv-b"), (srv_a.addr(), "srv-a")] {
    assert_eq!(fetch_text(&t, url.clone(), direct_fetch_init(Some(vec![addr]), false, false, None)).await, exp);
  }
  assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst), srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 3, 1, 2));
  assert_err_code(&t.fetch(url.clone(), direct_fetch_init(Some(Vec::new()), false, false, None)).await.unwrap_err(), HttpErrorCode::DnsError);
  assert_ssrf_blocked(&t.fetch(url, direct_fetch_init(Some(vec![srv_a.addr()]), true, false, None)).await.unwrap_err());
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 3);
  t.close();

  // pool_limit(2) with 3 distinct pinned addrs shares pooled client
  let t2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap();
  let (ua, ub, uc) = (
    Url::parse(&format!("http://a.cordis.invalid:{}/", srv_a.addr().port())).unwrap(),
    Url::parse(&format!("http://b.cordis.invalid:{}/", srv_b.addr().port())).unwrap(),
    Url::parse(&format!("http://c.cordis.invalid:{}/", srv_c.addr().port())).unwrap(),
  );
  for (u, a, e) in [(ua.clone(), srv_a.addr(), "srv-a"), (ub.clone(), srv_b.addr(), "srv-b"), (uc, srv_c.addr(), "srv-c"), (ub, srv_b.addr(), "srv-b"), (ua, srv_a.addr(), "srv-a")] {
    assert_eq!(fetch_text(&t2, u, direct_fetch_init(Some(vec![a]), false, false, None)).await, e);
  }
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 2));
  t2.close();

  // Pinned vs unpinned isolation (both directions)
  let up_a = RouteServer::new().fallback(|_| RouteAction::ok(b"unpinned-a")).spawn().await;
  let port = up_a.port();
  let up_b = RouteServer::new().fallback(|_| RouteAction::ok(b"pinned-b")).spawn_at(&format!("127.0.0.2:{port}")).await.unwrap();
  let u127 = Url::parse(&format!("http://127.0.0.1:{port}/probe")).unwrap();
  for rev in [false, true] {
    let tr = single_worker_transport();
    let seq = if rev {
      [(Some(vec![up_b.addr()]), "pinned-b"), (None, "unpinned-a"), (Some(vec![up_b.addr()]), "pinned-b")]
    } else {
      [(None, "unpinned-a"), (Some(vec![up_b.addr()]), "pinned-b"), (None, "unpinned-a")]
    };
    for (pin, exp) in seq {
      assert_eq!(fetch_text(&tr, u127.clone(), direct_fetch_init(pin, false, false, Some(true))).await, exp);
    }
    tr.close();
  }
  assert_eq!((up_a.accepted_conns(), up_b.accepted_conns()), (2, 2));

  // keep_alive=false does not disturb keep-alive pool
  let noka = spawn_keep_alive_server("noka-ok").await;
  let tk = single_worker_transport();
  let d_url = Url::parse(&format!("http://127.0.0.1:{}/direct", noka.addr().port())).unwrap();
  let p_url = Url::parse(&format!("http://noka-pin.cordis.invalid:{}/pinned", noka.addr().port())).unwrap();
  assert_eq!(fetch_text(&tk, d_url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "noka-ok");
  for _ in 0..5 {
    assert_eq!(fetch_text(&tk, d_url.clone(), direct_fetch_init(None, false, false, Some(false))).await, "noka-ok");
    assert_eq!(fetch_text(&tk, p_url.clone(), direct_fetch_init(Some(vec![noka.addr()]), false, false, Some(false))).await, "noka-ok");
  }
  assert_eq!((noka.close_headers_seen.load(Ordering::SeqCst), noka.accepted_conns()), (10, 11));
  assert_eq!(fetch_text(&tk, d_url, direct_fetch_init(None, false, false, Some(true))).await, "noka-ok");
  assert_eq!(noka.accepted_conns(), 11);
  tk.close();
});

#[cfg(feature = "tls")]
http_test!(pinned_https_direct_unpinned_and_connect_proxy_isolation, {
  let (srv_a, srv_b) = (spawn_tls_keep_alive_server("tls-a").await, spawn_tls_keep_alive_server("tls-b").await);
  let url_lh = Url::parse(&format!("https://localhost:{}/probe", srv_a.port())).unwrap();
  let url_ip = Url::parse(&format!("https://127.0.0.1:{}/probe", srv_a.port())).unwrap();
  let tls = test_tls_config();
  let t = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(tls.clone())).unwrap();
  for (pin, exp) in
    [(Some(vec![srv_a.addr()]), "tls-a"), (Some(vec![srv_a.addr()]), "tls-a"), (Some(vec![srv_b.addr()]), "tls-b"), (Some(vec![srv_b.addr()]), "tls-b"), (Some(vec![srv_a.addr()]), "tls-a")]
  {
    assert_eq!(fetch_text(&t, url_lh.clone(), direct_fetch_init(pin, false, false, Some(true))).await, exp);
  }
  assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1));
  // Unpinned vs pinned TLS (default & custom init.tls)
  assert_eq!(fetch_text(&t, url_ip.clone(), direct_fetch_init(None, false, false, Some(true))).await, "tls-a");
  assert_eq!(fetch_text(&t, url_ip.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "tls-b");
  assert_eq!(fetch_text(&t, url_ip.clone(), direct_fetch_init(None, false, false, Some(true))).await, "tls-a");
  t.close();
  let tc = single_worker_transport();
  for (pin, exp) in [(None, "tls-a"), (Some(vec![srv_b.addr()]), "tls-b")] {
    let mut init = direct_fetch_init(pin, false, false, Some(true));
    init.tls = Some(Arc::new(tls.clone()));
    assert_eq!(fetch_text(&tc, url_ip.clone(), init).await, exp);
  }
  tc.close();
});

http_test!(colocated_concurrent_and_upgrade_pool_isolation, {
  // Colocated backends same IP different ports
  let make_backend = |tag: &'static str| async move {
    let log = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let l = Arc::clone(&log);
    let s = spawn_raw_loop_server(move |req_line, headers, _| {
      let ten = headers.iter().find(|(k, _)| k == "x-tenant").map(|(_, v)| v.clone());
      l.lock().unwrap().push(ten.clone());
      let path = req_line.split_whitespace().nth(1).unwrap_or("/");
      Some((http_ok_response(format!("{tag}:{path}:{}", ten.as_deref().unwrap_or("none")).as_bytes(), true), true))
    })
    .await;
    (s, log)
  };
  let ((co_a, log_a), (co_b, log_b)) = (make_backend("ba").await, make_backend("bb").await);
  let (ctx, http) = single_worker_http(HttpConfig::default());
  let shared_url = format!("http://colocated.cordis.invalid:{}/api", co_a.addr().port());
  for i in 0..4 {
    assert_eq!(http.get(&shared_url).header("x-tenant", format!("ta-{i}")).pinned_addrs(vec![co_a.addr()]).send().await.unwrap().text().await.unwrap(), format!("ba:/api:ta-{i}"));
    assert_eq!(http.get(&shared_url).header("x-tenant", format!("tb-{i}")).pinned_addrs(vec![co_b.addr()]).send().await.unwrap().text().await.unwrap(), format!("bb:/api:tb-{i}"));
  }
  assert_eq!((co_a.accepted_conns(), co_b.accepted_conns()), (1, 1));
  assert!(log_a.lock().unwrap().iter().all(|t| t.as_deref().is_some_and(|v| v.starts_with("ta-"))));
  assert!(log_b.lock().unwrap().iter().all(|t| t.as_deref().is_some_and(|v| v.starts_with("tb-"))));

  // 101 / Connection: upgrade must not evict healthy pooled hosts
  let healthy = spawn_keep_alive_server("healthy-ok").await;
  let upg = RouteServer::new()
    .route("/ws", |_| RouteAction::send_and_drain(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
    .route("/u200", |_| RouteAction::raw(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok", true))
    .fallback(|_| RouteAction::ok(b"after"))
    .spawn()
    .await;
  assert_eq!(get_text(&http, &healthy.url_for("/warm")).await, "healthy-ok");
  let r101 = http.get(upg.url_for("/ws")).send().await.unwrap();
  assert_eq!(r101.status, 101);
  drop(r101);
  assert_eq!((get_text(&http, &upg.url_for("/after")).await.as_str(), upg.accepted_conns()), ("after", 2));
  assert_eq!((get_text(&http, &healthy.url_for("/w1")).await.as_str(), healthy.accepted_conns()), ("healthy-ok", 1));
  assert_eq!((get_text(&http, &upg.url_for("/u200")).await.as_str(), get_text(&http, &upg.url_for("/after")).await.as_str(), upg.accepted_conns()), ("ok", "after", 3));
  assert_eq!((get_text(&http, &healthy.url_for("/w2")).await.as_str(), healthy.accepted_conns()), ("healthy-ok", 1));
  ctx.fiber().dispose().await.unwrap();

  // Concurrent conflicting explicit pinned_addrs on same host/port
  let (a_in, b_in) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (ai, bi_a, bi) = (Arc::clone(&a_in), Arc::clone(&b_in), Arc::clone(&b_in));
  let ca = RouteServer::new().fallback(move |_| RouteAction::gated(b"", Some(Arc::clone(&ai)), Some(Arc::clone(&bi_a)), http_ok_response(b"server-a", false), false)).spawn().await;
  let cb = RouteServer::new().fallback(move |_| RouteAction::gated(b"", Some(Arc::clone(&bi)), None, http_ok_response(b"server-b", false), false)).spawn().await;
  let tc = Arc::new(single_worker_transport());
  let uc = Url::parse(&format!("http://conflict.cordis.invalid:{}/probe", ca.port())).unwrap();
  let (tc_a, uc_a, addr_a) = (Arc::clone(&tc), uc.clone(), ca.addr());
  let fa = tokio::spawn(async move { fetch_text(&tc_a, uc_a, direct_fetch_init(Some(vec![addr_a]), false, false, None)).await });
  timed(a_in.notified(), "req A enters").await;
  assert_eq!(fetch_text(&tc, uc, direct_fetch_init(Some(vec![cb.addr()]), false, false, None)).await, "server-b");
  assert_eq!((fa.await.unwrap().as_str(), ca.accepted_conns(), cb.accepted_conns()), ("server-a", 1, 1));
  tc.close();
});

http_test!(high_fd high_fd_pool_reuse_direct_ssrf_pinned_and_proxy, {
  // 1. 128 SSRF-pinned listeners with default pool_limit=64
  let mut servers = Vec::with_capacity(128);
  for i in 0..128 {
    servers.push(spawn_keep_alive_server(Box::leak(format!("s-{i}").into_boxed_str())).await);
  }
  let dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |h, _| if h.ends_with(".cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(h.into()) });
  let t1 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns.clone())).unwrap();
  for round in 1..=2 {
    for (i, s) in servers.iter().enumerate() {
      let u = Url::parse(&format!("http://host-{i}.cordis.test:{}/p", s.addr().port())).unwrap();
      assert_eq!(fetch_text(&t1, u, direct_fetch_init(None, true, true, Some(true))).await, format!("s-{i}"));
      assert_eq!(s.total_reqs.load(Ordering::SeqCst), round);
    }
  }
  assert_eq!(servers.iter().map(KeepAliveServer::accepted_conns).sum::<usize>(), 128);
  assert_ssrf_blocked(&t1.fetch(Url::parse(&format!("http://host-0.cordis.test:{}/b", servers[0].addr().port())).unwrap(), direct_fetch_init(None, true, false, Some(true))).await.unwrap_err());
  t1.close();
  drop(servers);

  // 2. 128 explicit pinned hosts beyond pool_limit=4 + 72 unpinned SSRF origins across 4 workers
  let srv = spawn_keep_alive_server("ok").await;
  let addr = srv.addr();
  let t2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4)).unwrap();
  let pinned_urls: Vec<Url> = (0..128).map(|i| Url::parse(&format!("http://p-{i}.cordis.invalid:{}/p", addr.port())).unwrap()).collect();
  for round in 1..=2 {
    for u in &pinned_urls {
      assert_eq!(fetch_text(&t2, u.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await, "ok");
    }
    assert_eq!((srv.total_reqs.load(Ordering::SeqCst), srv.accepted_conns()), (128 * round, 128));
  }
  t2.close();

  let srv4 = spawn_keep_alive_server("ok").await;
  let t4 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4).pool_limit(4).dns_cache(dns)).unwrap();
  let origins: Vec<Url> = (0..72).map(|i| Url::parse(&format!("http://o-{i}.cordis.test:{}/p", srv4.addr().port())).unwrap()).collect();
  for _ in 0..2 {
    for u in &origins {
      assert_eq!(fetch_text(&t4, u.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ok");
    }
  }
  assert_eq!((srv4.total_reqs.load(Ordering::SeqCst), srv4.accepted_conns()), (144, 72));
  let before = srv4.accepted_conns();
  for i in 0..16 {
    let h = if i % 2 == 0 { "Affinity.Cordis.Test" } else { "affinity.cordis.test" };
    assert_eq!(fetch_text(&t4, Url::parse(&format!("http://{h}:{}/h/{i}", srv4.addr().port())).unwrap(), direct_fetch_init(None, true, true, Some(true))).await, "ok");
  }
  assert_eq!(srv4.accepted_conns() - before, 1);
  t4.close();
});

http_test!(ssrf_dns_rotation_pin_ttl_and_single_lookup_invariants, {
  // DNS TTL rotation failover
  let (ha, hb) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (has, hbs) = (Arc::clone(&ha), Arc::clone(&hb));
  let srv_a = RouteServer::new()
    .fallback(move |_| {
      has.fetch_add(1, Ordering::SeqCst);
      RouteAction::ok(b"rot-a")
    })
    .spawn()
    .await;
  let port = srv_a.port();
  let srv_b = RouteServer::new()
    .fallback(move |_| {
      hbs.fetch_add(1, Ordering::SeqCst);
      RouteAction::ok(b"rot-b")
    })
    .spawn_at(&format!("127.0.0.2:{port}"))
    .await
    .unwrap();
  let (use_b, off_ms, base_t) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)), Instant::now());
  let (ub, om) = (Arc::clone(&use_b), Arc::clone(&off_ms));
  let dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(10) }, move |h, _| {
    if h == "rotate.cordis.test" { Ok(vec![IpAddr::V4(if ub.load(Ordering::SeqCst) { Ipv4Addr::new(127, 0, 0, 2) } else { Ipv4Addr::LOCALHOST })]) } else { Err(h.into()) }
  })
  .with_clock(move || base_t + Duration::from_millis(om.load(Ordering::SeqCst)));
  let t = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns)).unwrap();
  let url = Url::parse(&format!("http://rotate.cordis.test:{port}/p")).unwrap();
  for _ in 0..2 {
    assert_eq!(fetch_text(&t, url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "rot-a");
  }
  use_b.store(true, Ordering::SeqCst);
  off_ms.store(10_001, Ordering::SeqCst);
  for _ in 0..2 {
    assert_eq!(fetch_text(&t, url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "rot-b");
  }
  assert_eq!((srv_a.accepted_conns(), ha.load(Ordering::SeqCst), srv_b.accepted_conns(), hb.load(Ordering::SeqCst)), (1, 2, 1, 2));
  t.close();

  // Single DNS lookup + fail-closed empty DNS/pin + Host header preservation
  let lookups = Arc::new(AtomicUsize::new(0));
  let ls = Arc::clone(&lookups);
  let host_srv = spawn_raw_reply_server(|_, hdrs, _| {
    assert!(hdrs.iter().find(|(k, _)| k == "host").map_or("", |(_, v)| v.as_str()).starts_with("single-dns.cordis.test:"));
    http_ok_response(b"single-dns-ok", false)
  })
  .await;
  let dns1 = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |h, _| {
    ls.fetch_add(1, Ordering::SeqCst);
    match h {
      "single-dns.cordis.test" => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
      "empty-dns.cordis.test" => Ok(Vec::new()),
      _ => Err(h.into()),
    }
  });
  let t1 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns1)).unwrap();
  assert_eq!(fetch_text(&t1, Url::parse(&format!("http://single-dns.cordis.test:{}/c", host_srv.port())).unwrap(), direct_fetch_init(None, true, true, Some(false))).await, "single-dns-ok");
  assert_eq!(lookups.load(Ordering::SeqCst), 1);
  assert_err_code(
    &t1.fetch(Url::parse(&format!("http://empty-dns.cordis.test:{}/c", host_srv.port())).unwrap(), direct_fetch_init(None, true, true, None)).await.unwrap_err(),
    HttpErrorCode::DnsError,
  );
  assert_ssrf_blocked(&t1.fetch(Url::parse(&format!("http://no-pin.cordis.test:{}/c", host_srv.port())).unwrap(), direct_fetch_init(Some(Vec::new()), true, true, None)).await.unwrap_err());
  assert_eq!(host_srv.accepted_conns(), 1);
  t1.close();

  // Worker pin table TTL expiration + active request isolation + dns_cache.clear() invalidation
  let reqs_a = Arc::new(AtomicUsize::new(0));
  let ra = Arc::clone(&reqs_a);
  let pa = RouteServer::new()
    .fallback(move |_| {
      let c = ra.fetch_add(1, Ordering::SeqCst) + 1 >= 2;
      RouteAction::raw(http_ok_response(b"a", !c), !c)
    })
    .spawn()
    .await;
  let pb = spawn_keep_alive_server("b").await;
  let tp = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO)).unwrap();
  let up = Url::parse(&format!("http://rot.cordis.invalid:{}/p", pa.port())).unwrap();
  for (a, e, n) in [(pa.addr(), "a", 2), (pb.addr(), "b", 5)] {
    for _ in 0..n {
      assert_eq!(fetch_text(&tp, up.clone(), direct_fetch_init(Some(vec![a]), false, false, Some(true))).await, e);
    }
  }
  assert_eq!((pa.accepted_conns(), pb.accepted_conns(), pb.total_reqs.load(Ordering::SeqCst)), (1, 1, 5));
  tp.close();

  let (ent, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (es, rs) = (Arc::clone(&ent), Arc::clone(&rel));
  let slow = RouteServer::new().fallback(move |_| RouteAction::gated(b"", Some(Arc::clone(&es)), Some(Arc::clone(&rs)), http_ok_response(b"slow", false), false)).spawn().await;
  let pc = spawn_keep_alive_server("c").await;
  let ta = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO)).unwrap());
  let ua = Url::parse(&format!("http://act.cordis.invalid:{}/p", slow.port())).unwrap();
  let (tb, ub, sa) = (Arc::clone(&ta), ua.clone(), slow.addr());
  let inf = tokio::spawn(async move { fetch_text(&tb, ub, direct_fetch_init(Some(vec![sa]), false, false, Some(true))).await });
  timed(ent.notified(), "in-flight enters").await;
  for _ in 0..2 {
    assert_eq!(fetch_text(&ta, ua.clone(), direct_fetch_init(Some(vec![pc.addr()]), false, false, Some(true))).await, "c");
  }
  rel.notify_one();
  assert_eq!(inf.await.unwrap(), "slow");
  for _ in 0..2 {
    assert_eq!(fetch_text(&ta, ua.clone(), direct_fetch_init(Some(vec![pc.addr()]), false, false, Some(true))).await, "c");
  }
  assert_eq!((pc.total_reqs.load(Ordering::SeqCst), pc.accepted_conns()), (4, 1));
  ta.close();

  // Policy isolation, pin_ttl, dns_cache.clear(), pin_ttl capped to dns TTL=0
  let ka = spawn_keep_alive_server("ok").await;
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)));
  let ku = ka.url_for("/iso");
  assert_eq!(http.get(&ku).block_private_ips(false).allow_loopback(false).send().await.unwrap().text().await.unwrap(), "ok");
  for _ in 0..2 {
    assert_eq!(http.get(&ku).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert_eq!(ka.accepted_conns(), 2);
  assert_ssrf_blocked(&http.get(&ku).block_private_ips(true).allow_loopback(false).send().await.unwrap_err());
  let (ctx_e, http_e) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO));
  for _ in 0..2 {
    assert_eq!(http_e.get(&ku).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert_eq!(ka.accepted_conns(), 4);
  ctx_e.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();

  let lks = Arc::new(AtomicUsize::new(0));
  let lks_s = Arc::clone(&lks);
  let dc = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    lks_s.fetch_add(1, Ordering::SeqCst);
    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
  });
  assert_eq!(dc.generation(), 0);
  let (ctx_d, http_d) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(dc.clone()));
  let du = format!("http://clear.cordis.test:{}/i", ka.addr().port());
  let cb = ka.accepted_conns();
  for _ in 0..2 {
    assert_eq!(http_d.get(&du).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert_eq!(ka.accepted_conns(), cb + 1);
  dc.clear();
  assert_eq!(dc.generation(), 1);
  assert_eq!(http_d.get(&du).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
  assert_eq!((ka.accepted_conns(), lks.load(Ordering::SeqCst)), (cb + 2, 2));
  ctx_d.fiber().dispose().await.unwrap();
  assert_eq!(NtexTransportConfig::default().pin_ttl, Duration::from_millis(cordis_http::DEFAULT_DNS_CACHE_TTL_MS));
  let zdc = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, |_, _| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
  let (ctx_z, http_z) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(zdc));
  let cz = ka.accepted_conns();
  for _ in 0..2 {
    assert_eq!(http_z.get(&du).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert_eq!(ka.accepted_conns(), cz + 2);
  ctx_z.fiber().dispose().await.unwrap();
});

http_test!(ssrf_allow_loopback_schemes_redirects_and_hostnames, {
  let srv = spawn_keep_alive_server("ok").await;
  let addr = srv.addr();
  let t = single_worker_transport();
  let lb_url = Url::parse(&format!("http://127.0.0.1:{}/p", addr.port())).unwrap();
  let pin_url = Url::parse(&format!("http://lb.cordis.invalid:{}/p", addr.port())).unwrap();
  assert_eq!(fetch_text(&t, lb_url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ok");
  assert_ssrf_blocked(&t.fetch(lb_url, direct_fetch_init(None, true, false, Some(true))).await.unwrap_err());
  assert_eq!(fetch_text(&t, pin_url.clone(), direct_fetch_init(Some(vec![addr]), true, true, Some(true))).await, "ok");
  assert_ssrf_blocked(&t.fetch(pin_url.clone(), direct_fetch_init(Some(vec![addr]), true, false, Some(true))).await.unwrap_err());
  assert_ssrf_blocked(&t.fetch(Url::parse("http://[::ffff:127.0.0.1]:80/s").unwrap(), direct_fetch_init(None, true, false, Some(true))).await.unwrap_err());
  for u in ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/s", "http://[::ffff:10.0.0.1]:80/s", "http://[64:ff9b::127.0.0.1]:80/s", "http://[::127.0.0.1]:80/s", "http://[fec0::1]:80/s"]
  {
    assert_ssrf_blocked(&t.fetch(Url::parse(u).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.unwrap_err());
  }
  assert_ssrf_blocked(&t.fetch(pin_url, direct_fetch_init(Some(vec!["169.254.169.254:80".parse().unwrap()]), true, true, Some(true))).await.unwrap_err());
  // IPv4-mapped loopback live check
  let srv2 = spawn_keep_alive_server("ok").await;
  let mapped = Url::parse(&format!("http://[::ffff:127.0.0.1]:{}/p", srv2.addr().port())).unwrap();
  assert_ssrf_blocked(&t.fetch(mapped.clone(), direct_fetch_init(None, true, false, Some(true))).await.unwrap_err());
  assert_eq!(srv2.accepted_conns(), 0);
  match t.fetch(mapped, direct_fetch_init(None, true, true, Some(true))).await {
    Ok(r) => assert_eq!(r.text().await.unwrap(), "ok"),
    Err(e) => assert!(e.code() != Some(HttpErrorCode::ConfigError) && !e.message().contains(SSRF_BLOCKED_PREFIX)),
  }
  t.close();

  // file://, data:, ftp:// direct & redirects
  let (_dir, canary) = write_canary_file("canary.txt");
  let (f_url, f_up) = (format!("file://{}", canary.display()), format!("FILE://{}", canary.display()));
  let (_ctx, http) = http_default();
  for u in [f_url.as_str(), f_up.as_str(), "data:text/plain,hello", "ftp://example.com/r"] {
    assert_ssrf_blocked(&http.get(u).block_private_ips(true).send().await.unwrap_err());
  }
  let strict = http.extend(HttpConfig::new().block_private_ips(true));
  for u in [f_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
    assert_ssrf_blocked(&strict.request(u, req()).await.unwrap_err());
    assert_err_code_msg(&http.get(u).send().await.unwrap_err(), HttpErrorCode::ConfigError, "unsupported URL scheme");
  }
  let (_ctx_lb, http_lb) = http_client(HttpConfig::new().block_private_ips(true).allow_loopback(true));
  for target in [f_url.as_str(), "data:text/plain,redirected"] {
    let rsrv = spawn_redirect_server(302, target.into()).await;
    assert_err_code(&http_lb.get(rsrv.url_for("/j")).redirect(RedirectMode::Follow).send().await.unwrap_err(), HttpErrorCode::RedirectError);
  }
  for target in ["http://[::ffff:169.254.169.254]/latest/meta-data/", "http://[::ffff:10.0.0.1]/s"] {
    let rsrv = spawn_redirect_server(302, target.into()).await;
    assert_ssrf_blocked(&http_lb.get(rsrv.url_for("/j")).redirect(RedirectMode::Follow).send().await.unwrap_err());
  }

  // Redirect to IPv4-mapped loopback & private targets when allow_loopback=false
  struct RedirTr {
    loc: Mutex<String>,
    inner: NtexHttpTransport,
    hops: AtomicUsize,
  }
  impl HttpTransport for RedirTr {
    fn fetch(&self, url: Url, init: FetchInit) -> cordis_http::FetchFuture {
      if url.host_str() == Some("public.cordis.test") {
        let loc = self.loc.lock().unwrap().clone();
        return Box::pin(async move {
          let mut r = cordis_http::HttpResponse::new(302, "Found", Vec::new()).with_url(url.to_string());
          r.headers.set("location", loc);
          Ok(r)
        });
      }
      self.hops.fetch_add(1, Ordering::SeqCst);
      self.inner.fetch(url, init)
    }
    fn close(&self) {
      self.inner.close();
    }
  }
  let tr = Arc::new(RedirTr { loc: Mutex::new(String::new()), inner: single_worker_transport(), hops: AtomicUsize::new(0) });
  let (_c, h_str) = http_with_transport(HttpConfig::new().block_private_ips(true).allow_loopback(false), tr.clone());
  let mapped_lb = format!("http://[::ffff:127.0.0.1]:{}/s", srv2.addr().port());
  for (idx, target) in [mapped_lb.as_str(), "http://[::ffff:169.254.169.254]/m", "http://[::ffff:10.0.0.1]/s"].into_iter().enumerate() {
    *tr.loc.lock().unwrap() = target.into();
    assert_ssrf_blocked(&h_str.get("http://public.cordis.test/j").redirect(RedirectMode::Follow).send().await.unwrap_err());
    assert_eq!(tr.hops.load(Ordering::SeqCst), idx + 1);
  }
  tr.close();

  // Hostname blocking before DNS resolution
  let calls = Arc::new(AtomicUsize::new(0));
  let cs = Arc::clone(&calls);
  let dc = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |_, _| {
    cs.fetch_add(1, Ordering::SeqCst);
    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
  });
  for b in ["metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "foo.internal", "bar.baz.INTERNAL.", "printer.local", "PRINTER.LOCAL.", "", "."] {
    assert!(matches!(dc.resolve_and_validate(b, 80, true).await, Err(SsrfError::BlockedHostname { .. })));
  }
  assert_eq!(calls.load(Ordering::SeqCst), 0);
  for a in ["localhost", "LOCALHOST.", "sub.localhost", "a.b.LOCALHOST."] {
    assert_eq!(dc.resolve_and_validate(a, 80, true).await.unwrap(), vec!["127.0.0.1:80".parse().unwrap()]);
  }
  assert_eq!(calls.swap(0, Ordering::SeqCst), 4);
  for b in ["localhost", "sub.localhost", "metadata.google.internal", "foo.internal", "printer.local"] {
    assert!(matches!(dc.resolve_and_validate(b, 80, false).await, Err(SsrfError::BlockedHostname { .. })));
  }
  let te = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dc)).unwrap();
  for u in ["http://metadata.google.internal/m", "http://METADATA.GOOGLE.INTERNAL./", "http://foo.internal/s", "http://printer.local/s"] {
    assert_ssrf_blocked(&te.fetch(Url::parse(u).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.unwrap_err());
  }
  assert_eq!(calls.load(Ordering::SeqCst), 0);
  te.close();
});

async fn poll_until_pending<F: Future>(mut fut: std::pin::Pin<&mut F>) -> Option<F::Output> {
  let mut done = false;
  std::future::poll_fn(|cx| {
    if done {
      return std::task::Poll::Ready(None);
    }
    done = true;
    std::task::Poll::Ready(match fut.as_mut().poll(cx) {
      std::task::Poll::Ready(o) => Some(o),
      std::task::Poll::Pending => None,
    })
  })
  .await
}

async fn run_singleflight_burst(
  cache: &SsrfDnsCache, hosts: impl Fn(usize) -> &'static str, base_port: u16, callers: usize, started_rx: tokio::sync::oneshot::Receiver<()>, release_tx: std::sync::mpsc::Sender<()>, ip: Ipv4Addr,
) {
  let mut handles = Vec::with_capacity(callers);
  let (lc, lh) = (cache.clone(), hosts(0));
  handles.push(tokio::spawn(async move { lc.resolve_host_port_with_loopback(lh, base_port, false).await }));
  timed(started_rx, "leader start").await.unwrap();
  let (jtx, mut jrx) = mpsc::unbounded_channel::<bool>();
  for i in 1..callers {
    let (c, tx, h, p) = (cache.clone(), jtx.clone(), hosts(i), base_port + i as u16);
    handles.push(tokio::spawn(async move {
      let mut fut = std::pin::pin!(c.resolve_host_port_with_loopback(h, p, false));
      if let Some(res) = poll_until_pending(fut.as_mut()).await {
        let _ = tx.send(false);
        return res;
      }
      let _ = tx.send(true);
      fut.await
    }));
  }
  drop(jtx);
  for _ in 1..callers {
    assert!(timed(jrx.recv(), "follower join").await.unwrap());
  }
  release_tx.send(()).unwrap();
  for (i, h) in handles.into_iter().enumerate() {
    assert_eq!(h.await.unwrap().unwrap(), vec![SocketAddr::new(IpAddr::V4(ip), base_port + i as u16)]);
  }
}

#[tokio::test(flavor = "current_thread")]
async fn ssrf_dns_cache_singleflight_leader_cancel_and_rebinding() {
  let _tls_guard = tls_cache_read_guard().await;
  // Cold & expired singleflight coalescing
  for (ttl, calls_expected, ip, host, n) in
    [(Duration::from_secs(60), 1, Ipv4Addr::new(93, 184, 216, 34), "singleflight.cordis.test", 16), (Duration::ZERO, 2, Ipv4Addr::new(93, 184, 216, 35), "expired.cordis.test", 12)]
  {
    let calls = Arc::new(AtomicUsize::new(0));
    let (stx, srx) = tokio::sync::oneshot::channel();
    let (rtx, rrx) = std::sync::mpsc::channel();
    let (cr, sr, rr) = (Arc::clone(&calls), Mutex::new(Some(stx)), Arc::new(Mutex::new(rrx)));
    let gate_on = calls_expected - 1;
    let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl }, move |h, _| {
      assert_eq!(h, host);
      if cr.fetch_add(1, Ordering::SeqCst) == gate_on {
        if let Some(tx) = sr.lock().unwrap().take() {
          let _ = tx.send(());
        }
        let _ = rr.lock().unwrap().recv();
      }
      Ok(vec![IpAddr::V4(ip)])
    });
    if gate_on == 1 {
      assert_eq!(cache.resolve_host_port_with_loopback(host, 80, false).await.unwrap(), vec![SocketAddr::new(IpAddr::V4(ip), 80)]);
    }
    run_singleflight_burst(&cache, |i| if gate_on == 0 && i % 2 == 0 { "SingleFlight.Cordis.Test." } else { host }, 8000, n, srx, rtx, ip).await;
    assert_eq!(calls.load(Ordering::SeqCst), calls_expected);
    if gate_on == 0 {
      assert_eq!(cache.resolve_host_port_with_loopback(host, 443, false).await.unwrap(), vec![SocketAddr::new(IpAddr::V4(ip), 443)]);
      assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
  }
  // Leader cancellation
  let (stx, srx) = tokio::sync::oneshot::channel();
  let (rtx, rrx) = std::sync::mpsc::channel();
  let (sr, rr) = (Mutex::new(Some(stx)), Arc::new(Mutex::new(rrx)));
  let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    if let Some(tx) = sr.lock().unwrap().take() {
      let _ = tx.send(());
    }
    let _ = rr.lock().unwrap().recv();
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 36))])
  });
  let (c1, c2) = (cache.clone(), cache.clone());
  let leader = tokio::spawn(async move { c1.resolve_host_port_with_loopback("cancel.cordis.test", 443, false).await });
  timed(srx, "leader").await.unwrap();
  let (jtx, jrx) = tokio::sync::oneshot::channel::<bool>();
  let follower = tokio::spawn(async move {
    let mut fut = std::pin::pin!(c2.resolve_host_port_with_loopback("cancel.cordis.test", 8443, false));
    if let Some(r) = poll_until_pending(fut.as_mut()).await {
      let _ = jtx.send(false);
      return r;
    }
    let _ = jtx.send(true);
    fut.await
  });
  assert!(timed(jrx, "follower").await.unwrap());
  leader.abort();
  let _ = leader.await;
  rtx.send(()).unwrap();
  assert_eq!(follower.await.unwrap().unwrap(), vec!["93.184.216.36:8443".parse().unwrap()]);

  // Two-phase DNS rebinding unit + e2e
  let url = Url::parse("http://rebind.cordis.test:8080/r").unwrap();
  let (phase, calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (pr, cr) = (Arc::clone(&phase), Arc::clone(&calls));
  let rcache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |_, _| {
    cr.fetch_add(1, Ordering::SeqCst);
    Ok(vec![IpAddr::V4(match pr.load(Ordering::SeqCst) {
      0 => Ipv4Addr::new(93, 184, 216, 34),
      1 => Ipv4Addr::LOCALHOST,
      2 => Ipv4Addr::new(169, 254, 169, 254),
      _ => Ipv4Addr::new(10, 0, 0, 1),
    })])
  });
  assert_eq!(rcache.resolve_url(&url).await.unwrap(), vec!["93.184.216.34:8080".parse().unwrap()]);
  for (p, ip) in [(1, Ipv4Addr::LOCALHOST), (2, Ipv4Addr::new(169, 254, 169, 254)), (3, Ipv4Addr::new(10, 0, 0, 1))] {
    phase.store(p, Ordering::SeqCst);
    assert_eq!(rcache.resolve_url(&url).await.unwrap_err(), SsrfError::BlockedIp { host: "rebind.cordis.test".into(), ip: IpAddr::V4(ip) });
  }
  let srv = spawn_ok_server(b"secret").await;
  phase.store(0, Ordering::SeqCst);
  let target = format!("http://rebind.cordis.test:{}/internal", srv.port());
  assert_eq!(rcache.resolve_url(&Url::parse(&target).unwrap()).await.unwrap(), vec![format!("93.184.216.34:{}", srv.port()).parse().unwrap()]);
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(16).dns_cache(rcache));
  phase.store(1, Ordering::SeqCst);
  assert_ssrf_blocked(&http.get(&target).block_private_ips(true).send().await.unwrap_err());
  assert_eq!(srv.accepted_conns(), 0);
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn ssrf_dns_cache_concurrency_timeout_and_seeded_hashing() {
  let _tls_guard = tls_cache_read_guard().await;
  // Concurrent distinct hosts not serialized
  let bar = Arc::new(std::sync::Barrier::new(2));
  let b = Arc::clone(&bar);
  let c_par = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 32, ttl: Duration::from_secs(60) }, move |h, _| {
    b.wait();
    Ok(vec![IpAddr::V4(if h == "alpha.cordis.test" { Ipv4Addr::new(93, 184, 216, 10) } else { Ipv4Addr::new(93, 184, 216, 11) })])
  });
  let (r1, r2) =
    timed(async { tokio::join!(c_par.resolve_host_port_with_loopback("alpha.cordis.test", 443, false), c_par.resolve_host_port_with_loopback("beta.cordis.test", 443, false)) }, "distinct hosts")
      .await;
  assert_eq!((r1.unwrap(), r2.unwrap()), (vec!["93.184.216.10:443".parse().unwrap()], vec!["93.184.216.11:443".parse().unwrap()]));

  // Lookup timeout & concurrency cap
  let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
  let rel_rx = Arc::new(Mutex::new(rel_rx));
  let tc = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    let _ = rel_rx.lock().unwrap().recv();
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
  })
  .with_lookup_timeout(Duration::from_millis(40));
  assert!(
    matches!(timed(tc.resolve_host_port_with_loopback("slow.cordis.test", 443, false), "dns timeout").await, Err(SsrfError::DnsResolutionFailed { ref reason, .. }) if reason.contains("timed out"))
  );
  let _ = rel_tx.send(());

  let (stx, mut srx) = mpsc::unbounded_channel::<String>();
  let ((ra_tx, ra_rx), (rb_tx, rb_rx), calls) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>(), Arc::new(AtomicUsize::new(0)));
  let (ra, rb, cr) = (Arc::new(Mutex::new(ra_rx)), Arc::new(Mutex::new(rb_rx)), Arc::clone(&calls));
  let bc = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |h, _| {
    cr.fetch_add(1, Ordering::SeqCst);
    let _ = stx.send(h.into());
    if h == "slot1.cordis.test" {
      let _ = ra.lock().unwrap().recv();
    } else if h == "slot2.cordis.test" {
      let _ = rb.lock().unwrap().recv();
    }
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1))])
  })
  .with_max_concurrent_lookups(2)
  .with_lookup_timeout(Duration::from_millis(80));
  let (c1, c2) = (bc.clone(), bc.clone());
  let h1 = tokio::spawn(async move { c1.resolve_host_port_with_loopback("slot1.cordis.test", 443, false).await });
  let h2 = tokio::spawn(async move { c2.resolve_host_port_with_loopback("slot2.cordis.test", 443, false).await });
  for _ in 0..2 {
    timed(srx.recv(), "slot").await.unwrap();
  }
  assert!(matches!(timed(bc.resolve_host_port_with_loopback("slot3.cordis.test", 443, false), "cap").await, Err(SsrfError::DnsResolutionFailed { ref reason, .. }) if reason.contains("timed out")));
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  let _ = (ra_tx.send(()), rb_tx.send(()), h1.await, h2.await);

  // Cache clone shares underlying shards while distinct instances remain isolated
  let (c1_calls, c2_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (c1r, c2r) = (Arc::clone(&c1_calls), Arc::clone(&c2_calls));
  let s1 = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    c1r.fetch_add(1, Ordering::SeqCst);
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))])
  });
  let s2 = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    c2r.fetch_add(1, Ordering::SeqCst);
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41))])
  });
  let s1_clone = s1.clone();
  let addrs = timed(s1.resolve_host_port_with_loopback("shared.cordis.test", 443, false), "s1 resolve").await.unwrap();
  assert_eq!(addrs, vec!["93.184.216.40:443".parse().unwrap()]);
  assert_eq!((s1.len(), s1_clone.len(), s2.len(), c1_calls.load(Ordering::SeqCst), c2_calls.load(Ordering::SeqCst)), (1, 1, 0, 1, 0));
  // Resolving via clone hits the shared cache without invoking resolver again.
  let addrs_clone = timed(s1_clone.resolve_host_port_with_loopback("shared.cordis.test", 443, false), "s1_clone hit").await.unwrap();
  assert_eq!(addrs_clone, addrs);
  assert_eq!(c1_calls.load(Ordering::SeqCst), 1);
  // Distinct instance s2 resolves independently and is unaffected by s1.clear().
  let addrs_s2 = timed(s2.resolve_host_port_with_loopback("shared.cordis.test", 443, false), "s2 resolve").await.unwrap();
  assert_eq!(addrs_s2, vec!["93.184.216.41:443".parse().unwrap()]);
  assert_eq!(c2_calls.load(Ordering::SeqCst), 1);
  s1.clear();
  assert!(s1.is_empty() && s1_clone.is_empty() && s2.len() == 1);
}

#[cfg(feature = "tls")]
http_test!(https_to_http_downgrade_rejected_for_302_307_308, {
  let plain_hits = Arc::new(AtomicUsize::new(0));
  let ph = Arc::clone(&plain_hits);
  let plain = spawn_http_sync(move |_| {
    ph.fetch_add(1, Ordering::SeqCst);
    status_resp(200, b"nope".to_vec())
  })
  .await;
  let pport = plain.port();
  let tls_seen = Arc::new(Mutex::new(Vec::<(String, HashMap<String, String>)>::new()));
  let ts = Arc::clone(&tls_seen);
  let tls_srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
    let Some((rl, hdrs)) = read_sync_http_head(stream, &mut Vec::new()) else { return };
    let path = request_path(&rl).to_owned();
    let status = match path.as_str() {
      "/r307" => 307,
      "/r308" => 308,
      _ => 302,
    };
    ts.lock().unwrap().push((path, hdrs));
    let _ = (stream.write_all(&http_redirect_response(status, &format!("http://127.0.0.1:{pport}/target"), &[])), stream.flush());
  })
  .await;
  let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(test_tls_config()));
  let err = http
    .get(format!("https://127.0.0.1:{}/downgrade", tls_srv.port()))
    .redirect(RedirectMode::Follow)
    .header("authorization", "Bearer sec")
    .header("cookie", "sid=1")
    .header("x-trace", "t1")
    .send()
    .await
    .unwrap_err();
  assert_err_code_msg(&err, HttpErrorCode::RedirectError, "HTTPS to HTTP");
  let man = http.get(format!("https://127.0.0.1:{}/downgrade", tls_srv.port())).redirect(RedirectMode::Manual).send().await.unwrap();
  assert_eq!((man.status, man.headers.get("location")), (302, Some(format!("http://127.0.0.1:{pport}/target").as_str())));
  for path in ["/r307", "/r308"] {
    let hc = Arc::new(AtomicUsize::new(0));
    let hcb = Arc::clone(&hc);
    assert_err_code(
      &http
        .post(format!("https://127.0.0.1:{}{path}", tls_srv.port()))
        .body("secret")
        .redirect(RedirectMode::Follow)
        .on_redirect(Arc::new(move |_| {
          hcb.fetch_add(1, Ordering::SeqCst);
          Box::pin(async { Ok(cordis_http::RedirectAction::follow()) })
        }))
        .send()
        .await
        .unwrap_err(),
      HttpErrorCode::RedirectError,
    );
    assert_eq!(hc.load(Ordering::SeqCst), 0);
  }
  assert_eq!(plain_hits.load(Ordering::SeqCst), 0);
  {
    let reqs = tls_seen.lock().unwrap();
    assert_eq!((reqs[0].0.as_str(), reqs[0].1.get("authorization").map(String::as_str), reqs[0].1.get("cookie").map(String::as_str)), ("/downgrade", Some("Bearer sec"), Some("sid=1")));
  }
  ctx.fiber().dispose().await.unwrap();
});
http_test!(proxy_and_direct_strict_framing_floods_and_header_validation, {
  let srv = spawn_raw_route_server(
    &[
      ("/c-dup", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 10\r\n\r\nPOISONDATA"),
      ("/c-comma", b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\n12345"),
      ("/c-alpha", b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"),
      ("/c-plus", b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"),
      ("/c-same", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"),
      ("/te-cl", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
      ("/te-nf", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
      ("/te-unk", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"),
      ("/te-dup", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
      ("/bad-cp", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"),
      ("/bad-cc", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"),
      ("/no-col", b"HTTP/1.1 200 OK\r\nBadHeader\r\nContent-Length: 2\r\n\r\nok"),
      ("/obs-sp", b"HTTP/1.1 200 OK\r\nX-T: a\r\n fold\r\nContent-Length: 2\r\n\r\nok"),
      ("/obs-tb", b"HTTP/1.1 200 OK\r\nX-T: a\r\n\tfold\r\nContent-Length: 2\r\n\r\nok"),
      ("/bare-cr-st", b"HTTP/1.1 200 O\rK\r\nContent-Length: 2\r\n\r\nok"),
      ("/bare-cr-hv", b"HTTP/1.1 200 OK\r\nX-T: a\rb\r\nContent-Length: 2\r\n\r\nok"),
      ("/ok-2", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreused-ok"),
    ],
    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok",
  )
  .await;
  let (_cd, hd) = single_worker_http(HttpConfig::default());
  let base = srv.url();
  for p in ["/no-col", "/obs-sp", "/obs-tb", "/bare-cr-st", "/bare-cr-hv", "/te-cl", "/c-dup"] {
    expect_err_code(hd.get(format!("{base}{p}")).send().await, HttpErrorCode::ProtocolError);
    let c = srv.accepted_conns();
    assert_eq!(get_text(&hd, &format!("{base}/clean")).await, "clean-ok");
    assert!(srv.accepted_conns() > c);
  }

  // Request-side Content-Length, Host, TE, CRLF validation before dialing
  let no_dial = spawn_ok_server(b"no").await;
  let u = no_dial.url_for("/v");
  assert_err_code_msg(
    &hd.post(&u).append_header("Content-Length", "4").append_header("Content-Length", "4").body("test").send().await.unwrap_err(),
    HttpErrorCode::ConfigError,
    "duplicate Content-Length",
  );
  for bad in ["", "abc", "12a", "+5", "-5", " 5", "5 ", "4, 4", "99999999999999999999999999999"] {
    assert_err_code_msg(&hd.post(&u).header("Content-Length", bad).body("test").send().await.unwrap_err(), HttpErrorCode::ConfigError, "Content-Length");
  }
  for (n, v) in [
    ("X-T", "ok\r\nX: 1"),
    ("X-T", "ok\nX: 1"),
    ("X-T", "ok\rX: 1"),
    ("X-T", "b\0n"),
    ("X-T", "c\x1fb"),
    ("X-T", "b\x7fd"),
    ("X-T", "b\x0bv"),
    ("", "v"),
    ("Bad Name", "v"),
    ("Bad:Name", "v"),
    ("Bad\r\nN", "v"),
    ("Bad\0N", "v"),
    ("X/S", "v"),
    ("X(P)", "v"),
  ] {
    expect_err_code(hd.get(&u).header(n, v).send().await, HttpErrorCode::ConfigError);
  }
  for bh in ["", "evil.com/p", "evil.com?q=1", "evil.com#f", "user@evil.com", "evil.com h2", "evil.com\r\nX: 1"] {
    expect_err_code(hd.get(&u).header("Host", bh).send().await, HttpErrorCode::ConfigError);
  }
  for bte in ["", "gzip", "identity", "chunked, chunked", "gzip, chunked", "chunked, deflate"] {
    expect_err_code(hd.post(&u).header("Transfer-Encoding", bte).body("abc").send().await, HttpErrorCode::ConfigError);
  }
  expect_err_code(hd.post(&u).header("Transfer-Encoding", "chunked").append_header("Transfer-Encoding", "chunked").body("abc").send().await, HttpErrorCode::ConfigError);
  assert_err_code_msg(
    &hd.post(&u).header("Transfer-Encoding", "chunked").header("Content-Length", "3").body("abc").send().await.unwrap_err(),
    HttpErrorCode::ConfigError,
    "conflicting Transfer-Encoding and Content-Length",
  );
  assert_eq!(no_dial.accepted_conns(), 0);
});
http_test!(https_only_enforces_scheme_before_connecting_and_supports_overrides, {
  use cordis_http::{HttpResponse, RequestConfig};
  assert!(!HttpConfig::default().effective_https_only());
  assert!(HttpConfig::new().https_only(true).effective_https_only());
  assert!(!HttpConfig::new().https_only(true).merge(&HttpConfig::new().https_only(false)).effective_https_only());
  assert!(HttpConfig::new().https_only(false).merge(&HttpConfig::new().https_only(true)).effective_https_only());
  assert!(RequestConfig::new().config.https_only.is_none());
  assert_eq!(RequestConfig::new().https_only(true).try_clone().unwrap().config.https_only, Some(true));

  struct CountingTransport(Arc<AtomicUsize>);
  impl HttpTransport for CountingTransport {
    fn fetch(&self, url: Url, _: FetchInit) -> cordis_http::FetchFuture {
      self.0.fetch_add(1, Ordering::SeqCst);
      Box::pin(async move {
        if url.path() == "/downgrade" {
          let mut r = HttpResponse::empty(302, "Found");
          r.headers.set("location", "http://downgraded.example/plain");
          return Ok(r);
        }
        Ok(HttpResponse::new(200, "OK", format!("ok:{}", url.scheme())).with_url(url.to_string()))
      })
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let (ctx, strict) = http_with_transport(HttpConfig::new().https_only(true), Arc::new(CountingTransport(Arc::clone(&calls))));
  assert_err_code_msg(&strict.get("http://plain.example/a").send().await.unwrap_err(), HttpErrorCode::PolicyDenied, "https_only");
  assert_eq!(calls.load(Ordering::SeqCst), 0, "must reject http:// before calling transport");
  assert_eq!(get_text(&strict, "https://secure.example/a").await, "ok:https");
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  // HTTPS -> HTTP redirect downgrade remains blocked
  assert_err_code(&strict.get("https://secure.example/downgrade").send().await.unwrap_err(), HttpErrorCode::RedirectError);
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  // Per-request override disabling https_only works via builder and RequestConfig field
  assert_eq!(strict.get("http://plain.example/override").https_only(false).send().await.unwrap().text().await.unwrap(), "ok:http");
  assert_eq!(req_text(&strict, "http://plain.example/field", RequestConfig::default().https_only(false)).await, "ok:http");
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  // Relative URL against http:// base_url is also rejected before connecting
  let with_http_base = strict.extend(HttpConfig::new().base_url("http://base.example"));
  assert_err_code_msg(&with_http_base.get("/rel").send().await.unwrap_err(), HttpErrorCode::PolicyDenied, "https_only");
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  ctx.fiber().dispose().await.unwrap();

  // Default client allows http://, per-request https_only(true) rejects before connecting
  let calls2 = Arc::new(AtomicUsize::new(0));
  let (ctx2, permissive) = http_with_transport(HttpConfig::default(), Arc::new(CountingTransport(Arc::clone(&calls2))));
  assert_eq!(get_text(&permissive, "http://plain.example/default").await, "ok:http");
  assert_eq!(calls2.load(Ordering::SeqCst), 1);
  assert_err_code_msg(&permissive.get("http://plain.example/req-strict").https_only(true).send().await.unwrap_err(), HttpErrorCode::PolicyDenied, "https_only");
  assert_err_code_msg(&permissive.request("http://plain.example/req-field", RequestConfig::default().https_only(true)).await.unwrap_err(), HttpErrorCode::PolicyDenied, "https_only");
  assert_eq!(calls2.load(Ordering::SeqCst), 1);
  assert_eq!(permissive.get("https://secure.example/req-strict").https_only(true).send().await.unwrap().text().await.unwrap(), "ok:https");
  assert_eq!(calls2.load(Ordering::SeqCst), 2);
  ctx2.fiber().dispose().await.unwrap();

  // Real TCP listener verifies zero connections accepted when https_only rejects http://
  let plain_srv = spawn_keep_alive_server("should-never-connect").await;
  let (ctx3, net_strict) = single_worker_http(HttpConfig::new().https_only(true));
  assert_err_code_msg(&net_strict.get(format!("http://127.0.0.1:{}/probe", plain_srv.addr().port())).send().await.unwrap_err(), HttpErrorCode::PolicyDenied, "https_only");
  assert_eq!(plain_srv.accepted_conns(), 0);
  ctx3.fiber().dispose().await.unwrap();

  #[cfg(feature = "tls")]
  {
    let _g = tls_cache_read_guard().await;
    let tls_srv = spawn_tls_keep_alive_server("tls-https-only-ok").await;
    let (ctx4, tls_http) = single_worker_http(HttpConfig::new().https_only(true).tls(test_tls_config()));
    assert_eq!(get_text(&tls_http, &format!("https://localhost:{}/ok", tls_srv.addr().port())).await, "tls-https-only-ok");
    ctx4.fiber().dispose().await.unwrap();
  }
});
http_test!(h1_framing_trims_only_ascii_ows_and_rejects_unicode_and_ctl_whitespace, {
  const BAD_WS: &[&[u8]] = &[
    &[0xC2, 0xA0],       // UTF-8 U+00A0 NBSP
    &[0xE2, 0x80, 0x80], // UTF-8 U+2000 EN QUAD
    &[0xE3, 0x80, 0x80], // UTF-8 U+3000 IDEOGRAPHIC SPACE
    &[0x0B],             // ASCII VT
    &[0x0C],             // ASCII FF
  ];

  let (ctx, http) = single_worker_http(HttpConfig::default());

  // 1. Direct HTTP/1.1 responses: Content-Length & Transfer-Encoding with Unicode or VT/FF padding must be rejected.
  for ws in BAD_WS {
    for leading in [true, false] {
      let mut cl_raw = b"HTTP/1.1 200 OK\r\nContent-Length: ".to_vec();
      if leading {
        cl_raw.extend_from_slice(ws);
        cl_raw.extend_from_slice(b"5");
      } else {
        cl_raw.extend_from_slice(b"5");
        cl_raw.extend_from_slice(ws);
      }
      cl_raw.extend_from_slice(b"\r\nConnection: close\r\n\r\nhello");
      let srv = spawn_raw_once_server(cl_raw).await;
      let cl_err = timed(http.get(srv.url_for("/cl")).send(), "bad cl framing").await.unwrap_err();
      assert_err_code(&cl_err, HttpErrorCode::ProtocolError);

      let mut te_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".to_vec();
      if leading {
        te_raw.extend_from_slice(ws);
        te_raw.extend_from_slice(b"chunked");
      } else {
        te_raw.extend_from_slice(b"chunked");
        te_raw.extend_from_slice(ws);
      }
      te_raw.extend_from_slice(b"\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Tr: smuggled\r\n\r\n");
      let srv = spawn_raw_once_server(te_raw).await;
      let te_err = timed(http.get(srv.url_for("/te")).send(), "bad te framing").await.unwrap_err();
      assert_err_code(&te_err, HttpErrorCode::ProtocolError);
    }
  }

  // 2. Valid ASCII SP/HTAB OWS padding on Content-Length and Transfer-Encoding: chunked still succeeds.
  let cl_ok = spawn_raw_once_server(b"HTTP/1.1 200 OK\r\nContent-Length: \t 5 \t\r\nConnection: close\r\n\r\nhello".to_vec()).await;
  assert_eq!(timed(get_text(&http, &cl_ok.url_for("/cl-ok")), "valid cl ows").await, "hello");

  let te_ok = spawn_raw_once_server(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \t chunked \t\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Tr: ok\r\n\r\n".to_vec()).await;
  let resp = timed(http.get(te_ok.url_for("/te-ok")).send(), "valid te ows").await.unwrap();
  let tr_fut = resp.take_trailers_receiver().expect("chunked response with valid OWS should expose trailers receiver");
  assert_eq!(resp.text().await.unwrap(), "hello");
  let tr = tr_fut.await.unwrap().expect("expected chunked trailers");
  assert_eq!(tr.get("x-tr"), Some("ok"));

  ctx.fiber().dispose().await.unwrap();
});

struct MapAsyncDnsResolver {
  map: HashMap<String, Vec<SocketAddr>>,
  calls: Arc<AtomicUsize>,
}

impl MapAsyncDnsResolver {
  fn new(entries: impl IntoIterator<Item = (&'static str, Vec<SocketAddr>)>) -> (Arc<Self>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let map = entries.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
    (Arc::new(Self { map, calls: Arc::clone(&calls) }), calls)
  }
}

impl cordis_http::DnsResolver for MapAsyncDnsResolver {
  fn resolve(&self, host: &str, _port: u16) -> cordis_http::DnsResolveFuture {
    self.calls.fetch_add(1, Ordering::SeqCst);
    let key = host.to_ascii_lowercase();
    let res = self.map.get(&key).cloned().ok_or_else(|| HttpError::with_code(HttpErrorCode::DnsError, "DNS", host, format!("unknown test host {host}"), None));
    Box::pin(async move { res })
  }
}

http_test!(async_dns_resolver_http_https_port0_and_static_override_precedence, {
  let srv_a = RouteServer::new().fallback(|_| RouteAction::ok_close(b"backend-a")).spawn().await;
  let srv_b = RouteServer::new().fallback(|_| RouteAction::ok_close(b"backend-b")).spawn().await;

  let (resolver, calls) = MapAsyncDnsResolver::new([
    ("direct-port0.cordis.test", vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]),
    ("direct-custom.cordis.test", vec![srv_a.addr()]),
    ("localhost", vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]),
    ("overridden.cordis.test", vec![srv_a.addr()]),
  ]);

  let (ctx, http) = single_worker_http(HttpConfig::new().dns_resolver(resolver.clone()).resolve("overridden.cordis.test", srv_b.addr()));

  // 1. Direct HTTP with port 0 substitution
  assert_eq!(timed(get_text(&http, &format!("http://direct-port0.cordis.test:{}/p0", srv_a.port())), "direct port0").await, "backend-a");

  // 2. Direct HTTP with custom non-zero port returned by resolver (URL uses default port 80)
  assert_eq!(timed(get_text(&http, "http://direct-custom.cordis.test/custom"), "direct custom port").await, "backend-a");

  // 3. Static resolve_overrides takes precedence over custom async DnsResolver
  let calls_before_override = calls.load(Ordering::SeqCst);
  assert_eq!(timed(get_text(&http, "http://overridden.cordis.test/ov"), "static override").await, "backend-b");
  assert_eq!(calls.load(Ordering::SeqCst), calls_before_override, "static resolve_overrides must bypass async DnsResolver");

  // 4. Explicit pinned_addrs takes precedence over custom async DnsResolver
  let calls_before_pin = calls.load(Ordering::SeqCst);
  assert_eq!(timed(req_text(&http, "http://unmapped.cordis.test/pin", req().pinned_addrs(vec![srv_b.addr()])), "pinned_addrs precedence").await, "backend-b");
  assert_eq!(calls.load(Ordering::SeqCst), calls_before_pin, "pinned_addrs must bypass async DnsResolver");

  // 5. Direct HTTPS via custom async DnsResolver
  #[cfg(feature = "tls")]
  {
    let tls_srv = spawn_tls_keep_alive_server("tls-async-dns").await;
    let http_tls = http.extend(HttpConfig::new().tls(test_tls_config()));
    assert_eq!(timed(get_text(&http_tls, &format!("https://localhost:{}/direct-tls", tls_srv.port())), "direct https via async dns").await, "tls-async-dns");
  }

  ctx.fiber().dispose().await.unwrap();
});

http_test!(async_dns_resolver_transport_default_override_cache_and_pool_isolation, {
  let srv_default = RouteServer::new().fallback(|_| RouteAction::ok(b"from-transport-default")).spawn().await;
  let srv_custom = RouteServer::new().fallback(|_| RouteAction::ok(b"from-client-custom")).spawn().await;

  let (default_res, default_calls) = MapAsyncDnsResolver::new([("shared-svc.cordis.test", vec![srv_default.addr()])]);
  let (custom_res, custom_calls) = MapAsyncDnsResolver::new([("shared-svc.cordis.test", vec![srv_custom.addr()])]);

  let tcfg = NtexTransportConfig::new().workers(1).dns_resolver(default_res);
  let (ctx, root_http) = http_with_ntex(HttpConfig::new(), tcfg);

  // 1. Transport default resolver handles requests when HttpConfig sets no resolver.
  assert_eq!(timed(get_text(&root_http, "http://shared-svc.cordis.test/1"), "default transport dns 1").await, "from-transport-default");
  assert_eq!(timed(get_text(&root_http, "http://shared-svc.cordis.test/2"), "default transport dns 2").await, "from-transport-default");
  assert_eq!(default_calls.load(Ordering::SeqCst), 1, "second request should hit transport DNS cache");
  assert_eq!(srv_default.accepted_conns(), 1, "default client should reuse keep-alive connection");

  // 2. Scoped client with custom HttpConfig::dns_resolver overrides transport default and isolates cache + pool.
  let custom_http = root_http.extend(HttpConfig::new().dns_resolver(custom_res.clone()));
  assert_eq!(timed(get_text(&custom_http, "http://shared-svc.cordis.test/1"), "custom client dns 1").await, "from-client-custom");
  assert_eq!(timed(get_text(&custom_http, "http://shared-svc.cordis.test/2"), "custom client dns 2").await, "from-client-custom");
  assert_eq!(custom_calls.load(Ordering::SeqCst), 1, "second custom client request should hit custom DNS cache");
  assert_eq!(srv_custom.accepted_conns(), 1, "custom client should reuse its own isolated keep-alive connection");

  // 3. Default client still resolves to srv_default (custom resolver never leaked into default cache or pool).
  assert_eq!(timed(get_text(&root_http, "http://shared-svc.cordis.test/3"), "default unaffected").await, "from-transport-default");
  assert_eq!(default_calls.load(Ordering::SeqCst), 1, "default cache entry remained intact");
  assert_eq!(srv_default.accepted_conns(), 1, "default connection pool remained isolated");

  // 4. Per-request RequestBuilder::dns_resolver override also uses the custom resolver cache.
  assert_eq!(timed(root_http.get("http://shared-svc.cordis.test/per-req").dns_resolver(custom_res).send(), "per-req custom dns").await.unwrap().text().await.unwrap(), "from-client-custom");
  assert_eq!(custom_calls.load(Ordering::SeqCst), 1, "per-request override with same Arc<dyn DnsResolver> reuses custom cache");

  ctx.fiber().dispose().await.unwrap();
});

http_test!(async_dns_resolver_singleflight_coalescing_cache_hits_and_ssrf_enforcement, {
  struct GatedAsyncResolver {
    target: SocketAddr,
    calls: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
  }
  impl cordis_http::DnsResolver for GatedAsyncResolver {
    fn resolve(&self, _host: &str, _port: u16) -> cordis_http::DnsResolveFuture {
      let (target, calls, started, release) = (self.target, Arc::clone(&self.calls), Arc::clone(&self.started), Arc::clone(&self.release));
      Box::pin(async move {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
          started.notify_one();
          release.notified().await;
        }
        Ok(vec![target])
      })
    }
  }

  let srv = RouteServer::new().fallback(|_| RouteAction::ok(b"coalesced-ok")).spawn().await;
  let (calls, started, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
  let gated = Arc::new(GatedAsyncResolver { target: srv.addr(), calls: Arc::clone(&calls), started: Arc::clone(&started), release: Arc::clone(&release) });

  // 1. Direct SsrfDnsCache::resolve_host_port singleflight coalescing + O(1) cache hit
  let cache = SsrfDnsCache::with_config_and_async_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, gated.clone());
  let mut handles = Vec::new();
  let c0 = cache.clone();
  handles.push(tokio::spawn(async move { c0.resolve_host_port("coalesce.cordis.test", 80).await }));
  timed(started.notified(), "async leader start").await;
  let (jtx, mut jrx) = mpsc::unbounded_channel::<bool>();
  for _ in 0..7 {
    let (ci, tx) = (cache.clone(), jtx.clone());
    handles.push(tokio::spawn(async move {
      let mut fut = std::pin::pin!(ci.resolve_host_port("coalesce.cordis.test", 80));
      if let Some(res) = poll_until_pending(fut.as_mut()).await {
        let _ = tx.send(false);
        return res;
      }
      let _ = tx.send(true);
      fut.await
    }));
  }
  drop(jtx);
  for _ in 0..7 {
    assert!(timed(jrx.recv(), "async follower join").await.unwrap());
  }
  release.notify_waiters();
  for h in handles {
    assert_eq!(h.await.unwrap().unwrap(), vec![srv.addr()]);
  }
  assert_eq!(calls.load(Ordering::SeqCst), 1, "concurrent misses must coalesce into one async DnsResolver call");
  // Subsequent lookup hits O(1) cache without invoking resolver again.
  assert_eq!(cache.resolve_host_port("coalesce.cordis.test", 80).await.unwrap(), vec![srv.addr()]);
  assert_eq!(calls.load(Ordering::SeqCst), 1, "subsequent lookup within TTL must hit cache");

  // 2. SSRF enforcement with custom async DnsResolver on HttpConfig
  let (ssrf_res, ssrf_calls) = MapAsyncDnsResolver::new([("private.cordis.test", vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)), 80)]), ("loopback-svc.cordis.test", vec![srv.addr()])]);
  let (ctx, http) = single_worker_http(HttpConfig::new().block_private_ips(true).dns_resolver(ssrf_res));

  // Private IP and loopback (with allow_loopback=false) are blocked with PolicyDenied.
  let err_priv = timed(http.get("http://private.cordis.test/x").send(), "ssrf private blocked").await.unwrap_err();
  assert_ssrf_blocked(&err_priv);
  let err_lb = timed(http.get("http://loopback-svc.cordis.test/x").send(), "ssrf loopback blocked").await.unwrap_err();
  assert_ssrf_blocked(&err_lb);
  assert_eq!(ssrf_calls.load(Ordering::SeqCst), 2);

  // Blocked IPs were not cached: a second call to private.cordis.test invokes the resolver again and still blocks.
  let err_priv2 = timed(http.get("http://private.cordis.test/y").send(), "ssrf private not cached").await.unwrap_err();
  assert_ssrf_blocked(&err_priv2);
  assert_eq!(ssrf_calls.load(Ordering::SeqCst), 3);

  // With allow_loopback(true), loopback resolved by the custom async DnsResolver succeeds.
  let http_lb = http.extend(HttpConfig::new().allow_loopback(true));
  assert_eq!(timed(get_text(&http_lb, "http://loopback-svc.cordis.test/ok"), "ssrf allow_loopback").await, "coalesced-ok");

  ctx.fiber().dispose().await.unwrap();
});
