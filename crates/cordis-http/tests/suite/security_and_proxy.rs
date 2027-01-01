use std::collections::{HashMap, HashSet};
#[cfg(feature = "tls")]
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
use cordis_http::{
  DnsCacheConfig, FetchInit, HttpConfig, HttpError, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RedirectMode, RequestBody, SSRF_BLOCKED_PREFIX, SsrfDnsCache,
  SsrfError, validate_http_config,
};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

fn assert_no_proxy(cfg: &ProxyConfig, bypassed: &[&str], proxied: &[&str]) {
  for u in bypassed {
    assert!(cfg.resolve_for(&Url::parse(u).unwrap()).unwrap().is_none(), "expected bypass: {u}");
  }
  for u in proxied {
    assert!(cfg.resolve_for(&Url::parse(u).unwrap()).unwrap().is_some(), "expected proxy: {u}");
  }
}

#[test]
fn proxy_config_validation_env_no_proxy_and_host_normalization() {
  use cordis_http::{HostPatternSet, IpRange, ResolvedProxy, is_blocked_hostname, normalize_hostname, split_host_port};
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

  // ProxyConfig validation, env, scheme precedence, redaction, auth_digest
  assert_eq!(validate_http_config(&HttpConfig::default().proxy(ProxyConfig::http("not a url"))).unwrap_err().path, "proxy.http_proxy");
  let e_scheme = validate_http_config(&HttpConfig::default().proxy(ProxyConfig::https("ftp://user:supersecret@127.0.0.1:21"))).unwrap_err();
  assert!(e_scheme.path == "proxy.https_proxy" && !e_scheme.message.contains("supersecret"));
  assert_eq!(validate_http_config(&HttpConfig::default().proxy(ProxyConfig::all("ftp://127.0.0.1:21"))).unwrap_err().path, "proxy.all_proxy");
  assert!(validate_http_config(&HttpConfig::default().proxy(ProxyConfig::http("http://user:pass@127.0.0.1:8080").with_https_proxy("http://127.0.0.1:8443"))).is_ok());

  let _ = ProxyConfig::from_env();
  let env_map = HashMap::from([
    ("http_proxy", "http://alice:top-secret-pw@proxy-http.local:8080"),
    ("HTTPS_PROXY", "http://bob:https-secret@proxy-https.local:8443"),
    ("ALL_PROXY", "http://all-user:all-secret@proxy-all.local:9000"),
    ("NO_PROXY", " internal.local , 10.0.0.0/8 "),
    ("no_proxy", "ignored.local"),
  ]);
  let cfg = ProxyConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()));
  assert_eq!(cfg.no_proxy.as_deref(), Some("internal.local , 10.0.0.0/8"));
  let dbg = format!("{cfg:?}");
  assert!(!dbg.contains("top-secret-pw") && !dbg.contains("https-secret") && !dbg.contains("all-secret") && dbg.contains("internal.local"));
  let p_https = cfg.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert!((p_https.host(), p_https.port()) == ("proxy-https.local", 8443) && !format!("{p_https:?}").contains("https-secret"));
  let p_http = cfg.resolve_for(&Url::parse("http://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!((p_http.host(), p_http.port()), ("proxy-http.local", 8080));
  let p_fb = ProxyConfig::all("http://proxy-all.local:9000").resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
  assert_eq!((p_fb.host(), p_fb.port()), ("proxy-all.local", 9000));
  assert_eq!(ProxyConfig::from_env_with(|k| (k == "no_proxy").then(|| "localhost, .corp.example".into())).no_proxy.as_deref(), Some("localhost, .corp.example"));
  #[cfg(feature = "json")]
  {
    let leg: ProxyConfig = serde_json::from_str(r#"{"http_proxy":"http://proxy.local:8080","https_proxy":null,"all_proxy":null}"#).unwrap();
    assert_eq!((leg.no_proxy.as_deref(), leg.http_proxy.as_deref()), (None, Some("http://proxy.local:8080")));
  }

  let https_def = ResolvedProxy::from_url("https://proxy.example").unwrap();
  let https_auth = ResolvedProxy::from_url("https://alice:secret@proxy.example:8443").unwrap();
  let https_auth2 = ResolvedProxy::from_url("https://alice:secret@proxy.example:8443").unwrap();
  let https_bob = ResolvedProxy::from_url("https://bob:secret@proxy.example:8443").unwrap();
  let http_def = ResolvedProxy::from_url("http://proxy.example").unwrap();
  assert_eq!((https_def.is_https(), https_def.host(), https_def.port()), (true, "proxy.example", 443));
  assert_eq!((https_auth.is_https(), https_auth.host(), https_auth.port(), https_auth.authorization().is_some()), (true, "proxy.example", 8443, true));
  assert!(!https_auth.sanitized_url().contains("secret") && !format!("{https_auth:?}").contains("secret"));
  assert!((http_def.is_https(), http_def.port()) == (false, 80) && http_def.auth_digest().is_none());
  let d1 = https_auth.auth_digest().unwrap();
  assert!(https_auth.auth_digest() == Some(d1) && https_auth2.auth_digest() == Some(d1) && https_bob.auth_digest() != Some(d1));
  let socks_def = ResolvedProxy::from_url("socks5://proxy.example:1080").unwrap();
  assert_eq!((socks_def.scheme(), socks_def.host(), socks_def.port()), (cordis_http::ProxyScheme::Socks5, "proxy.example", 1080));
  assert_err_code(&ResolvedProxy::from_url("ftp://proxy.example:21").unwrap_err(), HttpErrorCode::ConfigError);

  // no_proxy rules, wildcards, IPv4-mapped IPv6, CIDR parity, port merging, large ruleset
  let base = ProxyConfig::all("http://proxy.local:8080");
  assert_no_proxy(&base.clone().with_no_proxy("*"), &["http://anything.example/", "https://1.2.3.4:8443/"], &[]);
  assert_no_proxy(
    &base.clone().with_no_proxy(" , example.com , .corp.test , api.port.test:8443 , exact.local:80 , "),
    &["http://example.com/", "https://API.EXAMPLE.COM/v1", "http://a.b.corp.test/", "http://corp.test/", "https://api.port.test:8443/", "https://sub.api.port.test:8443/", "http://exact.local/"],
    &["http://badexample.com/", "http://notcorp.test/", "https://api.port.test:443/", "http://exact.local:8080/"],
  );
  let net = base.clone().with_no_proxy("127.0.0.1, 192.168.1.5:9000, 10.0.0.0/8, ::1, [2001:db8::1]:8443, fe80::/10");
  assert_no_proxy(
    &net,
    &["http://127.0.0.1:1234/", "http://192.168.1.5:9000/", "http://10.25.30.40/", "http://[::1]:8080/", "https://[2001:db8::1]:8443/", "http://[fe80::1234]/"],
    &["http://192.168.1.5:9001/", "http://11.0.0.1/", "https://[2001:db8::1]:443/", "http://[2001:4860:4860::8888]/"],
  );
  assert!(validate_http_config(&HttpConfig::default().proxy(net)).is_ok() && validate_http_config(&HttpConfig::default().proxy(base.clone().with_no_proxy(" , , "))).is_ok());
  assert_no_proxy(&base.clone().with_no_proxy("0.0.0.0/0"), &["http://93.184.216.34/", "http://[::ffff:93.184.216.34]/"], &["http://[::1]/"]);
  assert_no_proxy(&base.clone().with_no_proxy("::/0"), &["http://[::1]/", "http://[::ffff:10.0.0.1]/"], &["http://10.0.0.1/"]);
  assert_no_proxy(
    &base.clone().with_no_proxy("127.0.0.1, 10.0.0.0/8, 192.168.1.5:9000"),
    &["http://[::ffff:127.0.0.1]:8080/", "http://[::ffff:10.1.2.3]/", "http://[::ffff:192.168.1.5]:9000/"],
    &["http://[::ffff:11.0.0.1]/", "http://[::ffff:192.168.1.5]:9001/"],
  );
  assert_no_proxy(
    &base.clone().with_no_proxy("::ffff:10.0.0.0/104, [::ffff:192.168.1.5]:9000"),
    &["http://10.42.0.1/", "http://[::ffff:10.42.0.1]/", "http://192.168.1.5:9000/"],
    &["http://11.0.0.1/", "http://192.168.1.5:9001/"],
  );
  assert_no_proxy(
    &base.clone().with_no_proxy("10.0.0.1/32, 2001:db8::1/128"),
    &["http://10.0.0.1/", "http://[::ffff:10.0.0.1]/", "http://[2001:db8::1]/"],
    &["http://10.0.0.2/", "http://[2001:db8::2]/"],
  );
  for cidr in ["0.0.0.0/0", "::/0", "10.0.0.1/8", "::ffff:10.0.0.1/104", "::ffff:10.0.0.1/96", "::ffff:10.0.0.0/80", "::ffff:10.0.0.0/8", "::/8", "2001:db8::1/32", "::ffff:127.0.0.1/128"] {
    let (range, c) = (IpRange::parse(cidr).unwrap(), base.clone().with_no_proxy(cidr));
    for ip_s in ["10.0.0.1", "11.0.0.1", "127.0.0.1", "::ffff:10.0.0.1", "::ffff:11.0.0.1", "::ffff:127.0.0.1", "::1", "00ff::1", "0100::1", "2001:db8::42"] {
      let addr: IpAddr = ip_s.parse().unwrap();
      let u = Url::parse(&if addr.is_ipv6() { format!("http://[{ip_s}]/") } else { format!("http://{ip_s}/") }).unwrap();
      assert_eq!(range.contains(addr), c.resolve_for(&u).unwrap().is_none());
    }
  }
  assert_no_proxy(
    &base.clone().with_no_proxy("*.example.com, *.port.test:8443, *.trailing.org."),
    &["http://sub.example.com/", "https://a.b.example.com/v1", "http://EXAMPLE.COM/", "https://api.port.test:8443/", "https://deep.api.port.test:8443/", "http://app.trailing.org/"],
    &["http://badexample.com/", "http://example.org/", "http://not-example.com/", "https://api.port.test:443/", "https://badport.test:8443/", "http://nottrailing.org/"],
  );
  let probe = Url::parse("http://internal.example.com/").unwrap();
  for bad in [
    "10.0.0.0/33", "::1/129", "10.0.0.0/abc", "notanip/24", "example.com:0", "example.com:99999", "example.com:abc", "[::1", "[::1]:0", ":8080", ".", "a*b.example.com", "*.", "*..",
    "*.*.example.com", "foo*.example.com", "*:8080", "valid.example.com, a*b.example.com", "*, a*b.example.com",
  ] {
    let c = base.clone().with_no_proxy(bad);
    assert_err_code(&c.resolve_for(&probe).unwrap_err(), HttpErrorCode::ConfigError);
    assert_eq!(validate_http_config(&HttpConfig::default().proxy(c)).unwrap_err().path, "proxy.no_proxy");
  }
  assert_no_proxy(
    &base.clone().with_no_proxy("svc.internal:8080, svc.internal:8443, svc.internal:8080, 10.1.2.3:8080, 10.1.2.3:9090, widen-a.test:8080, widen-a.test, widen-b.test, widen-b.test:8080"),
    &["http://svc.internal:8080/", "https://api.svc.internal:8443/", "http://10.1.2.3:8080/", "http://[::ffff:10.1.2.3]:9090/", "http://widen-a.test:9999/", "http://sub.widen-b.test:9999/"],
    &["http://svc.internal/", "http://svc.internal:9000/", "http://10.1.2.3/", "http://10.1.2.3:7070/"],
  );
  let mut entries: Vec<String> = (0..512).map(|i| format!(".svc-{i}.corp.internal")).collect();
  entries.extend(["198.51.100.42:8443".into(), "192.0.2.0/24".into()]);
  let large = base.with_no_proxy(entries.join(", "));
  for _ in 0..3 {
    assert_no_proxy(
      &large,
      &["https://api.v2.svc-0.corp.internal/health", "http://SVC-511.CORP.INTERNAL./", "https://198.51.100.42:8443/", "http://192.0.2.99/"],
      &["https://svc-512.corp.internal/", "https://badsvc-0.corp.internal/", "https://198.51.100.42:443/", "http://198.51.100.43/"],
    );
  }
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

  // Pinned HTTPS CONNECT proxy isolation (both block_private_ips=false and true)
  for block_priv in [false, true] {
    let (proxy, seen) = spawn_connect_proxy(None).await;
    let mut cfg = HttpConfig::new().tls(tls.clone()).proxy(ProxyConfig::https(proxy.url())).keep_alive(true);
    if block_priv {
      cfg = cfg.block_private_ips(true).allow_loopback(true);
    }
    let (ctx, http) = single_worker_http(cfg);
    for (addr, exp) in [(srv_a.addr(), "tls-a"), (srv_b.addr(), "tls-b"), (srv_a.addr(), "tls-a"), (srv_b.addr(), "tls-b")] {
      assert_eq!(http.get(url_lh.as_str()).pinned_addrs(vec![addr]).send().await.unwrap().text().await.unwrap(), exp);
    }
    assert_eq!(*seen.lock().unwrap(), vec![format!("CONNECT {} HTTP/1.1", srv_a.addr()), format!("CONNECT {} HTTP/1.1", srv_b.addr())]);
    ctx.fiber().dispose().await.unwrap();
  }
});

http_test!(pinned_forward_proxy_colocated_concurrent_and_upgrade_pool_isolation, {
  // Pinned forward HTTP proxy isolation
  let proxy = spawn_forward_proxy(true).await;
  let (srv_a, srv_b) = (spawn_keep_alive_server("proxy-a").await, spawn_keep_alive_server("proxy-b").await);
  let (ctx, http) = http_with_ntex(HttpConfig::default().proxy(ProxyConfig::http(proxy.server.url())), NtexTransportConfig::new().workers(1));
  for (addr, exp) in [(srv_a.addr(), "proxy-a"), (srv_b.addr(), "proxy-b"), (srv_a.addr(), "proxy-a"), (srv_b.addr(), "proxy-b")] {
    assert_eq!(http.get("http://same-proxy-host.cordis.invalid/probe").pinned_addrs(vec![addr]).send().await.unwrap().text().await.unwrap(), exp);
  }
  assert_eq!((srv_a.total_reqs.load(Ordering::SeqCst), srv_b.total_reqs.load(Ordering::SeqCst), proxy.server.accepted_conns()), (2, 2, 2));
  assert_eq!(
    *proxy.req_lines.lock().unwrap(),
    vec![
      format!("GET http://{}/probe HTTP/1.1", srv_a.addr()),
      format!("GET http://{}/probe HTTP/1.1", srv_b.addr()),
      format!("GET http://{}/probe HTTP/1.1", srv_a.addr()),
      format!("GET http://{}/probe HTTP/1.1", srv_b.addr())
    ]
  );
  ctx.fiber().dispose().await.unwrap();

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

  // 3. 128 SSRF proxied hosts beyond pool_limit=4
  let total = Arc::new(AtomicUsize::new(0));
  let ts = Arc::clone(&total);
  let psrv = spawn_raw_loop_server(move |rl, _, _| {
    ts.fetch_add(1, Ordering::SeqCst);
    assert!(rl.contains("http://93.184.216.34/"));
    Some((http_ok_plain(b"ok"), true))
  })
  .await;
  let pdns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |h, _| if h.ends_with(".proxy-128.test") { Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]) } else { Err(h.into()) });
  let (ctx, http) = http_with_ntex(HttpConfig::new().block_private_ips(true).allow_loopback(true).keep_alive(true).proxy(ProxyConfig::http(psrv.url())), NtexTransportConfig::new().workers(1).pool_limit(4).dns_cache(pdns));
  let purls: Vec<String> = (0..128).map(|i| format!("http://host-{i}.proxy-128.test/ping")).collect();
  for _ in 0..2 {
    for u in &purls {
      assert_eq!(get_text(&http, u).await, "ok");
    }
  }
  assert_eq!((total.load(Ordering::SeqCst), psrv.accepted_conns()), (256, 128));
  ctx.fiber().dispose().await.unwrap();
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

http_test!(forward_proxy_auth_redirect_ipv6_ssrf_and_no_proxy, {
  // Extend validation + is_empty
  let (_ctx, base) = http_default();
  let broken = base.extend(HttpConfig::new().base_url("ftp://invalid.example"));
  assert_err_code_msg(&broken.request("/p", req()).await.unwrap_err(), HttpErrorCode::ConfigError, "base_url");
  let ok_srv = spawn_ok_server(b"ok").await;
  assert_eq!(req_text(&broken, "/ok", req().base_url(ok_srv.url())).await, "ok");
  assert!(HttpConfig::default().is_empty() && !HttpConfig::new().timeout(100).is_empty());

  // Forward HTTP proxy auth + GET/POST + redirect strips proxy-authorization + SSRF
  let origin_hits = Arc::new(AtomicUsize::new(0));
  let oh = Arc::clone(&origin_hits);
  let origin = RouteServer::new()
    .fallback(move |r| {
      oh.fetch_add(1, Ordering::SeqCst);
      RouteAction::raw(http_chunked_response(&[format!("origin:{}:{}", r.req_line, String::from_utf8_lossy(&r.body)).as_bytes()]), false)
    })
    .spawn()
    .await;
  let proxy = spawn_forward_proxy(false).await;
  let (_c, http) = http_client(HttpConfig::default().proxy(ProxyConfig::http(format!("http://alice%40corp:p%3Ass@127.0.0.1:{}", proxy.server.port()))));
  let tget = origin.url_for("/hello?x=1");
  assert_eq!(get_text(&http, &tget).await, "origin:GET /hello?x=1 HTTP/1.1:");
  assert_eq!(
    (proxy.req_lines.lock().unwrap()[0].as_str(), proxy.auths.lock().unwrap()[0].as_deref()),
    (format!("GET {tget} HTTP/1.1").as_str(), Some(format!("Basic {}", BASE64_STANDARD.encode("alice@corp:p:ss")).as_str()))
  );
  assert_eq!(http.post(origin.url_for("/submit")).body("payload-123").send().await.unwrap().text().await.unwrap(), "origin:POST /submit HTTP/1.1:payload-123");
  assert_eq!((proxy.hits.load(Ordering::SeqCst), origin_hits.load(Ordering::SeqCst)), (2, 2));

  let seen_pauth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let sp = Arc::clone(&seen_pauth);
  let ob = RouteServer::new()
    .fallback(move |r| {
      sp.lock().unwrap().push(r.header("proxy-authorization").map(str::to_owned));
      RouteAction::ok_close(b"origin-b")
    })
    .spawn()
    .await;
  let oa = spawn_redirect_server(302, ob.url_for("/final")).await;
  let pcfg = ProxyConfig::http(format!("http://user:pw@127.0.0.1:{}", proxy.server.port()));
  let (_c2, http2) = http_client(HttpConfig::default().proxy(pcfg.clone()));
  assert_eq!(http2.get(oa.url_for("/start")).header("proxy-authorization", "Basic explicit").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap(), "origin-b");
  assert_eq!(seen_pauth.lock().unwrap().as_slice(), &[None]);
  assert_ssrf_blocked(&http2.request(&oa.url_for("/start"), req().block_private_ips(true).proxy(pcfg)).await.unwrap_err());
  assert_eq!(proxy.hits.load(Ordering::SeqCst), 4);

  // IPv6 proxy URL
  let parsed = cordis_http::ResolvedProxy::from_url("http://[::1]:8080").unwrap();
  assert_eq!((parsed.host(), parsed.port()), ("::1", 8080));
  let seen_v6 = Arc::new(Mutex::new(String::new()));
  let sv6 = Arc::clone(&seen_v6);
  let v6_srv = RouteServer::new()
    .fallback(move |r| {
      *sv6.lock().unwrap() = r.req_line.clone();
      RouteAction::ok_close(b"via-ipv6")
    })
    .spawn_at("[::1]:0")
    .await
    .unwrap();
  let (ctx6, http6) = http_client(HttpConfig::default().proxy(ProxyConfig::http(format!("http://[::1]:{}", v6_srv.port()))));
  assert_eq!(get_text(&http6, "http://example.invalid/v6").await, "via-ipv6");
  assert_eq!(*seen_v6.lock().unwrap(), "GET http://example.invalid/v6 HTTP/1.1");
  ctx6.fiber().dispose().await.unwrap();

  // no_proxy bypass on initial & redirect hop + redirect proxy resolution failure fails closed
  let orig = spawn_keep_alive_server("direct-ok").await;
  let rtgt = orig.url_for("/b");
  let phits = Arc::new(AtomicUsize::new(0));
  let phs = Arc::clone(&phits);
  let psrv = spawn_raw_reply_server(move |_, _, _| {
    phs.fetch_add(1, Ordering::SeqCst);
    http_redirect_response(302, &rtgt, &[])
  })
  .await;
  let (ctx_np, http_np) = http_client(HttpConfig::default().proxy(ProxyConfig::http(psrv.url()).with_no_proxy(format!("127.0.0.1:{}", orig.addr().port()))));
  assert_eq!(http_np.get("http://external.example/s").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap(), "direct-ok");
  assert_eq!(get_text(&http_np, &orig.url_for("/d")).await, "direct-ok");
  assert_eq!((phits.load(Ordering::SeqCst), orig.total_reqs.load(Ordering::SeqCst)), (1, 2));
  ctx_np.fiber().dispose().await.unwrap();

  let redir_bad = spawn_redirect_server(302, format!("https://127.0.0.1:{}/s", orig.addr().port())).await;
  let bad_p = ProxyConfig::http(redir_bad.url()).with_https_proxy("ftp://127.0.0.1:21");
  let (ctx_bp, http_bp) = single_worker_http(HttpConfig::default());
  expect_err_code(http_bp.get(redir_bad.url_for("/s")).proxy(bad_p).redirect(RedirectMode::Follow).send().await, HttpErrorCode::ConfigError);
  assert_eq!(orig.total_reqs.load(Ordering::SeqCst), 2);
  ctx_bp.fiber().dispose().await.unwrap();
});

http_test!(proxy_ssrf_pinning_proxy_host_pinning_and_blocked_proxies, {
  let obs = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
  let o_s = Arc::clone(&obs);
  let psrv = RouteServer::new()
    .fallback(move |r| {
      o_s.lock().unwrap().push((r.req_line.clone(), r.header("host").map(str::to_owned)));
      if r.method == "CONNECT" {
        RouteAction::status(502, b"", false)
      } else if r.req_line.contains("rebind.example") {
        RouteAction::ok_close(b"CANARY")
      } else {
        RouteAction::ok_close(b"pinned-ok")
      }
    })
    .spawn()
    .await;
  let p_lookups = Arc::new(AtomicUsize::new(0));
  let pls = Arc::clone(&p_lookups);
  let dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |h, _| match h {
    "rebind.example" | "target.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
    "v6.example" => Ok(vec![IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 1))]),
    "other.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]),
    "private-proxy.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
    "corp-proxy.invalid" => {
      pls.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
    _ => Err(h.into()),
  });
  let (ctx, http) = http_with_ntex(HttpConfig::new().block_private_ips(true).allow_loopback(true).proxy(ProxyConfig::all(psrv.url())), NtexTransportConfig::new().workers(1).dns_cache(dns.clone()));
  for u in ["http://rebind.example/secret", "http://rebind.example:8080/secret?k=1", "http://v6.example/v6"] {
    assert_eq!(req_text(&http, u, req().block_private_ips(true)).await, "pinned-ok");
  }
  #[cfg(feature = "tls")]
  for u in ["https://rebind.example/secret", "https://v6.example:8443/v6", "https://other.example/x"] {
    expect_err_code(http.request(u, req().block_private_ips(true)).await, HttpErrorCode::NetworkError);
  }
  assert_eq!(req_text(&http, "http://rebind.example/open", req().block_private_ips(false)).await, "CANARY");
  let rec = obs.lock().unwrap().clone();
  assert_eq!(rec[0], ("GET http://93.184.216.34/secret HTTP/1.1".into(), Some("rebind.example".into())));
  assert_eq!(rec[1], ("GET http://93.184.216.34:8080/secret?k=1 HTTP/1.1".into(), Some("rebind.example:8080".into())));
  assert_eq!(rec[2], ("GET http://[2606:2800:220:1::1]/v6 HTTP/1.1".into(), Some("v6.example".into())));
  #[cfg(feature = "tls")]
  {
    assert_eq!(rec[3], ("CONNECT 93.184.216.34:443 HTTP/1.1".into(), Some("93.184.216.34:443".into())));
    assert_eq!(rec[4], ("CONNECT [2606:2800:220:1::1]:8443 HTTP/1.1".into(), Some("[2606:2800:220:1::1]:8443".into())));
    assert_eq!(rec[5], ("CONNECT 93.184.216.35:443 HTTP/1.1".into(), Some("93.184.216.35:443".into())));
    assert_eq!(rec[6], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
  }
  // Proxy hostname pinned via DNS cache once
  let hp = http.extend(HttpConfig::new().proxy(ProxyConfig::all(format!("http://corp-proxy.invalid:{}", psrv.port()))));
  assert_eq!(get_text(&hp, "http://target.example/hello").await, "pinned-ok");
  assert_eq!(p_lookups.load(Ordering::SeqCst), 1);
  // Blocked proxy hosts when allow_loopback=false
  let block_srv = spawn_ok_server(b"ok").await;
  let (ctx_b, http_b) = http_with_ntex(HttpConfig::new().block_private_ips(true).allow_loopback(false), NtexTransportConfig::new().workers(1).dns_cache(dns));
  for pu in [block_srv.url(), "http://10.0.0.1:8080".into(), "http://localhost:8080".into(), "http://private-proxy.example:8080".into()] {
    assert_ssrf_blocked(&http_b.request("http://target.example/c", req().block_private_ips(true).proxy(ProxyConfig::all(pu))).await.unwrap_err());
  }
  #[cfg(feature = "tls")]
  assert_ssrf_blocked(&http_b.request("https://target.example/c", req().block_private_ips(true).proxy(ProxyConfig::all(block_srv.url()))).await.unwrap_err());
  assert_eq!(block_srv.accepted_conns(), 0);
  ctx_b.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
});

http_test!(proxy_chunked_streaming_keep_alive_stale_retry_and_pool_invariants, {
  // Oversized chunk rejected immediately without buffering + >64KiB multi-slice chunked
  let rel = Arc::new(Notify::new());
  let rs = Arc::clone(&rel);
  let mut pfx = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200000\r\n".to_vec();
  pfx.extend(std::iter::repeat_n(b'a', 64 * 1024));
  let s_big = RouteServer::new().fallback(move |_| RouteAction::gated(pfx.clone(), None, Some(Arc::clone(&rs)), b"", false)).spawn().await;
  let (_c, h_big) = http_client(HttpConfig::new().proxy(ProxyConfig::http(s_big.url())).max_body_bytes(1024));
  let resp = h_big.get("http://example.test/big").send().await.unwrap();
  expect_err_code(timed(resp.bytes(), "reject oversized chunk").await, HttpErrorCode::ResponseBodyTooLarge);
  rel.notify_one();

  let (c1, c2) = (vec![b'X'; 200 * 1024], vec![b'Y'; 10 * 1024]);
  let s_ms = spawn_raw_once_server(http_chunked_response(&[&c1, &c2])).await;
  let (_c, h_ms) = http_client(HttpConfig::new().proxy(ProxyConfig::http(s_ms.url())).max_body_bytes(256 * 1024));
  assert_eq!(h_ms.get("http://example.test/ms").send().await.unwrap().bytes().await.unwrap().as_ref(), [c1.as_slice(), c2.as_slice()].concat().as_slice());

  // Keep-alive across 200 requests + keep_alive=false + explicit Connection: close
  let (treqs, closes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (tr, cl) = (Arc::clone(&treqs), Arc::clone(&closes));
  let s_ka = RouteServer::new()
    .fallback(move |r| {
      tr.fetch_add(1, Ordering::SeqCst);
      if r.has_header("connection", "close") {
        cl.fetch_add(1, Ordering::SeqCst);
        RouteAction::ok_close(b"ok")
      } else {
        RouteAction::raw(http_ok_plain(b"ok"), true)
      }
    })
    .spawn()
    .await;
  let (_c, h_ka) = http_client(HttpConfig::new().proxy(ProxyConfig::http(s_ka.url())).keep_alive(true));
  for i in 0..200 {
    assert_eq!(get_text(&h_ka, &format!("http://example.test/ka/{i}")).await, "ok");
  }
  assert!(treqs.load(Ordering::SeqCst) == 200 && s_ka.accepted_conns() <= 2 && closes.load(Ordering::SeqCst) == 0);
  let bc = s_ka.accepted_conns();
  let h_noka = h_ka.extend(HttpConfig::new().keep_alive(false));
  for i in 0..4 {
    assert_eq!(get_text(&h_noka, &format!("http://example.test/n/{i}")).await, "ok");
  }
  for i in 0..3 {
    assert_eq!(h_ka.get(format!("http://example.test/e/{i}")).header("connection", "close").send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert_eq!((s_ka.accepted_conns() - bc, closes.load(Ordering::SeqCst)), (7, 7));

  // Stale pooled socket: proxy & direct retry idempotent only
  let cn = Arc::new(AtomicUsize::new(0));
  let cns = Arc::clone(&cn);
  let s_stale = RouteServer::new()
    .fallback(move |r| {
      let n = cns.fetch_add(1, Ordering::SeqCst) + 1;
      RouteAction::send_and_drain(http_ok_plain(format!("c{n}:{}", r.req_line).as_bytes()))
    })
    .spawn()
    .await;
  let (_c, hp) = single_worker_proxy_http(s_stale.port());
  assert!(get_text(&hp, "http://example.test/1").await.starts_with("c1:"));
  assert!(get_text(&hp, "http://example.test/2").await.starts_with("c2:"));
  expect_err_code(hp.post("http://example.test/3").body("x").send().await, HttpErrorCode::NetworkError);
  assert_eq!(cn.load(Ordering::SeqCst), 2);

  let dhits = Arc::new(AtomicUsize::new(0));
  let dhs = Arc::clone(&dhits);
  let s_dstale = RouteServer::new()
    .fallback(move |r| {
      dhs.fetch_add(1, Ordering::SeqCst);
      RouteAction::send_and_drain(if r.method == "HEAD" { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n".as_slice() } else { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice() })
    })
    .spawn()
    .await;
  for m in ["POST", "PATCH"] {
    dhits.store(0, Ordering::SeqCst);
    let (_c, hd) = single_worker_http(HttpConfig::default());
    assert_eq!(get_text(&hd, &s_dstale.url_for("/s")).await, "ok");
    assert_err_code(&hd.request_builder(m, s_dstale.url_for("/m")).body("x").send().await.unwrap_err(), HttpErrorCode::NetworkError);
    assert_eq!(dhits.load(Ordering::SeqCst), 1);
  }
  let (_c, hd) = single_worker_http(HttpConfig::default());
  assert_eq!(hd.get(s_dstale.url_for("/s")).send().await.unwrap().status, 200);
  for m in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
    let mut b = hd.request_builder(m, s_dstale.url_for("/i"));
    if m == "PUT" {
      b = b.body("b");
    }
    assert_eq!(b.send().await.unwrap().status, 200);
  }

  // Stream body never reuses stale socket
  let (scn, closed1) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (scns, cl1) = (Arc::clone(&scn), Arc::clone(&closed1));
  let s_str = spawn_raw_server(move |mut sock| {
    let (n, cl1) = (scns.fetch_add(1, Ordering::SeqCst) + 1, Arc::clone(&cl1));
    async move {
      let mut lo = Vec::new();
      let Some((rl, hdrs, mut body)) = read_http_request(&mut sock, &mut lo).await else { return };
      if hdrs.iter().any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked")) {
        while let Some(Some(p)) = read_chunked_wire_step(&mut sock, &mut lo).await {
          body.extend_from_slice(&p);
        }
      }
      let _ = (write_http_ok_plain(&mut sock, format!("c{n}:{rl}:{}", String::from_utf8_lossy(&body)).as_bytes()).await, sock.flush().await, sock.shutdown().await);
      drop(sock);
      if n == 1 {
        cl1.notify_one();
      }
    }
  })
  .await;
  let (_c, h_str) = single_worker_proxy_http(s_str.port());
  assert_eq!(get_text(&h_str, "http://example.test/prime").await, "c1:GET http://example.test/prime HTTP/1.1:");
  timed(closed1.notified(), "conn1 close").await;
  let up = h_str
    .post("http://example.test/up")
    .body(RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"ok"))]), Some("text/plain".into())))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(up, "c2:POST http://example.test/up HTTP/1.1:stream-ok");

  // Trailers, EOF, dropped stream, 101 & upgrade pool invariants
  let s_inv = RouteServer::new()
    .fallback(|r| match r.req_line.as_str() {
      s if s.contains("/tr") => RouteAction::raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-A: 1\r\n\r\n", true),
      s if s.contains("/eof") => RouteAction::raw(b"HTTP/1.1 200 OK\r\n\r\neof-data", false),
      s if s.contains("/drop") => RouteAction::send_and_drain(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n"),
      s if s.contains("/ws") => RouteAction::send_and_drain(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"),
      s if s.contains("/u200") => RouteAction::raw(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok", true),
      _ => RouteAction::raw(http_ok_plain(b"clean"), true),
    })
    .spawn()
    .await;
  let (_c, hi) = single_worker_proxy_http(s_inv.port());
  assert_eq!((get_text(&hi, "http://example.test/tr").await.as_str(), get_text(&hi, "http://example.test/a").await.as_str(), s_inv.accepted_conns()), ("hello world", "clean", 1));
  assert_eq!(get_text(&hi, "http://example.test/eof").await, "eof-data");
  let ce = s_inv.accepted_conns();
  assert_eq!(get_text(&hi, "http://example.test/a").await, "clean");
  assert_eq!(s_inv.accepted_conns(), ce + 1);
  let cd = s_inv.accepted_conns();
  drop(hi.get("http://example.test/drop").send().await.unwrap());
  assert_eq!(get_text(&hi, "http://example.test/a").await, "clean");
  assert!(s_inv.accepted_conns() > cd);
  let c101 = s_inv.accepted_conns();
  assert_eq!(hi.get("http://example.test/ws").send().await.unwrap().status, 101);
  assert_eq!(get_text(&hi, "http://example.test/a").await, "clean");
  assert!(s_inv.accepted_conns() > c101);
  let cu = s_inv.accepted_conns();
  assert_eq!((get_text(&hi, "http://example.test/u200").await.as_str(), get_text(&hi, "http://example.test/a").await.as_str()), ("ok", "clean"));
  assert!(s_inv.accepted_conns() > cu);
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
  let (_cp, hp) = single_worker_proxy_http(srv.port());
  for p in ["/c-dup", "/c-comma", "/c-alpha", "/c-plus", "/c-same", "/te-cl", "/te-nf", "/te-unk", "/te-dup"] {
    expect_err_code(hp.get(format!("http://example.test{p}")).send().await, HttpErrorCode::ProtocolError);
    let c = srv.accepted_conns();
    assert_eq!(get_text(&hp, "http://example.test/clean").await, "clean-ok");
    assert!(srv.accepted_conns() > c);
  }
  let cr = srv.accepted_conns();
  assert_eq!((get_text(&hp, "http://example.test/ok-2").await.as_str(), srv.accepted_conns()), ("reused-ok", cr));
  for p in ["/bad-cp", "/bad-cc"] {
    expect_err_code(hp.get(format!("http://example.test{p}")).send().await.unwrap().bytes().await, HttpErrorCode::ProtocolError);
    let c = srv.accepted_conns();
    assert_eq!(get_text(&hp, "http://example.test/clean").await, "clean-ok");
    assert!(srv.accepted_conns() > c);
  }
  for (h, base) in [(&hd, srv.url()), (&hp, "http://example.test".into())] {
    for p in ["/no-col", "/obs-sp", "/obs-tb", "/bare-cr-st", "/bare-cr-hv", "/te-cl", "/c-dup"] {
      expect_err_code(h.get(format!("{base}{p}")).send().await, HttpErrorCode::ProtocolError);
      let c = srv.accepted_conns();
      assert_eq!(get_text(h, &format!("{base}/clean")).await, "clean-ok");
      assert!(srv.accepted_conns() > c);
    }
  }

  // 1xx flood & chunked trailer flood
  let s_fl = spawn_raw_loop_server(|rl, _, _| {
    if rl.contains("/info-ok") {
      Some((b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(), true))
    } else if rl.contains("/info-flood") {
      Some((b"HTTP/1.1 100 Continue\r\n\r\n".repeat(256), false))
    } else if rl.contains("/tr-flood") {
      let mut w = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n".to_vec();
      for i in 0..512 {
        w.extend_from_slice(format!("X-F-{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n").as_bytes());
      }
      Some((w, false))
    } else {
      Some((http_ok_plain(b"clean-ok"), true))
    }
  })
  .await;
  let (_cf, hf) = single_worker_proxy_http(s_fl.port());
  assert_eq!(get_text(&hf, "http://example.test/info-ok").await, "ok");
  expect_err_code(timed(hf.get("http://example.test/info-flood").send(), "1xx flood").await, HttpErrorCode::NetworkError);
  let c = s_fl.accepted_conns();
  assert_eq!(get_text(&hf, "http://example.test/clean").await, "clean-ok");
  assert!(s_fl.accepted_conns() > c);
  let rtr = hf.get("http://example.test/tr-flood").send().await.unwrap();
  expect_err_code(timed(rtr.bytes(), "trailer flood").await, HttpErrorCode::ProtocolError);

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

http_test!(proxy_stream_upload_100_continue_sharding_eviction_and_wire_limits, {
  // Incremental chunked upload + caller TE
  let c1_seen = Arc::new(Notify::new());
  let c1s = Arc::clone(&c1_seen);
  let s_up = spawn_raw_server(move |mut sock| {
    let n = Arc::clone(&c1s);
    async move {
      let mut lo = Vec::new();
      let Some((_, hdrs)) = read_http_head(&mut sock, &mut lo).await else { return };
      assert_eq!(hdrs.iter().filter(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()).collect::<Vec<_>>(), vec!["chunked"]);
      let first = read_chunked_wire_step(&mut sock, &mut lo).await.unwrap().unwrap();
      assert_eq!(first, b"hello");
      n.notify_one();
      let mut full = first;
      while let Some(p) = read_chunked_wire_step(&mut sock, &mut lo).await.unwrap() {
        full.extend_from_slice(&p);
      }
      let _ = (write_http_ok(&mut sock, format!("rx:{}", String::from_utf8_lossy(&full)).as_bytes(), false).await, sock.flush().await);
    }
  })
  .await;
  let (_c, h_up) = single_worker_proxy_http(s_up.port());
  for with_te in [true, false] {
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let hc = h_up.clone();
    let task = tokio::spawn(async move {
      let mut r = hc.post("http://example.test/up").body(RequestBody::stream(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) }), Some("text/plain".into())));
      if with_te {
        r = r.header("transfer-encoding", "chunked");
      }
      r.send().await.unwrap().text().await.unwrap()
    });
    tx.send(Ok(Bytes::from_static(b"hello"))).unwrap();
    timed(c1_seen.notified(), "chunk 1").await;
    tx.send(Ok(Bytes::from_static(b" world"))).unwrap();
    drop(tx);
    assert_eq!(timed(task, "upload").await.unwrap(), "rx:hello world");
  }
  for hdrs in [vec![("transfer-encoding", "gzip")], vec![("transfer-encoding", "chunked"), ("content-length", "5")], vec![("transfer-encoding", "chunked, gzip")], vec![("content-length", "+5")]] {
    let mut r = h_up.post("http://example.test/b").body(RequestBody::stream(stream::empty(), None));
    for (k, v) in hdrs {
      r = r.header(k, v);
    }
    expect_err_code(r.send().await, HttpErrorCode::ConfigError);
  }
  expect_err_code(
    h_up.post("http://example.test/dup-te").header("transfer-encoding", "chunked").append_header("transfer-encoding", "chunked").body(RequestBody::stream(stream::empty(), None)).send().await,
    HttpErrorCode::ConfigError,
  );

  // Interim 100 Continue on fixed-length & chunked streaming uploads
  for (c1, c2, chunked) in [
    (b"part1 ".as_slice(), b"payload /not-a-path HTTP/1.1 /more".as_slice(), false),
    (b"prefix\r\n".as_slice(), b"GET /injected HTTP/1.1\r\nHost: evil.test\r\n\r\n".as_slice(), false),
    (b"chunk-one\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n".as_slice(), true),
  ] {
    let (interim, seen) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::<String>::new())));
    let (is, ss, exp) = (Arc::clone(&interim), Arc::clone(&seen), [c1, c2].concat());
    let exp_len = exp.len();
    let srv = spawn_raw_server(move |mut sock| {
      let (is, ss) = (Arc::clone(&is), Arc::clone(&ss));
      async move {
        let mut lo = Vec::new();
        while let Some((rl, hdrs)) = read_http_head(&mut sock, &mut lo).await {
          ss.lock().unwrap().push(rl.clone());
          if rl.starts_with("POST ") {
            let body = if chunked {
              assert!(hdrs.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked")));
              let mut rec = read_chunked_wire_step(&mut sock, &mut lo).await.unwrap().unwrap();
              sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
              sock.flush().await.unwrap();
              is.notify_one();
              while let Some(Some(d)) = read_chunked_wire_step(&mut sock, &mut lo).await {
                rec.extend_from_slice(&d);
              }
              rec
            } else {
              let cl: usize = hdrs.iter().find(|(k, _)| k == "content-length").unwrap().1.parse().unwrap();
              let mut tmp = [0u8; 4096];
              while lo.len() < c1.len() {
                let n = sock.read(&mut tmp).await.unwrap();
                lo.extend_from_slice(&tmp[..n]);
              }
              sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
              sock.flush().await.unwrap();
              is.notify_one();
              while lo.len() < cl {
                let n = sock.read(&mut tmp).await.unwrap();
                lo.extend_from_slice(&tmp[..n]);
              }
              lo.drain(..cl).collect()
            };
            let _ = (write_http_ok(&mut sock, &body, !chunked).await, sock.flush().await);
            if chunked {
              break;
            }
          } else {
            let _ = (write_http_ok(&mut sock, b"next-ok", false).await, sock.flush().await);
            break;
          }
        }
      }
    })
    .await;
    let (_c, h) = single_worker_proxy_http(srv.port());
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let hc = h.clone();
    let task = tokio::spawn(async move {
      let mut r = hc.post("http://example.test/up").body(RequestBody::stream(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) }), Some("text/plain".into())));
      if !chunked {
        r = r.header("content-length", exp_len.to_string());
      }
      r.send().await.unwrap().bytes().await.unwrap()
    });
    tx.send(Ok(Bytes::from_static(c1))).unwrap();
    timed(interim.notified(), "100 Continue").await;
    tx.send(Ok(Bytes::from_static(c2))).unwrap();
    drop(tx);
    assert_eq!(timed(task, "100 post").await.unwrap().as_ref(), exp.as_slice());
    if !chunked {
      assert_eq!(get_text(&h, "http://example.test/after").await, "next-ok");
    }
  }

  // Proxy multi-worker sharding & same-origin affinity + LRU eviction closes idle socket
  let ps = RouteServer::new().fallback(|_| RouteAction::raw(http_ok_plain(b"ok"), true)).spawn().await;
  let (ctx, hs) = http_with_ntex(HttpConfig::default().proxy(ProxyConfig::http(ps.url())), NtexTransportConfig::new().workers(4));
  let workers = Arc::new(Mutex::new(HashSet::<String>::new()));
  for i in 0..32 {
    let w = Arc::clone(&workers);
    let bs = stream::once(async move {
      if let Some(n) = std::thread::current().name() {
        w.lock().unwrap().insert(n.into());
      }
      Ok::<Bytes, HttpError>(Bytes::from_static(b"x"))
    });
    assert_eq!(hs.post(format!("http://shard-{i}.proxy-shard.test/h")).body(RequestBody::stream(bs, None)).send().await.unwrap().text().await.unwrap(), "ok");
  }
  assert!(workers.lock().unwrap().len() >= 3);
  let bc = ps.accepted_conns();
  for i in 0..16 {
    let host = if i % 2 == 0 { "Affine.Proxy-Shard.Test" } else { "affine.proxy-shard.test" };
    assert_eq!(get_text(&hs, &format!("http://{host}/ka/{i}")).await, "ok");
  }
  assert_eq!(ps.accepted_conns() - bc, 1);
  ctx.fiber().dispose().await.unwrap();

  let (pa, pb, pc) = (spawn_keep_alive_server("pa").await, spawn_keep_alive_server("pb").await, spawn_keep_alive_server("pc").await);
  let (ctx_e, he) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pool_limit(2));
  let (pca, pcb, pcc) = (ProxyConfig::http(pa.server.url()), ProxyConfig::http(pb.server.url()), ProxyConfig::http(pc.server.url()));
  assert_eq!(req_text(&he, "http://ev.test/a", req().proxy(pca.clone())).await, "pa");
  assert_eq!(req_text(&he, "http://ev.test/b", req().proxy(pcb.clone())).await, "pb");
  assert_eq!(pa.eof_count(), 0);
  assert_eq!(req_text(&he, "http://ev.test/c", req().proxy(pcc)).await, "pc");
  timed(pa.wait_for_eof(1), "evicted proxy A EOF").await;
  assert_eq!(req_text(&he, "http://ev.test/b2", req().proxy(pcb)).await, "pb");
  assert_eq!(pb.accepted_conns(), 1);
  assert_eq!(req_text(&he, "http://ev.test/a2", req().proxy(pca)).await, "pa");
  assert_eq!(pa.accepted_conns(), 2);
  ctx_e.fiber().dispose().await.unwrap();

  // >64 headers & oversized head rejection (forward proxy)
  let seen_cnt = Arc::new(AtomicUsize::new(0));
  let scs = Arc::clone(&seen_cnt);
  let fwd80 = spawn_raw_server(move |mut sock| {
    let sc = Arc::clone(&scs);
    async move {
      let Some((_, hdrs, _)) = read_http_request(&mut sock, &mut Vec::new()).await else { return };
      sc.store(hdrs.iter().filter(|(k, _)| k.to_ascii_lowercase().starts_with("x-hdr-")).count(), Ordering::SeqCst);
      let _ = sock.write_all(&http_ok_response(b"ok-80", false)).await;
    }
  })
  .await;
  let (ctx80, h80) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::http(fwd80.url())));
  let mut r80 = h80.get("http://origin.proxy.test/many");
  for i in 0..80usize {
    r80 = r80.header(format!("x-hdr-{i:02}"), format!("val-{i:02}"));
  }
  assert_eq!((timed(r80.send(), "80 hdrs").await.unwrap().text().await.unwrap().as_str(), seen_cnt.load(Ordering::SeqCst)), ("ok-80", 80));
  let (mut rhuge, pad) = (h80.get("http://origin.proxy.test/huge"), "v".repeat(512));
  for i in 0..40usize {
    rhuge = rhuge.header(format!("x-big-{i:02}"), &pad);
  }
  assert_err_code(&timed(rhuge.send(), "huge head").await.unwrap_err(), HttpErrorCode::NetworkError);
  ctx80.fiber().dispose().await.unwrap();
});

#[cfg(feature = "tls")]
http_test!(https_connect_tunnel_errors_lf_wire_limits_and_https_egress_proxy, {
  // CONNECT over rustls + 407 redaction + concurrent error isolation
  let saw_pauth = Arc::new(AtomicUsize::new(0));
  let sps = Arc::clone(&saw_pauth);
  let origin = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
    let Some((_, hdrs)) = read_sync_http_head(stream, &mut Vec::new()) else { return };
    if hdrs.contains_key("proxy-authorization") {
      sps.fetch_add(1, Ordering::SeqCst);
    }
    let _ = (stream.write_all(&http_ok_response(b"tunnel-ok!", false)), stream.flush());
  })
  .await;
  let exp_auth = format!("Basic {}", BASE64_STANDARD.encode("proxyuser:very-secret-pass"));
  let (psrv, connects) = spawn_connect_proxy(Some(exp_auth)).await;
  let tls = test_tls_config();
  let (_c, http) = http_client(HttpConfig::new().tls(tls.clone()).proxy(ProxyConfig::https(format!("http://proxyuser:very-secret-pass@127.0.0.1:{}", psrv.port()))));
  assert_eq!(get_text(&http, &format!("https://127.0.0.1:{}/s", origin.port())).await, "tunnel-ok!");
  assert_eq!((connects.lock().unwrap().len(), saw_pauth.load(Ordering::SeqCst)), (1, 0));
  let bad = http.extend(HttpConfig::new().tls(tls.clone()).proxy(ProxyConfig::https(format!("http://proxyuser:wrong-secret-pass@127.0.0.1:{}", psrv.port()))));
  let e407 = expect_err_code(bad.get(format!("https://127.0.0.1:{}/s", origin.port())).send().await, HttpErrorCode::NetworkError);
  assert!(e407.message().contains("407") && !e407.message().contains("wrong-secret-pass"));

  let stall_in = Arc::new(Notify::new());
  let sis = Arc::clone(&stall_in);
  let cproxy = RouteServer::new()
    .fallback(move |r| {
      if r.method != "CONNECT" {
        RouteAction::status(405, b"", false)
      } else if r.path.starts_with("stall.invalid:") {
        RouteAction::stall(b"", Some(Arc::clone(&sis)))
      } else {
        RouteAction::gated(b"", None, Some(Arc::clone(&sis)), b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", false)
      }
    })
    .spawn()
    .await;
  let (ctx_c, hc) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(format!("http://u:secret-conc@127.0.0.1:{}", cproxy.port()))));
  let (sr, dr) = tokio::join!(hc.request("https://stall.invalid:8443/s", req().connect_timeout(120).headers_timeout(120)), hc.request("https://deny.invalid:8443/d", req().headers_timeout(5_000)));
  let (se, de) = (sr.unwrap_err(), dr.unwrap_err());
  assert!(se.code() == Some(HttpErrorCode::Timeout) && !se.message().contains("407") && !se.message().contains("deny.invalid") && !se.message().contains("secret-conc"));
  assert!(
    de.code() == Some(HttpErrorCode::NetworkError)
      && de.message().contains("407")
      && de.message().contains("deny.invalid:8443")
      && !de.message().contains("stall.invalid")
      && !de.message().contains("secret-conc")
  );
  ctx_c.fiber().dispose().await.unwrap();

  // Malformed CONNECT responses (bare LF, duplicate CL, 2xx CL/TE framing), LF in error bodies, coalesced TLS alert
  for raw in [
    b"HTTP/1.1 200 Connection Established\n\n".as_slice(),
    b"HTTP/1.1 200 Connection Established\r\nX-F: b\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nX-F: b\nX-B: q\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\nhello",
    b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: gzip\r\n\r\n",
  ] {
    let bp = spawn_stalling_server(raw.to_vec(), None).await;
    let (c, h) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(bp.url())));
    assert_err_code(&timed(h.get("https://localhost:443/p").connect_timeout(2_000).send(), "bad connect").await.unwrap_err(), HttpErrorCode::ProtocolError);
    c.fiber().dispose().await.unwrap();
  }
  let big_lf = format!("<html>\n<body>\n{}\n</body>\n</html>\n", "line\n".repeat(1_200));
  for (sl, body, exp) in [("407 Proxy Authentication Required", "<html>\n</html>\n", "HTTP 407"), ("403 Forbidden", "denied\n", "HTTP 403"), ("502 Bad Gateway", big_lf.as_str(), "HTTP 502")] {
    let ep = spawn_raw_once_server(format!("HTTP/1.1 {sl}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()).await;
    let (c, h) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(ep.url())));
    let err = timed(h.get("https://localhost:443/p").connect_timeout(2_000).send(), "err lf").await.unwrap_err();
    assert_err_code_msg(&err, HttpErrorCode::NetworkError, exp);
    assert!(!err.message().contains("bare LF"));
    c.fiber().dispose().await.unwrap();
  }
  let mut coal = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
  coal.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a]);
  let cp = spawn_stalling_server(coal, None).await;
  let (c, h) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(cp.url())));
  let ce = timed(h.get("https://localhost:443/p").connect_timeout(2_000).send(), "coalesced").await.unwrap_err();
  assert!(ce.code() == Some(HttpErrorCode::TlsProtocolError) && !ce.message().contains("bare LF") && !ce.message().contains("CONNECT"));
  c.fiber().dispose().await.unwrap();

  // CONNECT with 80 response headers & oversized (>16KiB) CONNECT response head
  let c80 = spawn_raw_server(|mut cl| async move {
    let Some((rl, _, _)) = read_http_request(&mut cl, &mut Vec::new()).await else { return };
    let Ok(mut up) = tokio::net::TcpStream::connect(rl.split_whitespace().nth(1).unwrap_or("")).await else { return };
    let mut r = String::from("HTTP/1.1 200 Connection Established\r\n");
    for i in 0..80usize {
      r.push_str(&format!("X-P-{i:02}: v-{i:02}\r\n"));
    }
    r.push_str("\r\n");
    if cl.write_all(r.as_bytes()).await.is_ok() {
      let _ = tokio::io::copy_bidirectional(&mut cl, &mut up).await;
    }
  })
  .await;
  let chuge = spawn_raw_server(|mut cl| async move {
    let Some(_) = read_http_request(&mut cl, &mut Vec::new()).await else { return };
    let (mut r, pad) = (String::from("HTTP/1.1 200 Connection Established\r\n"), "p".repeat(512));
    for i in 0..40usize {
      r.push_str(&format!("X-H-{i:02}: {pad}\r\n"));
    }
    let _ = cl.write_all(format!("{r}\r\n").as_bytes()).await;
  })
  .await;
  let (ctx, h_def) = single_worker_http(HttpConfig::default());
  let turl = format!("https://localhost:{}/h", origin.port());
  assert_err_code(&h_def.get(&turl).send().await.unwrap_err(), HttpErrorCode::TlsCertificateError);
  assert_eq!(h_def.get(&turl).tls(tls.clone()).send().await.unwrap().text().await.unwrap(), "tunnel-ok!");
  assert_eq!(timed(h_def.get(&turl).proxy(ProxyConfig::https(c80.url())).tls(tls.clone()).send(), "c80").await.unwrap().text().await.unwrap(), "tunnel-ok!");
  assert_err_code_msg(
    &timed(h_def.get(&turl).proxy(ProxyConfig::https(chuge.url())).tls(tls.clone()).send(), "chuge").await.unwrap_err(),
    HttpErrorCode::HeaderSectionTooLarge,
    "proxy CONNECT response header too large",
  );

  // HTTPS forward proxy + prebuilt http/1.1 ALPN reuse across keep_alive=false
  let plain_o = spawn_keep_alive_server("via-https-fwd").await;
  let alpn_seen = Arc::new(Mutex::new(Vec::<Option<Vec<u8>>>::new()));
  let asrv = Arc::clone(&alpn_seen);
  let mut scfg = (*build_default_tls_server_config()).clone();
  scfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
  let tls_fwd = spawn_tls_raw_server(Arc::new(scfg), move |stream| {
    let Some((rl, hdrs)) = read_sync_http_head(stream, &mut Vec::new()) else { return };
    asrv.lock().unwrap().push(stream.conn.alpn_protocol().map(<[u8]>::to_vec));
    assert!(hdrs.get("proxy-authorization").is_some_and(|v| v.starts_with("Basic ")));
    let _ = (stream.write_all(&tls_pki::forward_sync_http_get(&rl)), stream.flush());
  })
  .await;
  let fwd_url = format!("https://alice:secret@localhost:{}", tls_fwd.port());
  assert_err_code(&h_def.get(plain_o.url_for("/i")).proxy(ProxyConfig::http(&fwd_url)).send().await.unwrap_err(), HttpErrorCode::TlsCertificateError);
  let (ctx_ka, h_noka) = single_worker_http(HttpConfig::new().keep_alive(false).proxy(ProxyConfig::http(&fwd_url)));
  for i in 0..4 {
    assert_eq!(h_noka.get(plain_o.url_for(&format!("/r/{i}"))).tls(tls.clone()).send().await.unwrap().text().await.unwrap(), "via-https-fwd");
  }
  assert!(alpn_seen.lock().unwrap().len() == 4 && alpn_seen.lock().unwrap().iter().all(|p| p.as_deref() == Some(b"http/1.1".as_slice())));
  ctx_ka.fiber().dispose().await.unwrap();

  // TLS-in-TLS CONNECT proxy
  let tls_orig = spawn_tls_keep_alive_server("tls-in-tls-ok").await;
  let seen_c = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
  let sc = Arc::clone(&seen_c);
  let tls_conn = spawn_raw_server(move |mut tcp| {
    let seen = Arc::clone(&sc);
    async move {
      use std::io::Read as _;
      let Ok(mut conn) = rustls::ServerConnection::new(build_default_tls_server_config()) else { return };
      let (mut head_buf, mut raw, mut tls_out, mut plain, mut up_buf) = (Vec::new(), [0u8; 4096], Vec::new(), [0u8; 4096], [0u8; 4096]);
      let flush_tls = |c: &mut rustls::ServerConnection, o: &mut Vec<u8>| { o.clear(); while c.wants_write() { if c.write_tls(o).is_err() { return false; } } true };
      let feed_tls = |c: &mut rustls::ServerConnection, mut rd: &[u8], dst: &mut Vec<u8>, p: &mut [u8]| -> bool {
        while !rd.is_empty() {
          if c.read_tls(&mut rd).is_err() || c.process_new_packets().is_err() { return false; }
          loop { match c.reader().read(p) { Ok(0) => break, Ok(k) => dst.extend_from_slice(&p[..k]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break, Err(_) => return false } }
        }
        true
      };
      let head_end = loop {
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
        if !flush_tls(&mut conn, &mut tls_out) || (!tls_out.is_empty() && tcp.write_all(&tls_out).await.is_err()) { return; }
        let Ok(n @ 1..) = tcp.read(&mut raw).await else { return };
        if !feed_tls(&mut conn, &raw[..n], &mut head_buf, &mut plain) { return; }
      };
      let (rl, hdrs) = parse_header_map(&String::from_utf8_lossy(&head_buf[..head_end - 4]));
      let auth = rl.split_whitespace().nth(1).unwrap_or("").to_owned();
      seen.lock().unwrap().push((rl, hdrs.get("proxy-authorization").cloned()));
      let Ok(mut up) = tokio::net::TcpStream::connect(&auth).await else { return };
      if conn.writer().write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() || !flush_tls(&mut conn, &mut tls_out) || (!tls_out.is_empty() && tcp.write_all(&tls_out).await.is_err()) { return; }
      if head_buf.len() > head_end && up.write_all(&head_buf[head_end..]).await.is_err() { return; }
      let mut dec = Vec::new();
      loop {
        tokio::select! {
          res = tcp.read(&mut raw) => {
            let Ok(n @ 1..) = res else { break };
            dec.clear();
            if !feed_tls(&mut conn, &raw[..n], &mut dec, &mut plain) || (!dec.is_empty() && up.write_all(&dec).await.is_err()) || !flush_tls(&mut conn, &mut tls_out) || (!tls_out.is_empty() && tcp.write_all(&tls_out).await.is_err()) { break; }
          }
          res = up.read(&mut up_buf) => {
            let Ok(n) = res else { break };
            if n == 0 { let _ = (conn.send_close_notify(), flush_tls(&mut conn, &mut tls_out)); if !tls_out.is_empty() { let _ = tcp.write_all(&tls_out).await; } break; }
            if conn.writer().write_all(&up_buf[..n]).is_err() || !flush_tls(&mut conn, &mut tls_out) || (!tls_out.is_empty() && tcp.write_all(&tls_out).await.is_err()) { break; }
          }
        }
      }
    }
  })
  .await;
  let body = h_def
    .get(format!("https://localhost:{}/s", tls_orig.port()))
    .proxy(ProxyConfig::https(format!("https://bob:topsecret@localhost:{}", tls_conn.port())))
    .tls(tls)
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(body, "tls-in-tls-ok");
  {
    let cap = seen_c.lock().unwrap();
    assert!(cap.len() == 1 && cap[0].0.starts_with(&format!("CONNECT localhost:{} HTTP/1.1", tls_orig.port())) && cap[0].1.as_deref().is_some_and(|v| v.starts_with("Basic ")));
  }
  ctx.fiber().dispose().await.unwrap();
});

http_test!(cross_origin_redirect_clears_custom_proxy_and_reevaluates_no_proxy, {
  use cordis_http::{HttpResponse, ResolvedProxy};
  type SeenLog = Arc<Mutex<Vec<(String, Option<String>)>>>;
  struct Spy(SeenLog);
  impl HttpTransport for Spy {
    fn fetch(&self, url: Url, init: FetchInit) -> cordis_http::FetchFuture {
      let seen = Arc::clone(&self.0);
      Box::pin(async move {
        seen.lock().unwrap().push((url.as_str().into(), init.proxy.as_ref().map(|p| p.sanitized_url().to_owned())));
        let loc = match (url.host_str(), url.path()) {
          (Some("origin-a.test"), "/same-origin") => Some("/same-target"),
          (Some("origin-a.test"), "/to-bypassed") => Some("http://bypassed.internal/final"),
          (Some("origin-a.test"), "/to-proxied") => Some("http://origin-b.test/final"),
          _ => None,
        };
        Ok(if let Some(l) = loc {
          let mut r = HttpResponse::empty(302, "Found");
          r.headers.set("location", l);
          r
        } else {
          HttpResponse::new(200, "OK", b"done".as_slice())
        })
      })
    }
  }
  let seen = Arc::new(Mutex::new(Vec::new()));
  let (ctx, http) = http_with_transport(HttpConfig::new().proxy(ProxyConfig::http("http://default-proxy.local:8080").with_no_proxy("bypassed.internal")), Arc::new(Spy(Arc::clone(&seen))));
  let custom = ResolvedProxy::from_url("http://custom-proxy.local:9090").unwrap();
  let _g = ctx
    .on_cascade_async::<cordis_http::HttpFetchEvent, _>(
      move |p, next| {
        p.init.lock().unwrap().proxy = Some(custom.clone());
        next()
      },
      Default::default(),
    )
    .unwrap();
  for (path, exp_second) in [
    ("/same-origin", ("http://origin-a.test/same-target", Some("http://custom-proxy.local:9090/"))),
    ("/to-bypassed", ("http://bypassed.internal/final", None)),
    ("/to-proxied", ("http://origin-b.test/final", Some("http://default-proxy.local:8080/"))),
  ] {
    seen.lock().unwrap().clear();
    assert_eq!(get_text(&http, &format!("http://origin-a.test{path}")).await, "done");
    assert_eq!(*seen.lock().unwrap(), vec![(format!("http://origin-a.test{path}"), Some("http://custom-proxy.local:9090/".into())), (exp_second.0.into(), exp_second.1.map(str::to_owned))]);
  }
  ctx.fiber().dispose().await.unwrap();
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

http_test!(proxy_tcp_socket_options_local_address_nodelay_keepalive_and_family_mismatch, {
  use cordis_http::TcpKeepaliveConfig;

  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
  let unbindable = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
  let ka = TcpKeepaliveConfig::new(Duration::from_secs(30)).interval(Duration::from_secs(10)).retries(3);

  // 1. HTTP forward proxy: local_address binding, tcp_nodelay, tcp_keepalive, family mismatch, unbindable IP
  let origin = spawn_keep_alive_server("proxy-tcp-ok").await;
  let observed_http_peer = Arc::new(Mutex::new(None::<IpAddr>));
  let peer_s = Arc::clone(&observed_http_peer);
  let fwd_proxy = spawn_raw_server(move |mut sock| {
    let peer_s = Arc::clone(&peer_s);
    async move {
      *peer_s.lock().unwrap() = Some(sock.peer_addr().unwrap().ip());
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let Ok(url) = Url::parse(target) else { return };
      let addr = format!("{}:{}", url.host_str().unwrap(), url.port_or_known_default().unwrap());
      let mut up = tokio::net::TcpStream::connect(&addr).await.expect("fwd proxy connect origin");
      up.write_all(format!("GET {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n", url.path()).as_bytes()).await.unwrap();
      let mut raw = Vec::new();
      up.read_to_end(&mut raw).await.unwrap();
      let _ = sock.write_all(&raw).await;
    }
  })
  .await;

  let (ctx, http) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::http(fwd_proxy.url())).local_address(v4).tcp_nodelay(true).tcp_keepalive(ka));
  assert_eq!(timed(get_text(&http, &origin.url_for("/fwd")), "http proxy tcp opts").await, "proxy-tcp-ok");
  assert_eq!(*observed_http_peer.lock().unwrap(), Some(v4));

  // IPv4 local_address must reject an IPv6 HTTP proxy cleanly without hanging
  let err_v6_fwd = timed(http.get(origin.url_for("/fwd")).proxy(ProxyConfig::http("http://[::1]:1")).send(), "http proxy ipv4 local_address vs ipv6 proxy").await.unwrap_err();
  assert_err_code(&err_v6_fwd, HttpErrorCode::NetworkError);
  assert!(err_v6_fwd.message().contains("local_address"), "expected address family mismatch error, got: {}", err_v6_fwd.message());

  // Unbindable local_address must fail before connecting to the HTTP proxy
  let conns_before = fwd_proxy.accepted_conns();
  let err_unbind_fwd = timed(http.get(origin.url_for("/fwd")).local_address(unbindable).send(), "http proxy unbindable local_address").await.unwrap_err();
  assert_err_code(&err_unbind_fwd, HttpErrorCode::NetworkError);
  assert_eq!(fwd_proxy.accepted_conns(), conns_before);
  ctx.fiber().dispose().await.unwrap();

  // Transport-level defaults also propagate to HTTP proxies
  *observed_http_peer.lock().unwrap() = None;
  let (ctx_t, http_t) = http_with_ntex(HttpConfig::new().proxy(ProxyConfig::http(fwd_proxy.url())), NtexTransportConfig::new().workers(1).local_address(v4).tcp_nodelay(true).tcp_keepalive(ka));
  assert_eq!(timed(get_text(&http_t, &origin.url_for("/fwd-tr")), "http proxy transport default tcp opts").await, "proxy-tcp-ok");
  assert_eq!(*observed_http_peer.lock().unwrap(), Some(v4));
  ctx_t.fiber().dispose().await.unwrap();

  // 2. HTTPS CONNECT proxy: local_address binding, tcp_nodelay, tcp_keepalive, family mismatch, unbindable IP
  #[cfg(feature = "tls")]
  {
    let tls_origin = spawn_tls_keep_alive_server("connect-tcp-ok").await;
    let observed_conn_peer = Arc::new(Mutex::new(None::<IpAddr>));
    let cpeer_s = Arc::clone(&observed_conn_peer);
    let conn_proxy = spawn_raw_server(move |mut sock| {
      let cpeer_s = Arc::clone(&cpeer_s);
      async move {
        *cpeer_s.lock().unwrap() = Some(sock.peer_addr().unwrap().ip());
        let mut leftover = Vec::new();
        let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
        let mut parts = req_line.split_whitespace();
        if parts.next() != Some("CONNECT") {
          let _ = sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
        let authority = parts.next().unwrap_or("");
        let Ok(mut up) = tokio::net::TcpStream::connect(authority).await else {
          let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
          return;
        };
        let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
      }
    })
    .await;

    let tls = test_tls_config();
    let target_url = format!("https://localhost:{}/tunnel", tls_origin.port());
    let (ctx_c, http_c) = single_worker_http(HttpConfig::new().tls(tls).proxy(ProxyConfig::https(conn_proxy.url())).local_address(v4).tcp_nodelay(true).tcp_keepalive(ka));
    assert_eq!(timed(get_text(&http_c, &target_url), "connect proxy tcp opts").await, "connect-tcp-ok");
    assert_eq!(*observed_conn_peer.lock().unwrap(), Some(v4));

    // IPv4 local_address must reject an IPv6 CONNECT proxy cleanly without hanging
    let err_v6_conn = timed(http_c.get(&target_url).proxy(ProxyConfig::https("http://[::1]:1")).send(), "connect proxy ipv4 local_address vs ipv6 proxy").await.unwrap_err();
    assert_err_code(&err_v6_conn, HttpErrorCode::NetworkError);
    assert!(err_v6_conn.message().contains("local_address"), "expected address family mismatch error, got: {}", err_v6_conn.message());

    // Unbindable local_address must fail before connecting to the CONNECT proxy
    let conn_before = conn_proxy.accepted_conns();
    let err_unbind_conn = timed(http_c.get(&target_url).local_address(unbindable).send(), "connect proxy unbindable local_address").await.unwrap_err();
    assert_err_code(&err_unbind_conn, HttpErrorCode::NetworkError);
    assert_eq!(conn_proxy.accepted_conns(), conn_before);
    ctx_c.fiber().dispose().await.unwrap();
  }
});

http_test!(ssrf_dual_stack_proxy_retains_and_filters_addresses_for_local_address, {
  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
  let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

  let origin = spawn_keep_alive_server("dual-stack-proxy-ok").await;
  let observed_peer = Arc::new(Mutex::new(None::<IpAddr>));
  let peer_s = Arc::clone(&observed_peer);
  let fwd_proxy = spawn_raw_server(move |mut sock| {
    let peer_s = Arc::clone(&peer_s);
    async move {
      *peer_s.lock().unwrap() = Some(sock.peer_addr().unwrap().ip());
      let mut leftover = Vec::new();
      let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let Ok(url) = Url::parse(target) else { return };
      let addr = format!("{}:{}", url.host_str().unwrap(), url.port_or_known_default().unwrap());
      let mut up = tokio::net::TcpStream::connect(&addr).await.expect("dual-stack fwd proxy connect origin");
      up.write_all(format!("GET {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n", url.path()).as_bytes()).await.unwrap();
      let mut raw = Vec::new();
      up.read_to_end(&mut raw).await.unwrap();
      let _ = sock.write_all(&raw).await;
    }
  })
  .await;

  // Custom SSRF DNS cache returns IPv6 FIRST, then IPv4 for dualstack-proxy.test, and IPv6-only for v6only-proxy.test.
  let dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |host, _port| match host {
    "dualstack-proxy.test" => Ok(vec![v6, v4]),
    "v6only-proxy.test" => Ok(vec![v6]),
    "origin.test" => Ok(vec![v4]),
    other => Err(format!("unexpected host {other}")),
  });

  let (ctx, http) = http_with_ntex(
    HttpConfig::new().block_private_ips(true).allow_loopback(true).proxy(ProxyConfig::http(format!("http://dualstack-proxy.test:{}", fwd_proxy.port()))).local_address(v4),
    NtexTransportConfig::new().workers(1).dns_cache(dns),
  );

  // Even though DNS returned [::1] before 127.0.0.1, filtering retains 127.0.0.1 for IPv4 local_address.
  let target_url = format!("http://origin.test:{}/dual-stack", origin.addr().port());
  assert_eq!(timed(get_text(&http, &target_url), "ssrf dual-stack proxy ipv4 local_address").await, "dual-stack-proxy-ok");
  assert_eq!(*observed_peer.lock().unwrap(), Some(v4));

  // When no SSRF-resolved proxy address matches local_address family, fail fast with family mismatch error.
  let err_mismatch =
    timed(http.get(&target_url).proxy(ProxyConfig::http(format!("http://v6only-proxy.test:{}", fwd_proxy.port()))).send(), "ssrf ipv6-only proxy vs ipv4 local_address").await.unwrap_err();
  assert_err_code(&err_mismatch, HttpErrorCode::NetworkError);
  assert!(err_mismatch.message().contains("local_address"), "expected local_address mismatch error, got: {}", err_mismatch.message());

  ctx.fiber().dispose().await.unwrap();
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

  // 3. Proxy CONNECT responses (ConnectCodec -> scan_h1_framing): Unicode and VT/FF Content-Length padding rejected with ProtocolError, valid SP/HTAB passes framing.
  #[cfg(feature = "tls")]
  {
    for ws in BAD_WS {
      for leading in [true, false] {
        let mut raw = b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: ".to_vec();
        if leading {
          raw.extend_from_slice(ws);
          raw.extend_from_slice(b"0");
        } else {
          raw.extend_from_slice(b"0");
          raw.extend_from_slice(ws);
        }
        raw.extend_from_slice(b"\r\n\r\n");
        let bp = spawn_stalling_server(raw, None).await;
        let (c, h) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(bp.url())));
        let err = timed(h.get("https://localhost:443/p").connect_timeout(2_000).send(), "bad connect cl ows").await.unwrap_err();
        assert_err_code(&err, HttpErrorCode::ProtocolError);
        c.fiber().dispose().await.unwrap();
      }
    }

    let ok_proxy = spawn_raw_once_server(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: \t 0 \t\r\n\r\n".to_vec()).await;
    let (c, h) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(ok_proxy.url())));
    let err = timed(h.get("https://localhost:443/p").connect_timeout(2_000).send(), "valid connect cl ows").await.unwrap_err();
    assert_err_code_msg(&err, HttpErrorCode::NetworkError, "HTTP 407");
    c.fiber().dispose().await.unwrap();
  }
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

http_test!(async_dns_resolver_http_https_proxy_port0_and_static_override_precedence, {
  let srv_a = RouteServer::new().fallback(|_| RouteAction::ok_close(b"backend-a")).spawn().await;
  let srv_b = RouteServer::new().fallback(|_| RouteAction::ok_close(b"backend-b")).spawn().await;
  let fwd_proxy = spawn_forward_proxy(false).await;

  // Custom async resolver maps:
  // - direct-port0.cordis.test -> 127.0.0.1:0 (port 0 substitutes URL port)
  // - direct-custom.cordis.test -> srv_a.addr() (explicit non-zero port overrides URL default port 80)
  // - proxy.cordis.test -> 127.0.0.1:0 (port 0 substitutes proxy URL port)
  // - localhost -> 127.0.0.1:0 (for HTTPS cert SAN match)
  // - overridden.cordis.test -> srv_a.addr() (should be shadowed by static resolve_overrides -> srv_b)
  let (resolver, calls) = MapAsyncDnsResolver::new([
    ("direct-port0.cordis.test", vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]),
    ("direct-custom.cordis.test", vec![srv_a.addr()]),
    ("proxy.cordis.test", vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]),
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

  // 5. Forward HTTP proxy hostname resolved through custom async DnsResolver (with block_private_ips=false)
  let http_proxied = http.extend(HttpConfig::new().proxy(ProxyConfig::http(format!("http://proxy.cordis.test:{}", fwd_proxy.server.port()))));
  assert_eq!(timed(get_text(&http_proxied, &srv_a.url_for("/via-proxy")), "forward proxy via async dns").await, "backend-a");
  assert_eq!(fwd_proxy.hits.load(Ordering::SeqCst), 1);

  // 6. Direct HTTPS and CONNECT HTTPS proxy via custom async DnsResolver
  #[cfg(feature = "tls")]
  {
    let tls_srv = spawn_tls_keep_alive_server("tls-async-dns").await;
    let http_tls = http.extend(HttpConfig::new().tls(test_tls_config()));
    assert_eq!(timed(get_text(&http_tls, &format!("https://localhost:{}/direct-tls", tls_srv.port())), "direct https via async dns").await, "tls-async-dns");

    let (connect_proxy, seen) = spawn_connect_proxy(None).await;
    let (proxy_res, proxy_calls) = MapAsyncDnsResolver::new([("connect-proxy.cordis.test", vec![connect_proxy.addr()])]);
    let http_connect = http_tls.extend(HttpConfig::new().dns_resolver(proxy_res).proxy(ProxyConfig::https("http://connect-proxy.cordis.test:8080")));
    assert_eq!(timed(get_text(&http_connect, &format!("https://localhost:{}/connect-tls", tls_srv.port())), "connect proxy via async dns").await, "tls-async-dns");
    assert_eq!(proxy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(seen.lock().unwrap().len(), 1);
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

#[test]
fn proxy_custom_headers_builders_validation_redaction_serde_and_auth_digest() {
  use cordis_http::ResolvedProxy;
  use zeroize::Zeroize;

  let mut cfg = ProxyConfig::http("http://user:url-secret@proxy.local:8080")
    .with_https_proxy("http://proxy.local:8443")
    .header("X-Proxy-Region", "us-east")
    .headers([("X-Proxy-Trace", "trace-123"), ("X-Proxy-Tag", "alpha")])
    .custom_http_auth("Bearer initial-token")
    .custom_http_auth("Bearer final-secret-token");

  assert_eq!(
    cfg.headers,
    vec![
      ("X-Proxy-Region".into(), "us-east".into()),
      ("X-Proxy-Trace".into(), "trace-123".into()),
      ("X-Proxy-Tag".into(), "alpha".into()),
      ("Proxy-Authorization".into(), "Bearer final-secret-token".into()),
    ]
  );

  // Debug redaction on ProxyConfig and ResolvedProxy
  let cfg_dbg = format!("{cfg:?}");
  assert!(cfg_dbg.contains("X-Proxy-Region") && cfg_dbg.contains("Proxy-Authorization") && cfg_dbg.contains("[REDACTED]"));
  assert!(!cfg_dbg.contains("us-east") && !cfg_dbg.contains("trace-123") && !cfg_dbg.contains("final-secret-token") && !cfg_dbg.contains("url-secret"));

  let url_http = Url::parse("http://example.com/resource").unwrap();
  let mut resolved = cfg.resolve_for(&url_http).unwrap().unwrap();
  assert_eq!(resolved.headers().len(), 4);
  assert_eq!(resolved.headers()[0].0, "X-Proxy-Region");
  assert_eq!(resolved.headers()[0].1.as_str(), "us-east");
  assert!(resolved.has_custom_proxy_auth());
  let rp_dbg = format!("{resolved:?}");
  assert!(rp_dbg.contains("X-Proxy-Region") && rp_dbg.contains("Proxy-Authorization") && rp_dbg.contains("[REDACTED]"));
  assert!(!rp_dbg.contains("us-east") && !rp_dbg.contains("trace-123") && !rp_dbg.contains("final-secret-token") && !rp_dbg.contains("url-secret"));

  // Serde JSON round-trip and config_schema validation
  #[cfg(feature = "json")]
  {
    let j = serde_json::to_string(&cfg).unwrap();
    let rt: ProxyConfig = serde_json::from_str(&j).unwrap();
    assert_eq!(rt, cfg);
    let legacy: ProxyConfig = serde_json::from_str(r#"{"http_proxy":"http://proxy.local:8080"}"#).unwrap();
    assert!(legacy.headers.is_empty());

    let http_cfg = HttpConfig::default().proxy(cfg.clone());
    let jv = serde_json::to_value(&http_cfg).unwrap();
    assert!(cordis_http::config_schema().validate(&json_to_cv(&jv)).is_ok());
  }

  // Validation: CRLF, NUL, invalid token/value, hop-by-hop headers, and sensitive end-to-end headers
  let bad_cases = [
    ("", "value"),
    ("Bad Name", "value"),
    ("X-Bad\r\nInjected", "value"),
    ("X-Good", "val\r\nInjected: evil"),
    ("X-Good", "val\nInjected: evil"),
    ("X-Good", "val\0nul"),
    ("Connection", "close"),
    ("connection", "keep-alive"),
    ("Proxy-Connection", "keep-alive"),
    ("proxy-connection", "close"),
    ("Keep-Alive", "timeout=5"),
    ("TE", "trailers"),
    ("Trailer", "X-Checksum"),
    ("Upgrade", "websocket"),
    ("Transfer-Encoding", "chunked"),
    ("transfer-encoding", "chunked"),
    ("Host", "evil.example"),
    ("host", "evil.example"),
    ("Content-Length", "0"),
    ("content-length", "42"),
    ("Authorization", "Bearer secret"),
    ("authorization", "Basic dXNlcjpwYXNz"),
    ("Cookie", "session=evil"),
    ("cookie", "sid=123"),
  ];
  for (k, v) in bad_cases {
    let bad = ProxyConfig::http("http://proxy.local:8080").header(k, v);
    let err_cfg = validate_http_config(&HttpConfig::default().proxy(bad.clone())).unwrap_err();
    assert_eq!(err_cfg.path, "proxy.headers", "expected proxy.headers path for ({k:?}, {v:?})");
    assert!(!err_cfg.message.contains("evil"), "error must not leak header value");
    let err_res = bad.resolve_for(&url_http).unwrap_err();
    assert_err_code(&err_res, HttpErrorCode::ConfigError);
    let err_with = ResolvedProxy::from_url("http://proxy.local:8080").unwrap().with_headers([(k, v)]).unwrap_err();
    assert_err_code(&err_with, HttpErrorCode::ConfigError);
  }

  // ResolvedProxy::with_headers validates, updates auth_digest & has_custom_proxy_auth, and preserves Arc sharing
  let base_rp = ResolvedProxy::from_url("http://u:p@proxy.local:8080").unwrap();
  assert!(!base_rp.has_custom_proxy_auth());
  let with_rp = base_rp.clone().with_headers([("Proxy-Region", "eu-west"), ("Proxy-Authorization", "Bearer custom")]).unwrap();
  assert!(with_rp.has_custom_proxy_auth());
  assert_eq!(with_rp.headers().len(), 2);
  assert_ne!(base_rp.auth_digest(), with_rp.auth_digest());
  assert_eq!(base_rp.headers().len(), 0);

  // TLS_PROXY bypass when headers are non-empty
  let plain_cfg = ProxyConfig::http("http://cached-proxy.local:8080");
  let hdr_cfg = ProxyConfig::http("http://cached-proxy.local:8080").header("X-Key", "v1");
  let rp_plain_1 = plain_cfg.resolve_for(&url_http).unwrap().unwrap();
  let rp_hdr = hdr_cfg.resolve_for(&url_http).unwrap().unwrap();
  let rp_plain_2 = plain_cfg.resolve_for(&url_http).unwrap().unwrap();
  assert!(rp_plain_1.headers().is_empty() && rp_plain_2.headers().is_empty());
  assert_eq!(rp_hdr.headers().len(), 1);
  assert_eq!(rp_hdr.headers()[0].1.as_str(), "v1");

  // auth_digest pool isolation: case-insensitive names, differing values, delimiter safety
  let d_plain = ResolvedProxy::from_url("http://proxy.local:8080").unwrap().auth_digest();
  assert!(d_plain.is_none());
  let d_upper = ProxyConfig::http("http://proxy.local:8080").header("X-Proxy-Token", "abc").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  let d_lower = ProxyConfig::http("http://proxy.local:8080").header("x-proxy-token", "abc").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  let d_diff_val = ProxyConfig::http("http://proxy.local:8080").header("x-proxy-token", "xyz").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  assert!(d_upper.is_some() && d_upper == d_lower && d_upper != d_diff_val);
  let d_delim_a = ProxyConfig::http("http://proxy.local:8080").header("a", "bc").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  let d_delim_b = ProxyConfig::http("http://proxy.local:8080").header("ab", "c").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  assert_ne!(d_delim_a, d_delim_b);
  let d_url_auth = ProxyConfig::http("http://u:p@proxy.local:8080").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  let d_custom_auth = ProxyConfig::http("http://u:p@proxy.local:8080").custom_http_auth("Bearer tok").resolve_for(&url_http).unwrap().unwrap().auth_digest();
  assert_ne!(d_url_auth, d_custom_auth);

  // Zeroize clears headers and auth_digest on both ProxyConfig and ResolvedProxy
  cfg.zeroize();
  assert!(cfg.headers.is_empty());
  resolved.zeroize();
  assert!(resolved.headers().is_empty() && resolved.auth_digest().is_none() && !resolved.has_custom_proxy_auth());
  assert_err_code(&resolved.with_headers([("Proxy-Tag", "v1")]).unwrap_err(), HttpErrorCode::ConfigError);
}

#[test]
fn resolved_proxy_zeroize_on_drop_runs_cleanly_across_variants() {
  use cordis_http::ResolvedProxy;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  const fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<ResolvedProxy>();
  assert!(std::mem::needs_drop::<ResolvedProxy>());

  let target = Url::parse("http://example.com/resource").unwrap();

  // Custom proxy headers + HTTP authorization + shared Arc handle lifecycle
  let mut with_headers = ProxyConfig::http("http://alice:secret@proxy.local:8080").header("X-Proxy-Secret", "tok-1").resolve_for(&target).unwrap().unwrap();
  let shared_clone = with_headers.clone();
  assert_eq!(with_headers, shared_clone);
  assert!(with_headers.authorization().is_some() && with_headers.headers().len() == 1);
  with_headers.zeroize();
  assert!(with_headers.authorization().is_none() && with_headers.headers().is_empty() && with_headers.auth_digest().is_none());
  // Cloned handle remains valid until its own drop zeroizes the inner Arc allocation
  assert!(shared_clone.authorization().is_some() && shared_clone.headers().len() == 1 && shared_clone.auth_digest().is_some());
  drop(with_headers);
  drop(shared_clone);

  // HTTP proxy authorization with empty headers
  let http_auth = ResolvedProxy::from_url("http://bob:secret2@proxy.local:8080").unwrap();
  assert!(http_auth.authorization().is_some() && http_auth.headers().is_empty());
  drop(http_auth);

  // SOCKS5 auth with empty headers
  let socks_auth = ResolvedProxy::from_url("socks5h://socksuser:sockspass@proxy.local:1080").unwrap();
  assert!(socks_auth.auth_digest().is_some() && socks_auth.headers().is_empty());
  drop(socks_auth);

  // Unauthenticated proxy with empty headers
  let plain = ResolvedProxy::from_url("http://proxy.local:8080").unwrap();
  assert!(plain.authorization().is_none() && plain.headers().is_empty());
  drop(plain);

  // Explicit zeroize() followed by Drop is idempotent
  let mut explicit = ProxyConfig::http("http://carol:secret3@proxy.local:8080").header("X-Proxy-Key", "tok-2").resolve_for(&target).unwrap().unwrap();
  explicit.zeroize();
  assert!(explicit.authorization().is_none() && explicit.headers().is_empty() && explicit.auth_digest().is_none());
  drop(explicit);
}

http_test!(proxy_custom_headers_http_https_connect_redirect_and_socks_isolation, {
  // 1. Plain-HTTP forward proxy: delivers custom headers + custom_http_auth (suppressing URL Basic auth),
  //    does NOT leak proxy headers across redirect to a no_proxy origin, and avoids duplicate Proxy-Authorization.
  let direct_seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
  let direct_seen_s = Arc::clone(&direct_seen);
  let direct_origin = spawn_raw_server(move |mut sock| {
    let seen = Arc::clone(&direct_seen_s);
    async move {
      let mut leftover = Vec::new();
      if let Some((_rl, hdrs, _)) = read_http_request(&mut sock, &mut leftover).await {
        seen.lock().unwrap().push(hdrs);
        let _ = write_http_ok(&mut sock, b"direct-no-proxy-ok", false).await;
      }
    }
  })
  .await;

  let redir_loc = format!("http://127.0.0.1:{}/final", direct_origin.port());
  let proxied_origin = RouteServer::new()
    .route("/start", {
      let loc = redir_loc.clone();
      move |_| RouteAction::raw(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), false)
    })
    .route("/echo", |_| RouteAction::ok_close(b"proxied-ok"))
    .spawn()
    .await;

  let fwd_seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
  let fwd_seen_s = Arc::clone(&fwd_seen);
  let fwd_proxy = spawn_raw_server(move |mut sock| {
    let seen = Arc::clone(&fwd_seen_s);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, headers, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
      seen.lock().unwrap().push(headers);
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let Ok(url) = Url::parse(target) else { return };
      let addr = format!("{}:{}", url.host_str().unwrap(), url.port_or_known_default().unwrap());
      let Ok(mut up) = tokio::net::TcpStream::connect(&addr).await else { return };
      let pq = url.query().map_or_else(|| url.path().to_owned(), |q| format!("{}?{q}", url.path()));
      let _ = up.write_all(format!("GET {pq} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).await;
      let mut raw = Vec::new();
      let _ = up.read_to_end(&mut raw).await;
      let _ = sock.write_all(&raw).await;
    }
  })
  .await;

  let proxy_cfg = ProxyConfig::http(format!("http://urluser:urlpass@127.0.0.1:{}", fwd_proxy.port()))
    .with_no_proxy(format!("127.0.0.1:{}", direct_origin.port()))
    .header("Proxy-Trace", "trace-fwd-1")
    .header("X-Proxy-Secret", "never-leak-over-plain-http")
    .custom_http_auth("Bearer fwd-bearer-token");
  let (ctx, http) = single_worker_http(HttpConfig::new().proxy(proxy_cfg));

  let body = timed(get_text(&http, &proxied_origin.url_for("/start")), "plain http proxy redirect to no_proxy").await;
  assert_eq!(body, "direct-no-proxy-ok");
  {
    let f = fwd_seen.lock().unwrap();
    assert_eq!(f.len(), 1);
    assert!(f[0].iter().any(|(k, v)| k == "proxy-trace" && v == "trace-fwd-1"), "explicit Proxy-* hop header must reach plain HTTP proxy");
    assert!(!f[0].iter().any(|(k, _)| k == "x-proxy-secret"), "non-Proxy-* custom proxy header must not be sent on plain HTTP proxy requests");
    let auths: Vec<&str> = f[0].iter().filter(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str()).collect();
    assert_eq!(auths, vec!["Bearer fwd-bearer-token"], "custom_http_auth must suppress URL Basic auth");
  }
  {
    let d = direct_seen.lock().unwrap();
    assert_eq!(d.len(), 1);
    assert!(!d[0].iter().any(|(k, _)| k == "proxy-trace"), "proxy header must not leak to no_proxy redirect target");
    assert!(!d[0].iter().any(|(k, _)| k == "x-proxy-secret"), "custom proxy header must not leak to no_proxy redirect target");
    assert!(!d[0].iter().any(|(k, _)| k == "proxy-authorization"), "Proxy-Authorization must not leak to no_proxy redirect target");
  }

  // Explicit request-level Proxy-Authorization must not be duplicated by ProxyConfig.custom_http_auth or URL userinfo
  let body2 = timed(http.get(proxied_origin.url_for("/echo")).header("Proxy-Authorization", "Bearer req-explicit").send(), "explicit req proxy-auth").await.unwrap().text().await.unwrap();
  assert_eq!(body2, "proxied-ok");
  {
    let f = fwd_seen.lock().unwrap();
    assert_eq!(f.len(), 2);
    let auths: Vec<&str> = f[1].iter().filter(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str()).collect();
    assert_eq!(auths, vec!["Bearer req-explicit"]);
  }
  ctx.fiber().dispose().await.unwrap();

  // 2. HTTPS CONNECT proxy: delivers custom proxy headers + custom_http_auth (suppressing URL Basic auth),
  //    does NOT leak proxy headers to the TLS origin, and isolates pooled tunnels by proxy headers.
  #[cfg(feature = "tls")]
  {
    let origin_seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let origin_seen_s = Arc::clone(&origin_seen);
    let tls_origin = spawn_tls_raw_server(build_default_tls_server_config(), move |tls_io| {
      use std::io::Read as _;
      let mut buf = Vec::new();
      let mut chunk = [0u8; 4096];
      loop {
        let Ok(n @ 1..) = tls_io.read(&mut chunk) else { return };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          let head = String::from_utf8_lossy(&buf[..pos]);
          let hdrs: Vec<(String, String)> = head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect();
          origin_seen_s.lock().unwrap().push(hdrs);
          let _ = tls_io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\norigin-tls");
          let _ = tls_io.flush();
          return;
        }
      }
    })
    .await;

    let connect_seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let connect_seen_s = Arc::clone(&connect_seen);
    let connect_proxy = spawn_raw_server(move |mut sock| {
      let seen = Arc::clone(&connect_seen_s);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
        let mut parts = req_line.split_whitespace();
        if parts.next() != Some("CONNECT") {
          return;
        }
        let authority = parts.next().unwrap_or("");
        seen.lock().unwrap().push(headers);
        let Ok(mut up) = tokio::net::TcpStream::connect(authority).await else { return };
        let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
      }
    })
    .await;

    let (ctx_tls, http_tls) = single_worker_http(HttpConfig::new().tls(test_tls_config()));
    let target_url = format!("https://localhost:{}/secret", tls_origin.port());
    let p_a = ProxyConfig::https(format!("http://urluser:urlpass@127.0.0.1:{}", connect_proxy.port())).header("X-Proxy-Tenant", "tenant-a").custom_http_auth("Bearer connect-token-a");
    let p_b = ProxyConfig::https(format!("http://urluser:urlpass@127.0.0.1:{}", connect_proxy.port())).header("X-Proxy-Tenant", "tenant-b").custom_http_auth("Bearer connect-token-b");

    let r_a = timed(http_tls.get(&target_url).proxy(p_a).send(), "https connect custom headers A").await.unwrap().text().await.unwrap();
    let r_b = timed(http_tls.get(&target_url).proxy(p_b).send(), "https connect custom headers B").await.unwrap().text().await.unwrap();
    assert_eq!((r_a.as_str(), r_b.as_str()), ("origin-tls", "origin-tls"));

    {
      let cs = connect_seen.lock().unwrap();
      assert_eq!(cs.len(), 2, "differing proxy headers must isolate CONNECT pool connections");
      assert!(cs[0].iter().any(|(k, v)| k == "x-proxy-tenant" && v == "tenant-a"));
      let auths_a: Vec<&str> = cs[0].iter().filter(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str()).collect();
      assert_eq!(auths_a, vec!["Bearer connect-token-a"], "CONNECT custom_http_auth must suppress URL Basic auth");
      assert!(cs[1].iter().any(|(k, v)| k == "x-proxy-tenant" && v == "tenant-b"));
      let auths_b: Vec<&str> = cs[1].iter().filter(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str()).collect();
      assert_eq!(auths_b, vec!["Bearer connect-token-b"]);
    }
    {
      let os = origin_seen.lock().unwrap();
      assert_eq!(os.len(), 2);
      for hdrs in os.iter() {
        assert!(!hdrs.iter().any(|(k, _)| k == "x-proxy-tenant"), "CONNECT proxy header must not leak to TLS origin");
        assert!(!hdrs.iter().any(|(k, _)| k == "proxy-authorization"), "CONNECT Proxy-Authorization must not leak to TLS origin");
      }
    }
    ctx_tls.fiber().dispose().await.unwrap();
  }

  // 3. SOCKS5 proxy: ignores HTTP proxy headers and does NOT leak them to the origin server.
  let socks_origin_seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
  let socks_origin_seen_s = Arc::clone(&socks_origin_seen);
  let socks_origin = spawn_raw_server(move |mut sock| {
    let seen = Arc::clone(&socks_origin_seen_s);
    async move {
      let mut leftover = Vec::new();
      if let Some((_rl, hdrs, _)) = read_http_request(&mut sock, &mut leftover).await {
        seen.lock().unwrap().push(hdrs);
        let _ = write_http_ok(&mut sock, b"socks-origin-ok", false).await;
      }
    }
  })
  .await;

  let socks_proxy = spawn_minimal_socks5_relay().await;

  let socks_cfg = ProxyConfig::all(format!("socks5://127.0.0.1:{}", socks_proxy.port())).header("X-Proxy-Only", "never-leak-over-socks").custom_http_auth("Bearer never-leak-over-socks");
  let (ctx_s, http_s) = single_worker_http(HttpConfig::new().proxy(socks_cfg));
  let s_body = timed(get_text(&http_s, &socks_origin.url_for("/socks")), "socks proxy non-leakage").await;
  assert_eq!(s_body, "socks-origin-ok");
  {
    let seen = socks_origin_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].iter().any(|(k, _)| k == "x-proxy-only"), "HTTP proxy header must not leak over SOCKS");
    assert!(!seen[0].iter().any(|(k, _)| k == "proxy-authorization"), "HTTP Proxy-Authorization must not leak over SOCKS");
  }
  ctx_s.fiber().dispose().await.unwrap();
});

http_test!(http_and_connect_proxy_enforce_ssrf_blocklist_on_pinned_addrs, {
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let hits_s = Arc::clone(&proxy_hits);
  let origin = spawn_http_sync(|_req| ok_text(b"proxied-loopback-ok".to_vec())).await;
  let http_proxy = spawn_raw_server(move |mut sock| {
    let hits = Arc::clone(&hits_s);
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, _hdrs, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
      hits.fetch_add(1, Ordering::SeqCst);
      if req_line.starts_with("CONNECT ") {
        let mut parts = req_line.split_whitespace();
        let _ = parts.next();
        let authority = parts.next().unwrap_or("");
        if let Ok(mut up) = tokio::net::TcpStream::connect(authority).await {
          let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
          let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
        }
      } else {
        let _ = write_http_ok(&mut sock, b"proxied-loopback-ok", false).await;
      }
    }
  })
  .await;

  let proxy_cfg = ProxyConfig::all(format!("http://127.0.0.1:{}", http_proxy.port()));
  let (ctx, http) = single_worker_http(HttpConfig::new().proxy(proxy_cfg.clone()).block_private_ips(true).allow_loopback(false));

  // 1. HTTP forward proxy: pinned private IP is blocked before contacting proxy.
  let err_priv = timed(http.get("http://public.example/secret").pinned_addrs(vec![SocketAddr::from(([10, 0, 0, 1], 80))]).send(), "http proxy pinned private ip").await.unwrap_err();
  assert_ssrf_blocked(&err_priv);

  // 2. HTTP forward proxy: pinned loopback IP is blocked when allow_loopback=false.
  let err_lb = timed(http.get("http://public.example/loopback").pinned_addrs(vec![origin.addr()]).send(), "http proxy pinned loopback denied").await.unwrap_err();
  assert_ssrf_blocked(&err_lb);

  // 3. HTTP forward proxy: mixed pinned list [public, private] is rejected if ANY address is blocked.
  let err_mixed =
    timed(http.get("http://public.example/mixed").pinned_addrs(vec![SocketAddr::from(([93, 184, 216, 34], 80)), SocketAddr::from(([192, 168, 1, 10], 80))]).send(), "http proxy mixed pinned addrs")
      .await
      .unwrap_err();
  assert_ssrf_blocked(&err_mixed);
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 0, "blocked pinned HTTP proxy requests must never reach the proxy");

  // 4. HTTP forward proxy: pinned loopback IP succeeds when allow_loopback=true.
  let ok_body =
    timed(http.get("http://public.example/loopback-ok").allow_loopback(true).pinned_addrs(vec![origin.addr()]).send(), "http proxy pinned loopback allowed").await.unwrap().text().await.unwrap();
  assert_eq!(ok_body, "proxied-loopback-ok");
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

  ctx.fiber().dispose().await.unwrap();

  // 5. HTTPS CONNECT proxy: pinned private, loopback (denied/allowed), and mixed pinned lists.
  #[cfg(feature = "tls")]
  {
    let tls_origin = spawn_tls_keep_alive_server("connect-loopback-ok").await;
    let connect_hits = Arc::new(AtomicUsize::new(0));
    let ch_s = Arc::clone(&connect_hits);
    let connect_proxy = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&ch_s);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _hdrs, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
        hits.fetch_add(1, Ordering::SeqCst);
        let mut parts = req_line.split_whitespace();
        if parts.next() != Some("CONNECT") {
          return;
        }
        let authority = parts.next().unwrap_or("");
        let Ok(mut up) = tokio::net::TcpStream::connect(authority).await else { return };
        let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
      }
    })
    .await;

    let (ctx_t, http_t) =
      single_worker_http(HttpConfig::new().tls(test_tls_config()).proxy(ProxyConfig::https(format!("http://127.0.0.1:{}", connect_proxy.port()))).block_private_ips(true).allow_loopback(false));

    let c_priv = timed(http_t.get("https://localhost/secret").pinned_addrs(vec![SocketAddr::from(([10, 0, 0, 2], 443))]).send(), "connect proxy pinned private").await.unwrap_err();
    assert_ssrf_blocked(&c_priv);

    let c_lb = timed(http_t.get("https://localhost/loopback").pinned_addrs(vec![tls_origin.addr()]).send(), "connect proxy pinned loopback denied").await.unwrap_err();
    assert_ssrf_blocked(&c_lb);

    let c_mixed =
      timed(http_t.get("https://localhost/mixed").pinned_addrs(vec![SocketAddr::from(([93, 184, 216, 34], 443)), SocketAddr::from(([172, 16, 0, 5], 443))]).send(), "connect proxy mixed pinned addrs")
        .await
        .unwrap_err();
    assert_ssrf_blocked(&c_mixed);
    assert_eq!(connect_hits.load(Ordering::SeqCst), 0, "blocked pinned CONNECT requests must never reach the proxy");

    let c_ok = timed(http_t.get(format!("https://localhost:{}/ok", tls_origin.port())).allow_loopback(true).pinned_addrs(vec![tls_origin.addr()]).send(), "connect proxy pinned loopback allowed")
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(c_ok, "connect-loopback-ok");
    assert_eq!(connect_hits.load(Ordering::SeqCst), 1);

    ctx_t.fiber().dispose().await.unwrap();
  }
});

http_test!(dynamic_proxy_routing_multi_proxy_no_proxy_headers_and_redirect_hop_reevaluation, {
  use cordis_http::ResolvedProxy;

  // Unit-level ProxyConfig::custom, custom_try, no_proxy bypass, and default header merging.
  let pa = ResolvedProxy::from_url("http://proxy-a.test:8080").unwrap();
  let pb = ResolvedProxy::from_url("http://proxy-b.test:8081").unwrap().with_headers([("Proxy-Authorization", "Basic override")]).unwrap();
  let (pa_c, pb_c) = (pa.clone(), pb.clone());
  let cfg = ProxyConfig::custom(move |url| match url.host_str() {
    Some("a.example") => Some(pa_c.clone()),
    Some("b.example") => Some(pb_c.clone()),
    _ => None,
  })
  .with_no_proxy("bypass.example")
  .header("X-Proxy-Default", "global")
  .custom_http_auth("Basic default");

  let r_a = cfg.resolve_for(&Url::parse("http://a.example/x").unwrap()).unwrap().unwrap();
  assert_eq!((r_a.host(), r_a.port()), ("proxy-a.test", 8080));
  assert!(r_a.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("x-proxy-default") && v.as_str() == "global"));
  assert!(r_a.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v.as_str() == "Basic default"));

  // Per-proxy header wins over config default header of the same name.
  let r_b = cfg.resolve_for(&Url::parse("https://b.example/y").unwrap()).unwrap().unwrap();
  assert_eq!((r_b.host(), r_b.port()), ("proxy-b.test", 8081));
  assert!(r_b.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("x-proxy-default") && v.as_str() == "global"));
  assert!(r_b.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("proxy-authorization") && v.as_str() == "Basic override"));

  // Unmatched URL returns direct (None); no_proxy bypasses custom resolver.
  assert!(cfg.resolve_for(&Url::parse("http://direct.example/z").unwrap()).unwrap().is_none());
  assert!(cfg.resolve_for(&Url::parse("http://bypass.example/z").unwrap()).unwrap().is_none());

  // custom_try propagates explicit dynamic errors and string URL parse errors.
  let err_cfg = ProxyConfig::custom_try(|url| if url.host_str() == Some("deny.example") { Err(HttpError::policy_denied("egress denied")) } else { Ok(Some("ftp://invalid-proxy.test:21")) });
  assert_err_code(&err_cfg.resolve_for(&Url::parse("http://deny.example/").unwrap()).unwrap_err(), HttpErrorCode::PolicyDenied);
  assert_err_code(&err_cfg.resolve_for(&Url::parse("http://other.example/").unwrap()).unwrap_err(), HttpErrorCode::ConfigError);

  // End-to-end multi-proxy + redirect-hop egress re-evaluation over real TCP servers:
  // Hop 0 (http://hop0.test/start) -> Proxy A -> 302 to http://hop1.test/mid
  // Hop 1 (http://hop1.test/mid)   -> Proxy B -> 302 to http://127.0.0.1:<direct_port>/final
  // Hop 2 (http://127.0.0.1:<direct_port>/final) -> Direct (None) -> 200 OK
  let direct_hits = Arc::new(AtomicUsize::new(0));
  let dh = Arc::clone(&direct_hits);
  let direct_origin = spawn_raw_reply_server(move |req_line, _, _| {
    dh.fetch_add(1, Ordering::SeqCst);
    http_ok_response(format!("direct:{req_line}").as_bytes(), false)
  })
  .await;
  let final_url = format!("http://127.0.0.1:{}/final", direct_origin.port());

  let proxy_a_hits = Arc::new(AtomicUsize::new(0));
  let pah = Arc::clone(&proxy_a_hits);
  let proxy_a = spawn_raw_reply_server(move |req_line, headers, _| {
    pah.fetch_add(1, Ordering::SeqCst);
    assert!(req_line.contains("http://hop0.test/start"), "proxy A saw unexpected req: {req_line}");
    assert!(headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("proxy-x-route") && v == "custom-hdr"));
    b"HTTP/1.1 302 Found\r\nLocation: http://hop1.test/mid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
  })
  .await;

  let proxy_b_hits = Arc::new(AtomicUsize::new(0));
  let pbh = Arc::clone(&proxy_b_hits);
  let final_loc = final_url.clone();
  let proxy_b = spawn_raw_reply_server(move |req_line, _, _| {
    pbh.fetch_add(1, Ordering::SeqCst);
    assert!(req_line.contains("http://hop1.test/mid"), "proxy B saw unexpected req: {req_line}");
    format!("HTTP/1.1 302 Found\r\nLocation: {final_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
  })
  .await;

  let pa_url = format!("http://127.0.0.1:{}", proxy_a.port());
  let pb_url = format!("http://127.0.0.1:{}", proxy_b.port());
  let dyn_proxy = ProxyConfig::custom(move |url| match url.host_str() {
    Some("hop0.test") => Some(pa_url.clone()),
    Some("hop1.test") => Some(pb_url.clone()),
    _ => None,
  })
  .header("Proxy-X-Route", "custom-hdr");

  let (ctx, http) = single_worker_http(HttpConfig::new().proxy(dyn_proxy).redirect(RedirectMode::Follow));
  let resp = timed(http.get("http://hop0.test/start").send(), "dynamic multi-proxy redirect chain").await.unwrap();
  assert_eq!(resp.status, 200);
  assert!(resp.text().await.unwrap().contains("direct:GET /final"));
  assert_eq!((proxy_a_hits.load(Ordering::SeqCst), proxy_b_hits.load(Ordering::SeqCst), direct_hits.load(Ordering::SeqCst)), (1, 1, 1));

  // Verify dynamic error on a redirect hop aborts the redirect cleanly.
  let pa_url2 = format!("http://127.0.0.1:{}", proxy_a.port());
  let deny_hop1 = ProxyConfig::custom_try(move |url| match url.host_str() {
    Some("hop0.test") => Ok(Some(pa_url2.clone())),
    Some("hop1.test") => Err(HttpError::policy_denied("blocked hop1 egress")),
    _ => Ok(None),
  })
  .header("Proxy-X-Route", "custom-hdr");
  let err = timed(http.get("http://hop0.test/start").proxy(deny_hop1).send(), "dynamic proxy deny on redirect hop").await.unwrap_err();
  assert_err_code(&err, HttpErrorCode::PolicyDenied);

  ctx.fiber().dispose().await.unwrap();
});
