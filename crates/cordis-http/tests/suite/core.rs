use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_http::security::*;
use cordis_http::{
  HeaderPatch, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpHeaders, HttpRequestMeta, HttpResponse, ResolvedRetryPolicy, ResponseBody, RetryConfig, compute_backoff_delay,
  compute_backoff_delay_with_random, from_postcard_bytes, is_valid_http_field_value, is_valid_http_token, mime_type_for_path, resolve_retry_policy, sanitize_header_value, to_postcard_bytes,
  validate_http_config, validate_http_headers,
};
use futures_util::stream;

#[cfg(not(target_arch = "wasm32"))]
use crate::common::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use crate::transport::{ServerKexMode, mtls_config_a, mtls_config_b, spawn_tls_server};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, EventOptions, Service};
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::{
  AbortController, ClientIdentity, DEFAULT_MAX_BODY_BYTES, FetchFuture, FetchInit, Http, HttpFetchEvent, HttpTlsConfig, HttpTransport, ProxyConfig, RedirectMode, RequestBody, RequestConfig,
  parse_retry_after, resolve_url, sanitize_url,
};
#[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
use cordis_http::{NtexHttpTransport, NtexTransportConfig};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use cordis_http::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits};
#[cfg(not(target_arch = "wasm32"))]
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::{Notify, mpsc};
#[cfg(not(target_arch = "wasm32"))]
use url::Url;

#[test]
fn error_codes_predicates_display_and_postcard() {
  type ErrCase = (Option<HttpErrorCode>, Option<(&'static str, bool)>, [bool; 8]);
  let cases: &[ErrCase] = &[
    (Some(HttpErrorCode::Timeout), Some(("TIMEOUT", true)), [true, false, false, false, false, false, false, true]),
    (Some(HttpErrorCode::StatusError), Some(("STATUS_ERROR", false)), [false, true, false, false, false, false, false, false]),
    (Some(HttpErrorCode::RedirectError), Some(("REDIRECT_ERROR", false)), [false, false, true, false, false, false, false, false]),
    (Some(HttpErrorCode::DecodeError), Some(("DECODE_ERROR", false)), [false, false, false, true, false, false, false, false]),
    (Some(HttpErrorCode::NetworkError), Some(("NETWORK_ERROR", true)), [false, false, false, false, true, false, false, true]),
    (Some(HttpErrorCode::ConfigError), Some(("CONFIG_ERROR", false)), [false, false, false, false, false, true, false, false]),
    (Some(HttpErrorCode::Aborted), Some(("ABORTED", false)), [false, false, false, false, false, false, true, false]),
    (None, None, [false; 8]),
  ];
  let preds = |e: &HttpError| [e.is_timeout(), e.is_status(), e.is_redirect(), e.is_decode(), e.is_network(), e.is_config(), e.is_aborted(), e.is_retryable()];
  for &(code, info, exp) in cases {
    if let (Some(c), Some((s, r))) = (code, info) {
      assert_eq!((c.as_str(), c.is_retryable()), (s, r));
      let meta = HttpErrorMeta { code: Some(c), method: Some("GET".into()), url: Some("https://example.com/".into()), status: None, timeout_ms: None };
      assert_eq!(from_postcard_bytes::<HttpErrorMeta>(&to_postcard_bytes(&meta).unwrap()).unwrap(), meta);
    }
    assert_eq!(preds(&HttpError::new("test", code, None, None, None, None, None)), exp);
  }
  for (err, exp) in [
    (HttpError::timeout("GET", "https://example.com", 500), cases[0].2),
    (HttpError::status_error("GET", "https://example.com", 502, "Bad Gateway", None), cases[1].2),
    (HttpError::redirect_error("GET", "https://example.com", "too many redirects"), cases[2].2),
    (HttpError::decode_error("bad json"), cases[3].2),
    (HttpError::network("GET", "https://example.com", "reset", None), cases[4].2),
    (HttpError::config_error("bad header"), cases[5].2),
    (HttpError::invalid_url("not a url"), cases[5].2),
    (HttpError::aborted("cancelled"), cases[6].2),
  ] {
    assert_eq!(preds(&err), exp);
  }
  let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
  let err = HttpError::network("GET", "https://bob:topsecret@api.example.com/v1", "connection refused", Some(Arc::new(io_err)));
  assert_eq!((err.code(), err.url()), (Some(HttpErrorCode::NetworkError), Some("https://api.example.com/v1")));
  let s = err.to_string();
  assert!(s.contains("https://api.example.com/v1") && !s.contains("bob") && !s.contains("topsecret"));
  assert_eq!(&from_postcard_bytes::<HttpErrorMeta>(&to_postcard_bytes(err.meta()).unwrap()).unwrap(), err.meta());
}

fn test_policy(delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool) -> ResolvedRetryPolicy {
  resolve_retry_policy(&RetryConfig::new().max_retries(5).delay(delay).max_delay(max_delay).backoff_factor(backoff_factor).jitter(jitter))
}

#[test]
fn retry_policy_jitter_backoff_and_methods() {
  assert!(resolve_retry_policy(&RetryConfig::new().max_retries(2).delay(100).max_delay(1000).backoff_factor(2.0)).jitter);
  let no_jitter = test_policy(100, 500, 2.0, false);
  assert!(!no_jitter.jitter);
  for (attempt, rand, ms) in [(0, 0.0, 100), (0, 1.0, 100), (1, 0.0, 200), (2, 0.0, 400), (3, 0.0, 500)] {
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, attempt, rand), Duration::from_millis(ms));
  }
  let jittered = test_policy(100, 500, 2.0, true);
  let (lo, hi) = (compute_backoff_delay_with_random(&jittered, 0, 0.0), compute_backoff_delay_with_random(&jittered, 0, 1.0));
  assert!(lo <= hi && hi <= Duration::from_millis(500));
  assert_eq!(compute_backoff_delay_with_random(&test_policy(100, 0, 2.0, true), 0, 1.0), Duration::ZERO);
  assert_eq!(compute_backoff_delay_with_random(&test_policy(0, 500, 2.0, true), 2, 1.0), Duration::ZERO);
  let spread_p = test_policy(50, 1_000, 2.0, true);
  let distinct: BTreeSet<_> = (0..64)
    .map(|_| {
      let d = compute_backoff_delay(&spread_p, 1);
      assert!(d <= spread_p.max_delay);
      d
    })
    .collect();
  assert!(distinct.len() > 4, "expected jittered delays to spread, got {distinct:?}");
  for m in ["GET", "get", "Get", "HEAD", "head", "OPTIONS", "PUT", "DELETE", "DeLeTe"] {
    assert!(no_jitter.allows_method(m));
  }
  for m in ["POST", "post", "PATCH", "CONNECT", "CUSTOM_LONG_HTTP_METHOD_NAME"] {
    assert!(!no_jitter.allows_method(m));
  }
  let custom = resolve_retry_policy(&RetryConfig::new().methods(["post", "VERY_LONG_CUSTOM_RETRY_METHOD"]));
  for m in ["POST", "post", "Post", "VERY_LONG_CUSTOM_RETRY_METHOD", "very_long_custom_retry_method", "Very_Long_Custom_Retry_Method"] {
    assert!(custom.allows_method(m));
  }
  for m in ["GET", "very-long-other-custom-method", "géT"] {
    assert!(!custom.allows_method(m));
  }
}

#[test]
fn ssrf_ip_blocklists_hostnames_and_network_helpers() {
  use cordis_http::{IpRange, is_blocked_hostname_for_policy, is_blocked_ip_for_policy, parse_bracketed_ipv6, split_host_port};
  for raw in [
    "0.0.0.0", "0.255.255.255", "10.0.0.1", "10.255.255.254", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.255.255.254", "169.254.169.254", "172.16.0.1", "172.31.255.254", "192.0.0.0",
    "192.0.0.1", "192.0.0.255", "192.168.0.1", "192.168.255.254", "198.18.0.0", "198.18.0.1", "198.19.255.255", "224.0.0.1", "239.255.255.255", "240.0.0.0", "240.0.0.1", "254.1.2.3",
    "255.255.255.255",
  ] {
    let ip: Ipv4Addr = raw.parse().unwrap();
    assert!(is_private_ipv4(ip) && is_private_ip(IpAddr::V4(ip)), "blocked v4: {ip}");
  }
  for raw in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1", "192.0.1.1", "192.167.255.255", "198.17.255.255", "198.20.0.1", "223.255.255.255"]
  {
    let ip: Ipv4Addr = raw.parse().unwrap();
    assert!(!is_private_ipv4(ip) && !is_private_ip(IpAddr::V4(ip)), "public v4: {ip}");
  }
  for raw in [
    "::", "::1", "fc00::1", "fd12:3456:789a::1", "fe80::1", "febf::1", "fec0::1", "feff::ffff", "ff02::1", "::127.0.0.1", "::169.254.169.254", "::10.0.0.1", "::192.168.1.1", "::ffff:127.0.0.1",
    "::ffff:169.254.169.254", "::ffff:192.0.0.1", "::ffff:198.18.0.1", "::ffff:240.0.0.1", "::ffff:0:127.0.0.1", "::ffff:0:93.184.216.34", "100::", "100::1", "100::ffff:ffff:ffff:ffff",
    "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::93.184.216.34", "64:ff9b:1::1", "64:ff9b:1:abcd::127.0.0.1", "2002:7f00:0001::1", "2002:a9fe:a9fe::1", "2002:5db8:d822::1", "2001::1",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
  ] {
    let ip: Ipv6Addr = raw.parse().unwrap();
    assert!(is_private_ipv6(ip) && is_private_ip(IpAddr::V6(ip)), "blocked v6: {ip}");
  }
  for raw in ["2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946", "::93.184.216.34", "::ffff:93.184.216.34", "100:0:0:1::1", "64:ff9b:2::1", "2001:1::1", "2003::1"] {
    let ip: Ipv6Addr = raw.parse().unwrap();
    assert!(!is_private_ipv6(ip) && !is_private_ip(IpAddr::V6(ip)), "public v6: {ip}");
  }
  for h in ["localhost", "LOCALHOST", "localhost.", "LOCALHOST...", "sub.localhost", "a.b.LOCALHOST."] {
    assert!(is_blocked_hostname(h));
  }
  for h in ["example.com", "localhost.example.com", "notlocalhost", ".localhost"] {
    assert!(!is_blocked_hostname(h));
  }
  assert_eq!((normalize_hostname("Example.COM."), normalize_hostname("[2001:DB8::1]")), ("example.com".into(), "2001:db8::1".into()));
  for (cidr, yes, no) in [
    ("0.0.0.0/0", &["93.184.216.34", "::ffff:93.184.216.34"][..], &["::1"][..]),
    ("10.0.0.1/32", &["10.0.0.1", "::ffff:10.0.0.1"], &["10.0.0.2"]),
    ("::ffff:10.0.0.0/104", &["10.255.0.1", "::ffff:10.255.0.1"], &["11.0.0.1"]),
    ("2001:db8::1/128", &["2001:db8::1"], &["2001:db8::2"]),
  ] {
    let r = IpRange::parse(cidr).unwrap();
    for ip in yes {
      assert!(r.contains(ip.parse().unwrap()));
    }
    for ip in no {
      assert!(!r.contains(ip.parse().unwrap()));
    }
  }
  for bad in ["10.0.0.0/33", "::1/129", "not-an-ip/8"] {
    assert!(IpRange::parse(bad).is_none());
  }
  assert_eq!(parse_bracketed_ipv6("[::1]"), Some(("::1".parse().unwrap(), None)));
  assert_eq!(parse_bracketed_ipv6("[2001:db8::1]:8443"), Some(("2001:db8::1".parse().unwrap(), Some(8443))));
  for bad in ["[::1", "[::1]:abc", "[::1]extra"] {
    assert!(parse_bracketed_ipv6(bad).is_none());
  }
  for (s, exp) in [
    ("example.com", Some(("example.com", None))),
    ("example.com:8080", Some(("example.com", Some(8080)))),
    ("127.0.0.1:443", Some(("127.0.0.1", Some(443)))),
    ("example.com:notaport", None),
    ("2001:db8::1", None),
  ] {
    assert_eq!(split_host_port(s), exp);
  }
  // Policy matrix: (ff, ft, tf, tt) for (allow_lb, block_priv)
  let check_ip_mat = |ips: &[&str], m: [bool; 4], lb: bool| {
    for raw in ips {
      let ip: IpAddr = raw.parse().unwrap();
      assert_eq!(
        (
          is_loopback_ip(ip),
          is_blocked_ip(ip, false),
          is_blocked_ip(ip, true),
          [is_blocked_ip_for_policy(ip, false, false), is_blocked_ip_for_policy(ip, false, true), is_blocked_ip_for_policy(ip, true, false), is_blocked_ip_for_policy(ip, true, true)]
        ),
        (lb, m[1], m[3], m),
        "ip={ip}"
      );
    }
  };
  check_ip_mat(&["0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0", "::0.0.0.0", "64:ff9b::0.0.0.0", "2002:0000:0000::1"], [true, true, true, true], false);
  check_ip_mat(&["127.0.0.1", "127.0.1.1", "127.255.255.254", "::1", "::ffff:127.0.0.1", "::ffff:127.0.0.2", "::ffff:127.255.255.254"], [true, true, false, false], true);
  check_ip_mat(&["::127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001:0:4136:e378:8000:63bf:80ff:fffe"], [true, true, false, true], false);
  check_ip_mat(
    &[
      "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1", "100.64.0.1", "100.127.255.254", "169.254.169.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "198.19.255.254",
      "224.0.0.1", "239.255.255.250", "255.255.255.255", "192.0.0.1", "240.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.1.1", "::ffff:100.64.0.1", "::10.0.0.1",
      "::169.254.169.254", "64:ff9b::10.0.0.1", "64:ff9b::8.8.8.8", "64:ff9b:1::1", "2002:0a00:0001::1", "2002:0808:0808::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::ffff:0:10.0.0.1",
      "::ffff:0:8.8.8.8", "fc00::1", "fd12:3456::1", "fec0::1", "fe80::1", "ff02::1", "100::1", "2001:db8::1",
    ],
    [false, true, false, true],
    false,
  );
  check_ip_mat(&["1.1.1.1", "8.8.8.8", "93.184.216.34", "2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34", "::93.184.216.34"], [false; 4], false);
  for (hosts, m) in [
    (&["", "   ", ".", "...", "[]", "[].", "0.0.0.0", "[::]", "[::]."][..], [true, true, true, true]),
    (&["localhost", "LOCALHOST", "LocalHost.", "localhost...", "api.localhost", "A.B.LOCALHOST.", "127.0.0.1", "[::1]", "[::1].", "[::FFFF:127.0.0.1]"], [true, true, false, false]),
    (
      &["metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "svc.internal", "A.B.INTERNAL..", "printer.local", "MY-HOST.LOCAL.", "10.0.0.1", "[2001:DB8::1]", "[::FFFF:169.254.169.254]"],
      [false, true, false, true],
    ),
    (&["93.184.216.34", "[2001:4860:4860::8888]", "example.com.", "localhost.example.com", "internal.example.com", ".localhost", ".internal", ".local"], [false; 4]),
  ] {
    for &h in hosts {
      assert_eq!(
        [
          is_blocked_hostname_for_policy(h, false, false),
          is_blocked_hostname_for_policy(h, false, true),
          is_blocked_hostname_for_policy(h, true, false),
          is_blocked_hostname_for_policy(h, true, true)
        ],
        m,
        "host={h:?}"
      );
      assert_eq!(is_blocked_hostname(h), m[1], "legacy host={h:?}");
    }
  }
}

mod ssrf_reexport_interop {
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  #[test]
  fn ssrf_reexports_interoperate_with_cordis_integrity() {
    use cordis_integrity::ssrf as integrity_ssrf;

    fn accept_integrity_class(c: integrity_ssrf::IpClass) -> &'static str {
      c.reason()
    }
    fn accept_integrity_policy(p: integrity_ssrf::SsrfIpPolicy, ip: IpAddr) -> bool {
      p.is_blocked(ip)
    }

    let policy_default: cordis_http::SsrfIpPolicy = cordis_http::security::SsrfIpPolicy::DEFAULT;
    let policy_loopback: cordis_http::security::SsrfIpPolicy = cordis_http::SsrfIpPolicy::ALLOW_LOOPBACK;
    let policy_all: cordis_http::SsrfIpPolicy = cordis_http::SsrfIpPolicy::ALLOW_ALL;
    assert_eq!(policy_default, integrity_ssrf::SsrfIpPolicy::default());
    assert_eq!(policy_loopback, integrity_ssrf::SsrfIpPolicy::new(true, true));
    assert_eq!(policy_all, integrity_ssrf::SsrfIpPolicy::new(true, false));

    let cases: &[(&str, cordis_http::IpClass, &str, bool)] = &[
      // IPv4-mapped IPv6
      ("::ffff:127.0.0.1", cordis_http::IpClass::Loopback, "loopback", true),
      ("::ffff:10.0.0.1", cordis_http::IpClass::Private, "private", false),
      ("::ffff:169.254.169.254", cordis_http::IpClass::LinkLocal, "link-local", false),
      ("::ffff:100.64.0.1", cordis_http::IpClass::CarrierGradeNat, "cgnat", false),
      ("::ffff:0.0.0.0", cordis_http::IpClass::Unspecified, "unspecified", false),
      ("::ffff:93.184.216.34", cordis_http::IpClass::Public, "public", false),
      // Loopback
      ("127.0.0.1", cordis_http::IpClass::Loopback, "loopback", true),
      ("127.255.255.254", cordis_http::IpClass::Loopback, "loopback", true),
      ("::1", cordis_http::IpClass::Loopback, "loopback", true),
      // Link-local
      ("169.254.169.254", cordis_http::IpClass::LinkLocal, "link-local", false),
      ("fe80::1", cordis_http::IpClass::LinkLocal, "link-local", false),
      // CGNAT & boundaries
      ("100.64.0.1", cordis_http::IpClass::CarrierGradeNat, "cgnat", false),
      ("100.127.255.254", cordis_http::IpClass::CarrierGradeNat, "cgnat", false),
      ("100.63.255.255", cordis_http::IpClass::Public, "public", false),
      ("100.128.0.0", cordis_http::IpClass::Public, "public", false),
      // Documentation & benchmarking
      ("192.0.2.1", cordis_http::IpClass::Documentation, "documentation", false),
      ("198.51.100.1", cordis_http::IpClass::Documentation, "documentation", false),
      ("203.0.113.1", cordis_http::IpClass::Documentation, "documentation", false),
      ("2001:db8::1", cordis_http::IpClass::Documentation, "documentation", false),
      ("3fff::1", cordis_http::IpClass::Documentation, "documentation", false),
      ("3fff:1000::1", cordis_http::IpClass::Public, "public", false),
      ("198.18.0.1", cordis_http::IpClass::Benchmarking, "benchmarking", false),
      ("198.19.255.254", cordis_http::IpClass::Benchmarking, "benchmarking", false),
      ("2001:2::1", cordis_http::IpClass::Benchmarking, "benchmarking", false),
      ("2001:2:1::1", cordis_http::IpClass::Public, "public", false),
      // Multicast, unspecified, broadcast, discard, reserved, private
      ("224.0.0.1", cordis_http::IpClass::Multicast, "multicast", false),
      ("ff02::1", cordis_http::IpClass::Multicast, "multicast", false),
      ("0.0.0.0", cordis_http::IpClass::Unspecified, "unspecified", false),
      ("::", cordis_http::IpClass::Unspecified, "unspecified", false),
      ("255.255.255.255", cordis_http::IpClass::Broadcast, "broadcast", false),
      ("100::1", cordis_http::IpClass::Discard, "discard", false),
      ("240.0.0.1", cordis_http::IpClass::Reserved, "reserved", false),
      ("fe00::1", cordis_http::IpClass::Reserved, "reserved", false),
      ("10.0.0.1", cordis_http::IpClass::Private, "private", false),
      ("fc00::1", cordis_http::IpClass::Private, "private", false),
      // Public
      ("1.1.1.1", cordis_http::IpClass::Public, "public", false),
      ("93.184.216.34", cordis_http::IpClass::Public, "public", false),
      ("2001:4860:4860::8888", cordis_http::IpClass::Public, "public", false),
      ("2606:2800:220:1:248:1893:25c8:1946", cordis_http::IpClass::Public, "public", false),
    ];

    for &(raw, expected_class, expected_reason, expected_loopback) in cases {
      let ip: IpAddr = raw.parse().unwrap();
      let http_class = cordis_http::classify_ip(ip);
      let integrity_class = integrity_ssrf::classify_ip(ip);
      assert_eq!(http_class, expected_class, "classify_ip({raw})");
      assert_eq!(http_class, integrity_class, "parity classify_ip({raw})");
      assert_eq!(accept_integrity_class(http_class), expected_reason, "reason({raw})");
      assert_eq!(http_class.is_public(), expected_class == cordis_http::IpClass::Public, "is_public({raw})");
      assert_eq!(cordis_http::normalize_ip(ip), integrity_ssrf::normalize_ip(ip), "normalize_ip({raw})");
      assert_eq!(cordis_http::is_private_ip(ip), integrity_ssrf::is_private_ip(ip), "is_private_ip({raw})");
      assert_eq!(cordis_http::is_loopback_ip(ip), expected_loopback, "is_loopback_ip({raw})");
      assert_eq!(cordis_http::is_loopback_ip(ip), integrity_ssrf::is_loopback_ip(ip), "parity is_loopback_ip({raw})");
      match ip {
        IpAddr::V4(v4) => {
          assert_eq!(cordis_http::classify_ipv4(v4), integrity_ssrf::classify_ipv4(v4));
          assert_eq!(cordis_http::is_private_ipv4(v4), integrity_ssrf::is_private_ipv4(v4));
        }
        IpAddr::V6(v6) => {
          assert_eq!(cordis_http::classify_ipv6(v6), integrity_ssrf::classify_ipv6(v6));
          assert_eq!(cordis_http::is_private_ipv6(v6), integrity_ssrf::is_private_ipv6(v6));
        }
      }
      for allow_lb in [false, true] {
        assert_eq!(cordis_http::is_blocked_ip(ip, allow_lb), integrity_ssrf::is_blocked_ip(ip, allow_lb), "is_blocked_ip({raw}, {allow_lb})");
        for block_priv in [false, true] {
          let p = cordis_http::SsrfIpPolicy::new(allow_lb, block_priv);
          let blocked = cordis_http::is_blocked_ip_for_policy(ip, allow_lb, block_priv);
          assert_eq!(blocked, integrity_ssrf::is_blocked_ip_for_policy(ip, allow_lb, block_priv));
          assert_eq!(blocked, accept_integrity_policy(p, ip));
        }
      }
      assert_eq!(policy_default.is_blocked(ip), cordis_http::is_blocked_ip_for_policy(ip, false, true));
      assert_eq!(policy_loopback.is_blocked(ip), cordis_http::is_blocked_ip_for_policy(ip, true, true));
      assert_eq!(policy_all.is_blocked(ip), cordis_http::is_blocked_ip_for_policy(ip, true, false));
    }

    assert_eq!(cordis_http::normalize_ip("::ffff:127.0.0.1".parse().unwrap()), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(cordis_http::normalize_ip("::ffff:93.184.216.34".parse().unwrap()), IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    assert_eq!(cordis_http::normalize_ip("::1".parse().unwrap()), IpAddr::V6(Ipv6Addr::LOCALHOST));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cache_blocks_private_ips_and_allows_loopback_when_configured() {
  let _tls_guard = tls_cache_read_guard().await;
  let cache = SsrfDnsCache::with_config(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) });
  assert!(matches!(cache.resolve_host_port_with_loopback("127.0.0.1", 80, false).await, Err(SsrfError::BlockedIp { .. })));
  assert!(matches!(cache.resolve_host_port_with_loopback("localhost", 80, false).await, Err(SsrfError::BlockedHostname { .. })));
  assert!(matches!(cache.resolve_host_port_with_loopback("169.254.169.254", 80, true).await, Err(SsrfError::BlockedIp { .. })));
  assert_eq!(cache.resolve_host_port_with_loopback("127.0.0.1", 8080, true).await.unwrap(), vec!["127.0.0.1:8080".parse().unwrap()]);
  assert_eq!(cache.resolve_host_port_with_loopback("93.184.216.34", 443, false).await.unwrap(), vec!["93.184.216.34:443".parse().unwrap()]);
}

#[test]
fn headers_override_delta_overlay_retain_and_shared_codec() {
  let (mut empty, mut src) = (HttpHeaders::new(), HttpHeaders::new());
  src.set("content-type", "application/problem+json");
  for (k, v) in [("vary", "Accept-Encoding"), ("vary", "Origin"), ("set-cookie", "a=1; Path=/")] {
    src.append(k, v);
  }
  empty.override_from(&HttpHeaders::new());
  assert!(empty.is_empty());
  empty.override_from(&src);
  assert_eq!((empty.get("content-type"), empty.get_all("vary"), empty.get_all("set-cookie")), (Some("application/problem+json"), vec!["Accept-Encoding", "Origin"], vec!["a=1; Path=/"]));

  let (mut base, mut outer) = (HttpHeaders::new(), HttpHeaders::new());
  base.set("content-type", "application/json");
  base.set("x-keep", "stay");
  for (k, v) in [("vary", "User-Agent"), ("vary", "Accept-Language"), ("set-cookie", "inner=1; Path=/")] {
    base.append(k, v);
  }
  outer.set("Content-Type", "application/vnd.custom+json");
  outer.set("x-added", "new");
  for (k, v) in [("Vary", "Accept-Encoding"), ("Vary", "Origin"), ("Set-Cookie", "outer1=2; Path=/"), ("Set-Cookie", "outer2=3; Path=/")] {
    outer.append(k, v);
  }
  base.override_from(&HttpHeaders::new());
  assert_eq!(base.get("content-type"), Some("application/json"));
  base.override_from(&outer);
  assert_eq!((base.get_all("content-type"), base.get("x-keep"), base.get("x-added")), (vec!["application/vnd.custom+json"], Some("stay"), Some("new")));
  assert_eq!((base.get_all("vary"), base.get_all("set-cookie")), (vec!["Accept-Encoding", "Origin"], vec!["inner=1; Path=/", "outer1=2; Path=/", "outer2=3; Path=/"]));

  // Shared Arc delta overlay
  let mut base = HttpHeaders::new();
  for (k, v) in [("X-Base", "v1"), ("X-Remove", "gone"), ("X-Keep", "stay")] {
    base.set(k, v);
  }
  base.append("X-Multi", "a");
  let (shared_ref, mut overlay) = (base.clone(), base.clone());
  overlay.set("X-Base", "v2");
  overlay.append("X-Multi", "b");
  for (k, exp) in [("X-Remove", Some(vec!["gone".into()])), ("X-Remove", None), ("X-Nonexistent", None)] {
    assert_eq!(overlay.remove(k), exp);
  }
  overlay.set("X-Added", "new");
  overlay.append("X-New-Multi", "m1");
  overlay.append("X-New-Multi", "m2");
  assert_eq!((overlay.remove("X-New-Multi"), overlay.remove("X-New-Multi")), (Some(vec!["m1".into(), "m2".into()]), None));
  assert_eq!((&base, base.len(), base.get("x-base"), base.get_all("x-multi")), (&shared_ref, 4, Some("v1"), vec!["a"]));
  assert!(base.contains("x-remove") && !base.contains("x-added"));
  assert_eq!((overlay.len(), overlay.is_empty(), overlay.contains("x-remove"), overlay.get("x-remove")), (4, false, false, None));
  assert!(overlay.get_all("x-remove").is_empty());
  assert_eq!((overlay.get("X-Base"), overlay.get("x-added"), overlay.get("x-keep"), overlay.get_all("X-Multi")), (Some("v2"), Some("new"), Some("stay"), vec!["a", "b"]));
  overlay.append("X-Remove", "reborn");
  assert_eq!((overlay.get_all("x-remove"), overlay.len()), (vec!["reborn"], 5));
  assert_eq!((overlay.remove("x-remove"), overlay.len()), (Some(vec!["reborn".into()]), 4));
  let mut flat = HttpHeaders::new();
  for (k, v) in [("x-base", "v2"), ("x-keep", "stay"), ("x-added", "new")] {
    flat.set(k, v);
  }
  for v in ["a", "b"] {
    flat.append("x-multi", v);
  }
  assert_eq!((&overlay, &flat), (&flat, &overlay));
  let to_map = |h: &HttpHeaders| {
    h.iter().fold(BTreeMap::<String, Vec<String>>::new(), |mut a, (k, v)| {
      a.entry(k.into()).or_default().push(v.into());
      a
    })
  };
  assert_eq!(to_map(&overlay), to_map(&flat));
  #[cfg(feature = "json")]
  {
    let json = serde_json::to_string(&overlay).unwrap();
    assert!(!json.contains("x-remove"));
    let from_json: HttpHeaders = serde_json::from_str(&json).unwrap();
    assert_eq!((&from_json, &from_json), (&overlay, &flat));
  }
  assert_eq!(from_postcard_bytes::<HttpHeaders>(&to_postcard_bytes(&overlay).unwrap()).unwrap(), overlay);
  for k in ["x-base", "x-multi", "x-keep", "x-added"] {
    assert!(overlay.remove(k).is_some());
  }
  assert_eq!((overlay.is_empty(), overlay.len(), overlay.iter().count(), &overlay), (true, 0, 0, &HttpHeaders::new()));

  // retain_keys + sanitized + shared codec
  let mut rbase = HttpHeaders::new();
  rbase.set_sanitized("X-Keep", "a\r\nb");
  rbase.append_sanitized("X-Keep", "c\0d");
  rbase.set_sanitized("X-Drop-Base", "v");
  rbase.set_sanitized("bad name", "ignored");
  assert_eq!((rbase.get_joined("x-keep").as_deref(), rbase.contains("bad name")), (Some("ab, cd"), false));
  let (_shared, mut rover) = (rbase.clone(), rbase.clone());
  rover.remove("x-drop-base");
  rover.set("x-drop-delta", "tmp");
  rover.set("x-keep-delta", "ok");
  rover.retain_keys(|k| matches!(k, "x-keep" | "x-keep-delta" | "x-drop-base"));
  assert_eq!((rover.len(), rover.contains("x-keep"), rover.contains("x-keep-delta"), rover.contains("x-drop-base"), rover.contains("x-drop-delta"), rbase.len()), (2, true, true, false, false, 2));
  #[cfg(feature = "compression")]
  {
    use cordis_http::{CompressionEncoding, codec};
    let payload = b"cordis-shared-codec-round-trip-".repeat(4096);
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
      let c = codec::compress_bytes(enc, &payload).unwrap();
      assert_eq!(codec::decompress_bytes(enc, &c, None, None).unwrap(), payload);
      assert_eq!(codec::decompress_bytes(enc, &c, Some(1024), None).unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
      assert_eq!(codec::decompress_bytes(enc, &c, None, Some(2)).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
    }
  }
}

#[test]
fn response_content_length_and_status_predicates() {
  assert_eq!(ResponseBody::from_bytes(b"hello".as_slice()).content_length(), Some(5));
  assert_eq!(ResponseBody::from_bytes(Bytes::new()).content_length(), Some(0));
  assert_eq!(ResponseBody::empty().content_length(), None);
  assert_eq!(HttpResponse::new(200, "OK", b"abc".as_slice()).content_length(), Some(3));
  assert_eq!(HttpResponse::new(200, "OK", Bytes::new()).content_length(), Some(0));
  assert_eq!(HttpResponse::empty(204, "No Content").content_length(), None);
  let mut streamed = ResponseBody::from_stream(stream::iter(vec![Ok(Bytes::from_static(b"hi"))]));
  assert_eq!(streamed.content_length(), None);
  streamed.set_declared_content_length(Some(42));
  assert_eq!(streamed.content_length(), Some(42));
  for (statuses, exp) in [
    (&[100, 101, 199][..], [true, false, false, false, false]),
    (&[200, 204, 299], [false, true, false, false, false]),
    (&[300, 302, 399], [false, false, true, false, false]),
    (&[400, 404, 499], [false, false, false, true, false]),
    (&[500, 503, 599], [false, false, false, false, true]),
    (&[99, 600], [false; 5]),
  ] {
    for &st in statuses {
      let r = HttpResponse::empty(st, "");
      assert_eq!([r.is_informational(), r.is_success(), r.is_redirection(), r.is_client_error(), r.is_server_error()], exp);
    }
  }
}

#[tokio::test]
async fn response_error_for_status_ref_chunk_and_into_stream() {
  let _tls_guard = tls_cache_read_guard().await;
  use futures_util::{Stream, StreamExt};
  use std::pin::Pin;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::task::{Context as TaskContext, Poll};

  // error_for_status_ref
  let ok = HttpResponse::new(200, "OK", b"ok-body".as_slice());
  assert_eq!(ok.error_for_status_ref().unwrap().status, 200);
  assert_eq!(ok.text().await.unwrap(), "ok-body");
  let client_err = HttpResponse::new(404, "Not Found", b"missing-item".as_slice())
    .with_url("https://user:secret@api.example.com/items/1")
    .with_meta(HttpRequestMeta { method: "POST".into(), url: "https://user:secret@api.example.com/items/1".into() });
  let err = client_err.error_for_status_ref().unwrap_err();
  assert_eq!((err.code(), err.status(), err.method(), err.url(), err.response().is_none()), (Some(HttpErrorCode::StatusError), Some(404), Some("POST"), Some("https://api.example.com/items/1"), true));
  assert_eq!(client_err.text().await.unwrap(), "missing-item");
  let server_err = HttpResponse::new(502, "Bad Gateway", b"upstream-down".as_slice()).with_url("http://svc.local/api");
  let err5 = server_err.error_for_status_ref().unwrap_err();
  assert_eq!((err5.code(), err5.status(), err5.response().is_none()), (Some(HttpErrorCode::StatusError), Some(502), true));
  assert_eq!(server_err.text().await.unwrap(), "upstream-down");

  // chunk()
  assert_eq!(ResponseBody::empty().chunk().await.unwrap(), None);
  let mut buf = HttpResponse::new(200, "OK", b"hello".as_slice());
  assert_eq!((buf.chunk().await.unwrap(), buf.chunk().await.unwrap(), buf.chunk().await.unwrap()), (Some(Bytes::from_static(b"hello")), None, None));
  let mut multi = HttpResponse::streaming(200, "OK", stream::iter([Ok(Bytes::from_static(b"one")), Ok(Bytes::from_static(b"two")), Ok(Bytes::from_static(b"three"))]));
  for exp in [Some(Bytes::from_static(b"one")), Some(Bytes::from_static(b"two")), Some(Bytes::from_static(b"three")), None] {
    assert_eq!(multi.chunk().await.unwrap(), exp);
  }
  assert_eq!(HttpResponse::new(200, "OK", b"0123456789".as_slice()).with_max_body_bytes(Some(5)).chunk().await.unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  let mut over = HttpResponse::streaming(200, "OK", stream::iter([Ok(Bytes::from_static(b"1234")), Ok(Bytes::from_static(b"5678"))])).with_max_body_bytes(Some(6));
  assert_eq!(over.chunk().await.unwrap(), Some(Bytes::from_static(b"1234")));
  assert_eq!(over.chunk().await.unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert_eq!(over.chunk().await.unwrap(), None);
  let mut cancelled = HttpResponse::streaming(200, "OK", stream::iter([Ok(Bytes::from_static(b"first")), Ok(Bytes::from_static(b"second"))]));
  assert_eq!(cancelled.chunk().await.unwrap(), Some(Bytes::from_static(b"first")));
  cancelled.cancel();
  assert_eq!(cancelled.chunk().await.unwrap(), None);
  let mut errored =
    ResponseBody::from_stream(stream::iter([Ok(Bytes::from_static(b"ok")), Err(HttpError::network("GET", "http://example.com/", "reset", None)), Ok(Bytes::from_static(b"unreachable"))]));
  assert_eq!(errored.chunk().await.unwrap(), Some(Bytes::from_static(b"ok")));
  assert_eq!(errored.chunk().await.unwrap_err().code(), Some(HttpErrorCode::NetworkError));
  assert_eq!(errored.chunk().await.unwrap(), None);

  // into_stream drop tracking
  struct DropStream {
    items: std::collections::VecDeque<Result<Bytes, HttpError>>,
    polls: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
  }
  impl Drop for DropStream {
    fn drop(&mut self) {
      self.dropped.store(true, Ordering::SeqCst);
    }
  }
  impl Stream for DropStream {
    type Item = Result<Bytes, HttpError>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
      self.polls.fetch_add(1, Ordering::SeqCst);
      Poll::Ready(self.items.pop_front())
    }
  }
  let mk = |items: Vec<Result<Bytes, HttpError>>| {
    let (p, d) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    (DropStream { items: items.into(), polls: Arc::clone(&p), dropped: Arc::clone(&d) }, p, d)
  };
  let (ds, polls, dropped) = mk(vec![Ok(Bytes::from_static(b"never-polled"))]);
  let mut body = ResponseBody::from_stream(ds).with_max_body_bytes(Some(5));
  body.set_declared_content_length(Some(10));
  let mut s = body.into_stream();
  assert!(dropped.load(Ordering::SeqCst) && polls.load(Ordering::SeqCst) == 0);
  assert_eq!(s.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert!(s.next().await.is_none());

  let (ds2, polls2, dropped2) = mk(vec![Ok(Bytes::from_static(b"1234")), Ok(Bytes::from_static(b"5678")), Ok(Bytes::from_static(b"extra"))]);
  let mut s2 = HttpResponse::streaming(200, "OK", ds2).with_max_body_bytes(Some(6)).stream();
  assert_eq!(s2.next().await.unwrap().unwrap().as_ref(), b"1234");
  assert!(!dropped2.load(Ordering::SeqCst));
  assert_eq!(s2.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert!(dropped2.load(Ordering::SeqCst) && s2.next().await.is_none() && polls2.load(Ordering::SeqCst) == 2);

  let (ds3, _, dropped3) = mk(vec![Err(HttpError::network("GET", "http://example.com/", "boom", None)), Ok(Bytes::from_static(b"after"))]);
  let mut s3 = HttpResponse::streaming(200, "OK", ds3).stream();
  assert_eq!(s3.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::NetworkError));
  assert!(dropped3.load(Ordering::SeqCst) && s3.next().await.is_none());
}

#[test]
fn header_validators_sanitization_and_mime_types() {
  for v in ["", "text/plain; charset=utf-8", " ", "~", "a\tb", "\t", "café", "日本語", "obs-\u{0080}-text"] {
    assert!(is_valid_http_field_value(v));
  }
  for v in ["\x00", "bad\x00val", "\x08", "\x0B", "\x0C", "\x1F", "\x7F", "ok\r\nX-Injected: 1", "line1\rline2", "line1\nline2"] {
    assert!(!is_valid_http_field_value(v));
  }
  for b in 0u8..=0x7F {
    assert_eq!(is_valid_http_field_value(std::str::from_utf8(&[b]).unwrap()), b == b'\t' || (0x20..=0x7E).contains(&b));
  }
  for ok in ["X-Custom-Header", "content-type", "Accept", "!#$%&'*+-.^_`|~09AZaz"] {
    assert!(is_valid_http_token(ok));
  }
  for bad in [
    "", " ", "X Test", "X\tTest", "X:Test", "X/Test", "X(Test)", "X<Test>", "X=Test", "X?Test", "X@Test", "X[Test]", "X\\Test", "X{Test}", "X\"Test\"", "X,Test", "X;Test", "X\r\nInjected",
    "X\nInjected", "X\0Null", "X\x7fDel", "X-café",
  ] {
    assert!(!is_valid_http_token(bad));
  }
  assert_eq!(validate_http_headers(&[("X-Ok".into(), "value\t1".into()), ("Accept".into(), "*/*".into())]), Ok(()));
  for bad in ["", "Bad Name", "Bad:Name", "Bad\r\nName", "Bad\0Name", "X-é"] {
    assert_eq!(validate_http_headers(&[(bad.into(), "ok".into())]), Err("invalid HTTP header name"));
  }
  for bad in ["ok\r\nX-Evil: 1", "ok\nX-Evil: 1", "ok\rX-Evil: 1", "nul\0byte", "bel\x07char", "bs\x08char", "del\x7fchar", "ctl\x01char", "vt\x0bchar", "ff\x0cchar", "esc\x1bchar"] {
    assert_eq!(validate_http_headers(&[("X-Test".into(), bad.into())]), Err("invalid HTTP header value"));
    let san = sanitize_header_value(bad);
    assert!(is_valid_http_field_value(&san) && !san.contains(['\r', '\n', '\0']));
  }
  assert!(matches!(sanitize_header_value("clean\tvalue"), Cow::Borrowed("clean\tvalue")));
  assert_eq!(sanitize_header_value("a\r\nb\0c\x7fd\x01e\tf").as_ref(), "abcde\tf");
  let mut hdrs = HttpHeaders::new();
  hdrs.set_sanitized("Bad Name", "val");
  hdrs.append_sanitized("Bad\r\nName", "val");
  assert!(hdrs.is_empty());
  hdrs.set_sanitized("X-Safe", "v1\r\nInjected: 1\0");
  hdrs.append_sanitized("X-Safe", "v2\x7f");
  assert_eq!((hdrs.len(), hdrs.get_all("x-safe")), (1, vec!["v1Injected: 1", "v2"]));
  let mut cloned = hdrs.clone();
  cloned.set("x-safe", "mutated");
  cloned.set("x-extra", "added");
  assert_eq!((hdrs.get("x-safe"), hdrs.contains("x-extra"), cloned.get("x-safe"), cloned.get("x-extra")), (Some("v1Injected: 1"), false, Some("mutated"), Some("added")));
  for p in [HeaderPatch::new().set("Bad:Name", "ok"), HeaderPatch::new().set("X-Test", "val\r\nX-Injected: 1"), HeaderPatch::new().append("X-Test", "val\0null"), HeaderPatch::new().omit("Bad Name")] {
    assert!(validate_http_config(&HttpConfig { headers: p, ..Default::default() }).unwrap_err().path.starts_with("headers"));
  }
  let mut h = HttpHeaders::new().with("X-Good", "ok\tvalue").with("X-Empty", "");
  for bad in ["a\r\nb", "a\nb", "a\rb", "a\0b", "a\x01b", "a\x08b", "a\x0bb", "a\x1fb", "a\x7fb"] {
    h.set("X-Bad", bad);
    h.append("X-Bad", bad);
    h.set_str("X-Bad", bad);
    h.append_str("X-Bad", bad);
    h = h.with("X-Bad", bad);
    HeaderPatch::new().set("X-Bad", bad).append("X-Bad", bad).apply_to(&mut h);
    assert!(!h.contains("x-bad"));
    #[cfg(feature = "json")]
    {
      let de: HttpHeaders = serde_json::from_value(serde_json::json!({ "entries": { "x-bad": [bad], "x-ok": ["valid"] } })).unwrap();
      assert!(!de.contains("x-bad") && de.get("x-ok") == Some("valid"));
    }
  }
  assert_eq!((h.get("x-good"), h.get("x-empty")), (Some("ok\tvalue"), Some("")));
  for (path, mime) in [
    ("index.html", "text/html; charset=utf-8"),
    ("INDEX.HTM", "text/html; charset=utf-8"),
    ("STYLE.CSS", "text/css; charset=utf-8"),
    ("bundle.min.js", "text/javascript; charset=utf-8"),
    ("App.MJS", "text/javascript; charset=utf-8"),
    ("data.v1.JSON", "application/json; charset=utf-8"),
    ("notes.MD", "text/plain; charset=utf-8"),
    ("image.SVG", "image/svg+xml"),
    ("path.with.dots/photo.PNG", "image/png"),
    ("PHOTO.JPEG", "image/jpeg"),
    ("font.WOFF2", "font/woff2"),
    ("module.WASM", "application/wasm"),
    ("doc.PDF", "application/pdf"),
    (".hidden.html", "text/html; charset=utf-8"),
    ("dir\\photo.PNG", "image/png"),
  ] {
    assert_eq!(mime_type_for_path(path), mime);
  }
  for path in [
    "archive.tar.gz", "file.unknown", "file.abcdef", "file.pngé", "file.", "noext", "html", "htm", "svg", "js", "mjs", "xml", "css", "dir.v1/svg", "dir.v1\\svg", "dir.html/", "dir.html\\", ".html",
    ".js", "/a/.svg", "",
  ] {
    assert_eq!(mime_type_for_path(path), "application/octet-stream");
  }
}

#[cfg(all(not(target_arch = "wasm32"), not(feature = "tls")))]
http_test!(tls_disabled_rejects_tls_and_allows_plain_http, {
  let err = NtexHttpTransport::with_config(NtexTransportConfig::new().tls(HttpTlsConfig::default())).err().unwrap();
  assert_err_code_msg(&err, HttpErrorCode::ConfigError, "tls");
  let verr = validate_http_config(&HttpConfig::default().tls(HttpTlsConfig::default())).unwrap_err();
  assert!(verr.path == "tls" && verr.message.contains("tls"));
  let transport = single_worker_transport();
  expect_err_code(transport.fetch(Url::parse("https://example.com/").unwrap(), FetchInit::default()).await, HttpErrorCode::ConfigError);
  expect_err_code(transport.fetch(Url::parse("http://127.0.0.1:9/").unwrap(), FetchInit { tls: Some(Arc::new(HttpTlsConfig::default())), ..Default::default() }).await, HttpErrorCode::ConfigError);
  let (_ctx, http) = http_default();
  expect_err_code(http.get("https://example.com/").send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.request("http://127.0.0.1:9/", RequestConfig { config: HttpConfig::default().tls(HttpTlsConfig::default()), ..req() }).await, HttpErrorCode::ConfigError);
  let server = spawn_http_sync(|_| status_resp(200, b"plain-ok".to_vec())).await;
  assert_eq!(get_text(&http, &server.url_for("/hello")).await, "plain-ok");
});

#[cfg(all(not(target_arch = "wasm32"), not(feature = "compression")))]
http_test!(compression_disabled_rejects_encoded_and_allows_identity_or_opt_out, {
  let (_ctx, http) = http_default();
  for enc in ["gzip", "deflate", "br"] {
    let srv = spawn_http_sync(move |_| (200, vec![("Content-Encoding".into(), enc.into())], b"fake".to_vec())).await;
    let err = http.get(srv.url_for("/c")).send().await.unwrap_err();
    assert_err_code_msg(&err, HttpErrorCode::DecodeError, "compression");
  }
  let multi = spawn_http_sync(|_| (200, vec![("Content-Encoding".into(), "gzip".into()), ("Content-Encoding".into(), "br".into())], b"fake".to_vec())).await;
  assert_err_code_msg(&http.get(multi.url_for("/s")).send().await.unwrap_err(), HttpErrorCode::DecodeError, "gzip, br");
  let srv = spawn_http_sync(|req| match req.path.as_str() {
    "/identity" => (200, vec![("Content-Encoding".into(), "identity".into())], b"plain-identity".to_vec()),
    "/raw" => (200, vec![("Content-Encoding".into(), "gzip".into())], b"raw-gzip-payload".to_vec()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  assert_eq!(get_text(&http, &srv.url_for("/identity")).await, "plain-identity");
  assert_eq!(http.get(srv.url_for("/raw")).auto_decompress(false).send().await.unwrap().bytes().await.unwrap().as_ref(), b"raw-gzip-payload");
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(file_and_non_http_schemes_are_rejected_as_unsupported, {
  let (_ctx, http) = http_default();
  for (url, scheme) in [("file:///etc/hosts", "file"), ("FILE:///etc/hosts", "file"), ("ftp://example.com/resource.txt", "ftp")] {
    let err = http.get(url).send().await.unwrap_err();
    assert_err_code_msg(&err, HttpErrorCode::ConfigError, "unsupported URL scheme");
    assert!(err.message().contains(scheme));
    assert_ssrf_blocked(&http.get(url).block_private_ips(true).send().await.unwrap_err());
  }
  assert_err_code_msg(&single_worker_transport().fetch(Url::parse("file:///etc/hosts").unwrap(), FetchInit::default()).await.unwrap_err(), HttpErrorCode::ConfigError, "unsupported URL scheme");
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(basic_get_post_put_patch_delete_head_and_auto_json, {
  let server = spawn_http_sync(|req| match (req.method.as_str(), req.path.as_str()) {
    ("HEAD", _) => (200, vec![("Content-Type".into(), "application/json".into()), ("X-Head-Marker".into(), "present".into())], Vec::new()),
    (_, "/text") => (200, vec![("Content-Type".into(), "text/plain; charset=utf-8".into())], b"hello world".to_vec()),
    (_, "/vnd-json") => (200, vec![("Content-Type".into(), "application/vnd.api+json".into())], br#"{"ok":true}"#.to_vec()),
    _ => ok_json(
      &serde_json::json!({ "method": req.method, "path": req.path, "contentType": req.header("content-type"), "customHeader": req.header("x-test"), "body": String::from_utf8_lossy(&req.body) }),
    ),
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  assert_eq!(get_text(&http, "/text").await, "hello world");
  let json: serde_json::Value = http.get("/echo").header("X-Test", "abc").send().await.unwrap().json().await.unwrap();
  assert_eq!((&json["method"], &json["path"], &json["customHeader"]), (&serde_json::json!("GET"), &serde_json::json!("/echo"), &serde_json::json!("abc")));
  assert_eq!(http.get("/vnd-json").send().await.unwrap().json::<serde_json::Value>().await.unwrap()["ok"], true);
  let posted: serde_json::Value = http.post("/items").json(&serde_json::json!({"a": 1})).send().await.unwrap().json().await.unwrap();
  assert_eq!((&posted["method"], &posted["contentType"], &posted["body"]), (&serde_json::json!("POST"), &serde_json::json!("application/json"), &serde_json::json!(r#"{"a":1}"#)));
  let form: serde_json::Value =
    http.post("/form").body(RequestBody::bytes_with_content_type(Bytes::from_static(b"foo=bar+baz&n=42"), "application/x-www-form-urlencoded")).send().await.unwrap().json().await.unwrap();
  assert_eq!((&form["contentType"], &form["body"]), (&serde_json::json!("application/x-www-form-urlencoded"), &serde_json::json!("foo=bar+baz&n=42")));
  for (rb, m, b) in [(http.put("/r").body(RequestBody::text("up")), "PUT", "up"), (http.patch("/r").body(RequestBody::bytes(b"bin".as_slice())), "PATCH", "bin"), (http.delete("/r"), "DELETE", "")] {
    let v: serde_json::Value = rb.send().await.unwrap().json().await.unwrap();
    assert_eq!((v["method"].as_str(), v["body"].as_str()), (Some(m), Some(b)));
  }
  assert_eq!(http.head("/h").send().await.unwrap().headers.get("x-head-marker"), Some("present"));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(config_merging_headers_omission_extend_and_intercept, {
  let base_h = HeaderPatch::new().set("Authorization", "Bearer a").set("X-Keep", "1");
  let over_h = HeaderPatch::new().omit("authorization").set("x-keep", "2").set("X-New", "3");
  let mut merged = HttpHeaders::new();
  base_h.apply_to(&mut merged);
  over_h.apply_to(&mut merged);
  assert_eq!((merged.get("authorization"), merged.get("x-keep"), merged.get("x-new")), (None, Some("2"), Some("3")));
  assert_eq!(
    resolve_url("/api/v1/items?a=1", Some("https://example.com/root/"), &[("b".into(), "2".into()), ("c".into(), "hello world".into())]).unwrap().as_str(),
    "https://example.com/api/v1/items?a=1&b=2&c=hello+world"
  );
  assert_eq!(resolve_url("https://other.test/path", Some("https://example.com/root/"), &[]).unwrap().as_str(), "https://other.test/path");
  let (_ctx, http) = http_client(HttpConfig { base_url: Some("https://base.example".into()), timeout: Some(5000), headers: base_h, ..Default::default() });
  let eff = http.extend(HttpConfig { timeout: Some(2500), headers: over_h, ..Default::default() }).resolve_config(None);
  assert_eq!((eff.base_url.as_deref(), eff.timeout), (Some("https://base.example"), Some(2500)));
  let ic = http.merge_intercept(&[HttpConfig::new().timeout(1500), HttpConfig::new().base_url("https://override.example")]);
  assert_eq!((ic.base_url.as_deref(), ic.timeout), (Some("https://override.example"), Some(1500)));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(status_error_timeout_abort_and_redirect_modes, {
  let mid_flight = Arc::new(Notify::new());
  let mid_s = Arc::clone(&mid_flight);
  let server = spawn_http_server(move |req| {
    let mid_s = Arc::clone(&mid_s);
    async move {
      match req.path.as_str() {
        "/404" => (404, vec![("Content-Type".into(), "text/plain".into())], b"not found".to_vec()),
        "/500" => status_resp(500, b"boom".to_vec()),
        "/start" => redirect_resp(302, "/dest"),
        "/dest" => ok_text(b"arrived".to_vec()),
        "/abort-mid-flight" => {
          mid_s.notify_one();
          std::future::pending().await
        }
        _ => std::future::pending().await,
      }
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // Status error & credential sanitization
  let err = expect_err_code(http.get(server.url().replace("http://", "http://alice:supersecret@") + "/500").send().await.unwrap().error_for_status(), HttpErrorCode::StatusError);
  assert_eq!(err.status(), Some(500));
  assert!(!err.meta().url.as_deref().unwrap_or("").contains("alice") && !err.to_string().contains("supersecret"));
  let r404 = http.get(server.url_for("/404")).send().await.unwrap();
  assert_eq!((r404.status, r404.text().await.unwrap()), (404, "not found".into()));
  assert_eq!(sanitize_url("https://user:pass@example.com:8443/a?b=1"), "https://example.com:8443/a?b=1");
  // Timeout + pre-abort + mid-flight abort
  let terr = expect_err_code(http.get(server.url().replace("http://", "http://u:p@") + "/slow").timeout(100).send().await, HttpErrorCode::Timeout);
  assert!(!terr.meta().url.as_deref().unwrap_or("").contains("u:p"));
  let c1 = AbortController::new();
  c1.abort_with_reason("cancelled early");
  expect_err_code(http.get(server.url_for("/slow")).signal(c1.signal()).send().await, HttpErrorCode::Aborted);
  let c2 = AbortController::new();
  let s2 = c2.signal();
  let aborter = tokio::spawn(async move {
    timed(mid_flight.notified(), "server did not receive /abort-mid-flight").await;
    c2.abort_with_reason("mid-flight");
  });
  assert_err_code(&http.get(server.url_for("/abort-mid-flight")).signal(s2).send().await.unwrap_err(), HttpErrorCode::Aborted);
  aborter.await.unwrap();
  // Redirect modes
  let start = server.url_for("/start");
  assert_eq!(get_text(&http, &start).await, "arrived");
  let manual = http.request(&start, RequestConfig::default().redirect(RedirectMode::Manual)).await.unwrap();
  assert_eq!((manual.status, manual.headers.get("location")), (302, Some("/dest")));
  expect_err_code(http.get(&start).redirect(RedirectMode::Error).send().await, HttpErrorCode::RedirectError);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(retry_backoff_retry_after_http_date_and_live_retries, {
  use cordis_http::parse_retry_after_at;
  use std::time::UNIX_EPOCH;
  let policy = resolve_retry_policy(&RetryConfig::new().max_retries(3).delay(100).backoff_factor(2.0).max_delay(500).jitter(false));
  assert_eq!(policy.max_retries, 3);
  for (i, ms) in [(0, 100), (1, 200), (2, 400), (3, 500)] {
    assert_eq!(compute_backoff_delay(&policy, i), Duration::from_millis(ms));
  }
  assert_eq!((parse_retry_after("12"), parse_retry_after("0"), parse_retry_after("-5")), (Some(Duration::from_secs(12)), Some(Duration::ZERO), None));
  let target = 784_111_777u64;
  let (before, equal, after) = (UNIX_EPOCH + Duration::from_secs(target - 45), UNIX_EPOCH + Duration::from_secs(target), UNIX_EPOCH + Duration::from_secs(target + 120));
  for d in ["Sun, 06 Nov 1994 08:49:37 GMT", "  Sun, 06 Nov 1994 08:49:37 GMT  ", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
    assert_eq!(parse_retry_after_at(d, before), Some(Duration::from_secs(45)));
  }
  assert_eq!((parse_retry_after_at("Sun, 06 Nov 1994 08:49:37 GMT", equal), parse_retry_after_at("Sun, 06 Nov 1994 08:49:37 GMT", after)), (Some(Duration::ZERO), Some(Duration::ZERO)));
  assert_eq!((parse_retry_after_at("  30 ", before), parse_retry_after_at("0", before)), (Some(Duration::from_secs(30)), Some(Duration::ZERO)));
  for bad in ["-1", "", "   ", "not-a-valid-date", "99999999999999999999999999999"] {
    assert_eq!(parse_retry_after_at(bad, before), None);
  }
  assert_eq!(parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT"), Some(Duration::ZERO));
  assert!(parse_retry_after("Wed, 21 Oct 2099 07:28:00 GMT").unwrap() > Duration::from_secs(60));
  let attempts = Arc::new(AtomicUsize::new(0));
  let a_srv = Arc::clone(&attempts);
  let server = spawn_http_sync(move |req| {
    let n = a_srv.fetch_add(1, Ordering::SeqCst) + 1;
    match req.path.as_str() {
      "/flaky" if n < 3 => (503, vec![("Retry-After".into(), "0".into())], format!("fail {n}").into_bytes()),
      "/http-date" if n == 1 => (503, vec![("Retry-After".into(), "Wed, 21 Oct 2099 07:28:00 GMT".into())], b"try later".to_vec()),
      "/post-fail" => status_resp(503, b"unavailable".to_vec()),
      _ => ok_text(format!("ok:{}:{n}", req.method).into_bytes()),
    }
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig::new().retry(RetryConfig::new().max_retries(3).delay(5).backoff_factor(1.0).max_delay(10).jitter(false)));
  assert_eq!(get_text(&http, &server.url_for("/flaky")).await, "ok:GET:3");
  assert_eq!(attempts.swap(0, Ordering::SeqCst), 3);
  assert_eq!(http.post(server.url_for("/post-fail")).body(RequestBody::text("x")).send().await.unwrap().status, 503);
  assert_eq!(attempts.swap(0, Ordering::SeqCst), 1);
  assert_eq!(timed(get_text(&http, &server.url_for("/http-date")), "HTTP-date Retry-After must clamp").await, "ok:GET:2");
  assert_eq!(attempts.load(Ordering::SeqCst), 2);
});

#[cfg(not(target_arch = "wasm32"))]
async fn spawn_host_capture_server(resp_fn: impl Fn(&str) -> String + Send + Sync + 'static) -> (TestServer, mpsc::UnboundedReceiver<Option<String>>) {
  let (tx, rx) = mpsc::unbounded_channel();
  let srv = RouteServer::new()
    .fallback(move |r| {
      let _ = tx.send(r.header("host").map(str::to_owned));
      RouteAction::raw(resp_fn(&r.req_line).into_bytes(), false)
    })
    .spawn()
    .await;
  (srv, rx)
}

#[cfg(not(target_arch = "wasm32"))]
http_test!(multi_value_headers_invalid_headers_keep_alive_and_head, {
  // Multi-value HeaderPatch + postcard + transport
  let p1 = HeaderPatch::new().set("X-Trace", "first").append("Cookie", "a=1").append("Cookie", "b=2").append("Accept", "text/html").append("Accept", "application/json");
  let p2 = HeaderPatch::new().append("cookie", "c=3").set("x-trace", "replaced").omit("x-removed");
  assert_eq!(from_postcard_bytes::<HeaderPatch>(&to_postcard_bytes(&p1).unwrap()).unwrap(), p1);
  let mut merged = HttpHeaders::new();
  p1.apply_to(&mut merged);
  p2.apply_to(&mut merged);
  assert_eq!((merged.get("x-trace"), merged.get("cookie")), (Some("replaced"), Some("a=1")));
  assert_eq!((merged.get_all("cookie"), merged.get_all("accept"), merged.get_all("missing")), (vec!["a=1", "b=2", "c=3"], vec!["text/html", "application/json"], Vec::<&str>::new()));
  assert_eq!(from_postcard_bytes::<HttpHeaders>(&to_postcard_bytes(&merged).unwrap()).unwrap(), merged);
  let mut rt_patch = HeaderPatch::new();
  for (k, v) in merged.iter() {
    rt_patch = rt_patch.append(k, v);
  }
  let mut rt = HttpHeaders::new();
  rt_patch.apply_to(&mut rt);
  assert_eq!((rt.get_all("cookie"), rt.get_all("accept")), (vec!["a=1", "b=2", "c=3"], vec!["text/html", "application/json"]));

  let server = RouteServer::new()
    .fallback(|r| {
      if r.method == "HEAD" {
        return match r.path.as_str() {
          "/ok" => RouteAction::raw(http_raw_response(200, &[("X-Head-Status", "ok"), ("Content-Length", "0"), ("Connection", "close")], b""), false),
          "/missing" => RouteAction::raw(http_raw_response(404, &[("Content-Length", "0"), ("Connection", "close")], b""), false),
          "/boom" => RouteAction::raw(http_raw_response(500, &[("Content-Length", "0"), ("Connection", "close")], b""), false),
          _ => RouteAction::status(204, b"", false),
        };
      }
      let body: String = r.headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
      let cl = body.len().to_string();
      RouteAction::raw(http_raw_response(200, &[("Set-Cookie", "s1=alpha; Path=/"), ("Set-Cookie", "s2=beta; HttpOnly"), ("Content-Length", &cl), ("Connection", "close")], body.as_bytes()), false)
    })
    .spawn()
    .await;
  let (ctx, http) = http_default();
  let resp =
    http.request(&server.url_for("/multi"), req().append_header("cookie", "k1=v1").append_header("cookie", "k2=v2").append_header("x-multi", "one").append_header("x-multi", "two")).await.unwrap();
  assert_eq!((resp.status, resp.headers.get("set-cookie"), resp.headers.get_all("set-cookie")), (200, Some("s1=alpha; Path=/"), vec!["s1=alpha; Path=/", "s2=beta; HttpOnly"]));
  let lo = resp.text().await.unwrap().to_ascii_lowercase();
  assert!(lo.contains("k1=v1") && lo.contains("k2=v2") && lo.contains("x-multi: one") && lo.contains("x-multi: two"));
  // Invalid headers rejected
  expect_err_code(http.request("http://127.0.0.1:1/test", req().header("X-Bad Name", "ok")).await, HttpErrorCode::ConfigError);
  expect_err_code(http.request("http://127.0.0.1:1/test", req().header("X-Test", "ok\r\nX-Injected: 1")).await, HttpErrorCode::ConfigError);
  // HEAD status validation
  assert_eq!(http.head(server.url_for("/ok")).send().await.unwrap().error_for_status().unwrap().headers.get("x-head-status"), Some("ok"));
  assert_eq!(expect_err_code(http.head(server.url_for("/missing")).send().await.unwrap().error_for_status(), HttpErrorCode::StatusError).status(), Some(404));
  assert_eq!(expect_err_code(http.head(server.url_for("/boom")).send().await.unwrap().error_for_status(), HttpErrorCode::StatusError).status(), Some(500));
  // keep_alive = false
  let (ctx2, http2) = http_client(HttpConfig::new().keep_alive(false));
  assert!(get_text(&http2, &server.url_for("/close")).await.to_ascii_lowercase().contains("connection: close"));
  assert!(!http2.get(server.url_for("/exp")).header("Connection", "keep-alive").send().await.unwrap().text().await.unwrap().to_ascii_lowercase().contains("connection: close"));
  ctx.fiber().dispose().await.unwrap();
  ctx2.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(redirect_host_header_cross_origin_multihop_and_same_origin, {
  // Cross-origin direct & cascade
  for with_cascade in [false, true] {
    let (target, mut t_rx) = spawn_host_capture_server(|h| format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{h}", h.len())).await;
    let tp = target.port();
    let (origin, mut o_rx) = spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{tp}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
    let (ctx, http) = http_default();
    let hits = Arc::new(AtomicUsize::new(0));
    let _hook = with_cascade.then(|| {
      let h = Arc::clone(&hits);
      ctx
        .on_cascade_async::<HttpFetchEvent, _>(
          move |_, next| {
            let h = Arc::clone(&h);
            Box::pin(async move {
              h.fetch_add(1, Ordering::SeqCst);
              next().await
            })
          },
          EventOptions::default(),
        )
        .unwrap()
    });
    let resp = http.request(&origin.url_for("/start"), req().header("HoSt", "spoofed.direct.test")).await.unwrap();
    assert_eq!((resp.status, hits.load(Ordering::SeqCst)), (200, usize::from(with_cascade)));
    let _ = resp.text().await.unwrap();
    assert_eq!(timed(o_rx.recv(), "origin host").await.unwrap().as_deref(), Some("spoofed.direct.test"));
    assert_eq!(timed(t_rx.recv(), "target host").await.unwrap().as_deref(), Some(format!("127.0.0.1:{tp}").as_str()));
    ctx.fiber().dispose().await.unwrap();
  }
  // Multi-hop cross-origin
  let (h3, mut r3) = spawn_host_capture_server(|_| "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()).await;
  let p3 = h3.port();
  let (h2, mut r2) = spawn_host_capture_server(move |_| format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{p3}/hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
  let p2 = h2.port();
  let (h1, mut r1) = spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{p2}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
  let (ctx, http) = http_default();
  assert_eq!(req_text(&http, &h1.url_for("/hop1"), req().header("hOsT", "initial.multihop.test")).await, "ok");
  assert_eq!(timed(r1.recv(), "h1").await.unwrap().as_deref(), Some("initial.multihop.test"));
  assert_eq!(timed(r2.recv(), "h2").await.unwrap().as_deref(), Some(format!("127.0.0.1:{p2}").as_str()));
  assert_eq!(timed(r3.recv(), "h3").await.unwrap().as_deref(), Some(format!("127.0.0.1:{p3}").as_str()));
  // Same-origin & manual preserve caller Host
  let (srv, mut h_rx) = spawn_host_capture_server(|h| {
    if h.starts_with("GET /start ") {
      "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    } else if h.starts_with("GET /dest ") {
      "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
    } else {
      "HTTP/1.1 302 Found\r\nLocation: http://other.example.test/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    }
    .into()
  })
  .await;
  assert_eq!(req_text(&http, &srv.url_for("/start"), req().header("Host", "vhost.same-origin.test")).await, "done");
  let man = http.request(&srv.url_for("/manual"), req().header("Host", "vhost.manual.test").redirect(RedirectMode::Manual)).await.unwrap();
  assert_eq!(man.status, 302);
  man.cancel();
  for exp in ["vhost.same-origin.test", "vhost.same-origin.test", "vhost.manual.test"] {
    assert_eq!(timed(h_rx.recv(), "host").await.unwrap().as_deref(), Some(exp));
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ItemPayload {
  name: String,
  count: u32,
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueryFilter {
  page: u32,
  tag: String,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
  method: String,
  path: String,
  auth: Option<String>,
  omitted_present: bool,
  multi: Vec<String>,
  content_type: Option<String>,
  body: String,
}
#[cfg(not(target_arch = "wasm32"))]
struct FailingSerialize;
#[cfg(not(target_arch = "wasm32"))]
impl Serialize for FailingSerialize {
  fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
    Err(serde::ser::Error::custom("intentional serialize failure"))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(fluent_chaining_verbs_headers_auth_query_and_json_roundtrip, {
  let server = spawn_http_sync(|req| {
    if req.method == "HEAD" {
      return (200, vec![("X-Head-Ok".into(), "yes".into())], Vec::new());
    }
    ok_json(&EchoResponse {
      auth: req.header("authorization").map(str::to_owned),
      omitted_present: req.headers.contains_key("x-default-drop"),
      multi: req.headers_all("x-multi").to_vec(),
      content_type: req.header("content-type").map(str::to_owned),
      method: req.method,
      path: req.path,
      body: String::from_utf8_lossy(&req.body).into_owned(),
    })
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig::new().base_url(server.url()).header("X-Default-Drop", "should-omit"));
  let payload = ItemPayload { name: "widget".into(), count: 7 };
  let echoed: EchoResponse = http
    .post("/items")
    .bearer_auth("tok_live_123")
    .omit_header("x-default-drop")
    .header("X-Single", "one")
    .append_header("X-Multi", "a")
    .append_header("X-Multi", "b")
    .param("k", "v")
    .params([("p1", "1"), ("p2", "2")])
    .query(&QueryFilter { page: 2, tag: "rust".into() })
    .json(&payload)
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!((echoed.method.as_str(), echoed.path.as_str(), echoed.auth.as_deref()), ("POST", "/items?k=v&p1=1&p2=2&page=2&tag=rust", Some("Bearer tok_live_123")));
  assert!(!echoed.omitted_present && echoed.multi == vec!["a", "b"] && echoed.content_type.as_deref() == Some("application/json"));
  assert_eq!(serde_json::from_str::<ItemPayload>(&echoed.body).unwrap(), payload);
  for (path, user, pass, exp) in [("/auth", "alice", Some("s3cr3t"), "Basic YWxpY2U6czNjcjN0"), ("/auth-nopw", "bob", None, "Basic Ym9iOg==")] {
    let mut r = http.get(path).basic_auth(user, pass);
    if pass.is_some() {
      r = r.headers(HeaderPatch::new().set("X-Custom", "patch"));
    }
    let resp: EchoResponse = r.send().await.unwrap().json().await.unwrap();
    assert_eq!((resp.method.as_str(), resp.auth.as_deref()), ("GET", Some(exp)));
  }
  for (r, m, b) in [
    (http.put("/res").body("put-data"), "PUT", "put-data"),
    (http.patch("/res").body(Bytes::from_static(b"patch-bytes")), "PATCH", "patch-bytes"),
    (http.delete("/res"), "DELETE", ""),
    (http.request_builder("OPTIONS", "/res"), "OPTIONS", ""),
  ] {
    let resp: EchoResponse = r.send().await.unwrap().json().await.unwrap();
    assert_eq!((resp.method.as_str(), resp.body.as_str()), (m, b));
  }
  let head = http.head("/res").send().await.unwrap();
  assert_eq!((head.status, head.headers.get("x-head-ok")), (200, Some("yes")));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(postcard_forms_and_deferred_builder_errors, {
  let hits = Arc::new(AtomicUsize::new(0));
  let h_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |req| {
    if req.path == "/never" {
      h_srv.fetch_add(1, Ordering::SeqCst);
      return status_resp(200, b"ok".to_vec());
    }
    match req.path.as_str() {
      "/rpc" => {
        assert_eq!(req.header("content-type").unwrap_or_default(), "application/x-postcard");
        let d: ItemPayload = cordis_integrity::codec::decode_postcard(&req.body).unwrap();
        (200, vec![("Content-Type".into(), "application/x-postcard".into())], cordis_integrity::codec::encode_postcard(&ItemPayload { name: format!("ack:{}", d.name), count: d.count + 1 }).unwrap())
      }
      "/trailing" => {
        let mut e = cordis_integrity::codec::encode_postcard(&ItemPayload { name: "ok".into(), count: 1 }).unwrap();
        e.push(0xFF);
        (200, vec![("Content-Type".into(), "application/x-postcard".into())], e)
      }
      "/corrupt" => (200, vec![("Content-Type".into(), "application/x-postcard".into())], vec![0xFF, 0xFF]),
      "/err" => (404, vec![("Content-Type".into(), "text/plain".into())], b"not here".to_vec()),
      _ => ok_text(format!("{}|{}|{}", req.method, req.header("content-type").unwrap_or_default(), String::from_utf8_lossy(&req.body)).into_bytes()),
    }
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  // Postcard
  let p = ItemPayload { name: "sensor".into(), count: 41 };
  assert_eq!(RequestBody::postcard(&p).unwrap().default_content_type(), Some("application/x-postcard"));
  assert_eq!(http.post("/rpc").postcard(&p).send().await.unwrap().error_for_status().unwrap().postcard::<ItemPayload>().await.unwrap(), ItemPayload { name: "ack:sensor".into(), count: 42 });
  expect_err_code(http.get("/trailing").send().await.unwrap().postcard::<ItemPayload>().await, HttpErrorCode::DecodeError);
  expect_err_code(http.get("/corrupt").send().await.unwrap().postcard::<ItemPayload>().await, HttpErrorCode::DecodeError);
  // Forms
  assert_eq!(http.post("/form").form(&QueryFilter { page: 3, tag: "hello world".into() }).send().await.unwrap().text().await.unwrap(), "POST|application/x-www-form-urlencoded|page=3&tag=hello+world");
  assert_eq!(http.post("/pairs").form_pairs([("a", "1"), ("b", "two words")]).send().await.unwrap().text().await.unwrap(), "POST|application/x-www-form-urlencoded|a=1&b=two+words");
  assert_eq!(expect_err_code(http.get("/err").send().await.unwrap().error_for_status(), HttpErrorCode::StatusError).status(), Some(404));
  // Deferred builder errors
  expect_err_code(http.get("/never").bearer_auth("bad\r\ntoken").send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.get("/never").basic_auth("user:colon", Some("pw")).send().await, HttpErrorCode::ConfigError);
  let bad_http_cfg = HttpConfig::new().basic_auth("user:colon", Some("pw"));
  let cfg_err = validate_http_config(&bad_http_cfg).unwrap_err();
  assert!(cfg_err.message.contains("':'"), "expected colon validation error, got: {cfg_err}");
  let reg_err = Http::register(&Context::new(), bad_http_cfg.clone()).unwrap_err();
  assert!(reg_err.to_string().contains("':'"), "expected colon validation error on register, got: {reg_err}");
  expect_err_code(http.extend(bad_http_cfg).get("/never").send().await, HttpErrorCode::ConfigError);
  let bad_req_err = expect_err_code(http.request("/never", RequestConfig::new().basic_auth("user:colon", Some("pw"))).await, HttpErrorCode::ConfigError);
  assert!(bad_req_err.to_string().contains("':'"), "expected colon error on RequestConfig, got: {bad_req_err}");
  expect_err_code(http.get("/never").query(&"bare-string").send().await, HttpErrorCode::ConfigError);
  #[cfg(feature = "json")]
  expect_err_code(http.post("/never").json(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.post("/never").postcard(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  expect_err_code(http.post("/never").form(&"bare-string").send().await, HttpErrorCode::ConfigError);
  #[cfg_attr(not(feature = "json"), allow(unused_mut))]
  let mut first = http.post("/never").bearer_auth("bad\r\ntoken");
  #[cfg(feature = "json")]
  {
    first = first.json(&FailingSerialize);
  }
  let first_err = expect_err_code(first.postcard(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  assert!(first_err.to_string().to_ascii_lowercase().contains("bearer"));
  assert_eq!(hits.load(Ordering::SeqCst), 0);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(builder_options_and_live_error_predicates, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let a_srv = Arc::clone(&attempts);
  let server = spawn_http_server(move |req| {
    let a = Arc::clone(&a_srv);
    async move {
      match req.path.as_str() {
        "/redir" => redirect_resp(302, "/final"),
        "/final" => ok_text(b"final-ok".to_vec()),
        "/flaky" => {
          let n = a.fetch_add(1, Ordering::SeqCst) + 1;
          if n == 1 { (503, vec![("Retry-After".into(), "0".into())], b"retry".to_vec()) } else { ok_text(format!("ok:{n}").into_bytes()) }
        }
        "/big" => ok_text(vec![b'x'; 256]),
        "/status" => (404, vec![("Content-Type".into(), "text/plain".into())], b"missing".to_vec()),
        "/bad-json" => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
        "/slow" => std::future::pending().await,
        _ => status_resp(200, b"ok".to_vec()),
      }
    }
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let r1 = http
    .get("/final")
    .timeout(5_000)
    .connect_timeout(2_000)
    .headers_timeout(2_000)
    .body_timeout(2_000)
    .auto_decompress(true)
    .max_decompression_ratio(20)
    .pinned_addrs(vec![server.addr()])
    .block_private_ips(true)
    .allow_loopback(true)
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(r1, "final-ok");
  assert_eq!(http.get("/redir").redirect(RedirectMode::Manual).send().await.unwrap().status, 302);
  let rerr = expect_err_code(http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await, HttpErrorCode::RedirectError);
  assert!(rerr.is_redirect() && !rerr.is_retryable());
  expect_err_code(http.get("/big").max_body_bytes(32).send().await.unwrap().bytes().await, HttpErrorCode::ResponseBodyTooLarge);
  assert_eq!(http.get("/flaky").retry(RetryConfig::new().max_retries(2).delay(5).backoff_factor(1.0).max_delay(20).jitter(false)).send().await.unwrap().text().await.unwrap(), "ok:2");
  let serr = http.get("/status").send().await.unwrap().error_for_status().unwrap_err();
  assert!(serr.is_status() && !serr.is_retryable() && serr.status() == Some(404));
  #[cfg(feature = "json")]
  {
    let derr = http.get("/bad-json").send().await.unwrap().json::<ItemPayload>().await.unwrap_err();
    assert!(derr.is_decode() && !derr.is_retryable());
  }
  let cerr = http.get("/status").bearer_auth("bad\r\ntoken").send().await.unwrap_err();
  assert!(cerr.is_config() && !cerr.is_retryable());
  let ctrl = AbortController::new();
  ctrl.abort_with_reason("live-abort");
  let aerr = http.get("/status").signal(ctrl.signal()).timeout(2_000).send().await.unwrap_err();
  assert!(aerr.is_aborted() && !aerr.is_retryable());
  let terr = http.get("/slow").timeout(50).send().await.unwrap_err();
  assert!(terr.is_timeout() && terr.is_retryable());
  let closed_port = closed_ephemeral_port();
  let nerr = http.get(format!("http://127.0.0.1:{}/unreachable", closed_port.port())).send().await.unwrap_err();
  assert!(nerr.is_connection_refused() && nerr.is_retryable());
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(try_clone_replayable_executes_independently_and_rejects_streams, {
  let hits = Arc::new(AtomicUsize::new(0));
  let h_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |req| {
    h_srv.fetch_add(1, Ordering::SeqCst);
    ok_json(&EchoResponse {
      auth: req.header("authorization").map(str::to_owned),
      omitted_present: req.headers.contains_key("x-clone-only"),
      multi: req.headers_all("x-shared").to_vec(),
      content_type: req.header("content-type").map(str::to_owned),
      method: req.method,
      path: req.path,
      body: String::from_utf8_lossy(&req.body).into_owned(),
    })
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let cfg_c = req().method("POST").header("X-Test", "1").param("k", "v").body("hello").try_clone().unwrap();
  assert_eq!((cfg_c.method.as_deref(), cfg_c.params.as_slice(), cfg_c.body.is_replayable()), (Some("POST"), &[("k".into(), "v".into())][..], true));
  assert!(req().body(RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"chunk"))]), Some("application/octet-stream".into()))).try_clone().is_none());
  let payload = ItemPayload { name: "cloned-item".into(), count: 9 };
  let orig = http.post("/items").bearer_auth("tok_clone").header("X-Shared", "base").param("a", "1").json(&payload);
  let cloned = orig.try_clone().unwrap().header("X-Clone-Only", "yes").param("b", "2");
  let (r1, r2): (EchoResponse, EchoResponse) = (orig.send().await.unwrap().json().await.unwrap(), cloned.send().await.unwrap().json().await.unwrap());
  assert_eq!(hits.load(Ordering::SeqCst), 2);
  assert_eq!((r1.method.as_str(), r1.path.as_str(), r1.auth.as_deref(), r1.omitted_present, r1.multi.as_slice()), ("POST", "/items?a=1", Some("Bearer tok_clone"), false, &["base".to_owned()][..]));
  assert_eq!((r2.method.as_str(), r2.path.as_str(), r2.auth.as_deref(), r2.omitted_present, r2.multi.as_slice()), ("POST", "/items?a=1&b=2", Some("Bearer tok_clone"), true, &["base".to_owned()][..]));
  assert_eq!((serde_json::from_str::<ItemPayload>(&r1.body).unwrap(), serde_json::from_str::<ItemPayload>(&r2.body).unwrap()), (payload.clone(), payload));
  assert!(http.post("/s").body(RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"p"))]), Some("application/octet-stream".into()))).try_clone().is_none());
  assert!(http.post("/s").body(RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"p"))]), None)).bearer_auth("bad\r\ntoken").try_clone().is_none());
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(try_clone_preserves_deferred_build_err_for_replayable_builder, {
  let hits = Arc::new(AtomicUsize::new(0));
  let h_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |_| {
    h_srv.fetch_add(1, Ordering::SeqCst);
    status_resp(200, b"ok".to_vec())
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  let orig = http.post("/never").body("replayable").bearer_auth("invalid\r\ntoken");
  let cloned = orig.try_clone().unwrap();
  let (e1, e2) = (orig.send().await.unwrap_err(), cloned.send().await.unwrap_err());
  assert!(e1.is_config() && e2.is_config() && e1.message() == e2.message() && hits.load(Ordering::SeqCst) == 0);
});

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
fn attach_tls_swap_hook(ctx: &Context, tls: HttpTlsConfig) -> cordis_core::Disposable {
  let replacement = Arc::new(tls);
  ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |payload, next| {
        let rep = Arc::clone(&replacement);
        Box::pin(async move {
          if let Ok(mut g) = payload.init.lock() {
            g.tls = Some(rep);
          }
          next().await
        })
      },
      EventOptions::prepend(),
    )
    .unwrap()
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[tokio::test]
async fn tls_delta_cache_and_interceptor_swap() {
  let _tls_guard = tls_cache_write_guard().await;
  let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let url = format!("https://localhost:{}/delta-tls", server.port());
  let unique_tls = mtls_config_a().with_session_cache_capacity(811);
  let (ctx, http) = single_worker_http(HttpConfig::new().header("x-base", "base-val").tls(unique_tls.clone()));
  let builds_before = validated_tls_cache_builds();
  for cfg in [req(), req().header("x-request-id", "req-1"), req().timeout(5_000), RequestConfig { config: HttpConfig::default().tls(unique_tls), ..req() }] {
    let resp = http.request(&url, cfg).await.unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.text().await.unwrap().contains("client=client-a"));
    assert_eq!(validated_tls_cache_builds(), builds_before);
  }
  ctx.fiber().dispose().await.unwrap();

  let (tls_a, tls_b) = (mtls_config_a().with_session_cache_capacity(812), mtls_config_b().with_session_cache_capacity(813));
  let _ = cached_http_rustls_client_config(&tls_b).unwrap();
  let (ctx2, http2) = single_worker_http(HttpConfig::default().tls(tls_a));
  assert!(req_text(&http2, &url, req().header("x-phase", "before")).await.contains("client=client-a"));
  let hook = attach_tls_swap_hook(&ctx2, tls_b);
  let hits_before = validated_tls_cache_hits();
  assert!(req_text(&http2, &url, req().header("x-phase", "after")).await.contains("client=client-b"));
  assert!(validated_tls_cache_hits() > hits_before);
  hook.dispose().await.unwrap();
  let _bad_hook = attach_tls_swap_hook(&ctx2, HttpTlsConfig::new().with_custom_ca_pem(b"not-valid-pem".to_vec()));
  assert_err_code(&http2.request(&url, req()).await.unwrap_err(), HttpErrorCode::ConfigError);
  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
http_test!(invalid_per_request_overrides_match_full_validation_errors_exactly, {
  let base_cfg =
    HttpConfig::new().base_url("http://127.0.0.1:9").header("x-base", "ok").retry(RetryConfig::new().max_retries(1).delay(10).max_delay(100)).proxy(ProxyConfig::http("http://127.0.0.1:8080"));
  let (ctx, http) = http_client(base_cfg.clone());
  for ov in [
    HttpConfig::new().base_url("ftp://example.com"),
    HttpConfig::new().header("bad header", "val"),
    HttpConfig::new().header("x-ok", "bad\r\nvalue"),
    HttpConfig::new().retry(RetryConfig::new().backoff_factor(0.5)),
    HttpConfig::new().retry(RetryConfig::new().backoff_factor(f64::NAN)),
    HttpConfig::new().retry(RetryConfig::new().delay(500).max_delay(100)),
    HttpConfig::new().retry(RetryConfig::new().delay(500)),
    HttpConfig::new().retry(RetryConfig::new().max_delay(5)),
    HttpConfig::new().proxy(ProxyConfig::http("ftp://127.0.0.1:21")),
    HttpConfig::new().tls(HttpTlsConfig::new().with_client_identity(ClientIdentity::from_pem(Vec::new(), b"key".to_vec()))),
    HttpConfig::new().tls(HttpTlsConfig::new().with_custom_ca_pem(b"not-a-cert".to_vec())),
  ] {
    let exp = validate_http_config(&base_cfg.merge(&ov)).unwrap_err();
    let act = http.request("/test", RequestConfig { config: ov, ..req() }).await.unwrap_err();
    assert_eq!((act.code(), act.message()), (Some(HttpErrorCode::ConfigError), exp.to_string().as_str()));
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(inherited_headers_proxy_retry_and_intercepts_preserved_under_overrides, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let a_srv = Arc::clone(&attempts);
  let origin = spawn_http_sync(move |req| {
    let n = a_srv.fetch_add(1, Ordering::SeqCst) + 1;
    if req.path == "/flaky" && n == 1 {
      return status_resp(503, b"retry-me".to_vec());
    }
    let s = format!(
      "path={}|base={}|override={}|omitted={}|req={}|intercept={}",
      req.path,
      req.header("x-base").unwrap_or(""),
      req.header("x-override").unwrap_or(""),
      req.header("x-omit").unwrap_or(""),
      req.header("x-req").unwrap_or(""),
      req.header("x-intercept").unwrap_or("")
    );
    ok_text(s.into_bytes())
  })
  .await;
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let p_srv = Arc::clone(&proxy_hits);
  let proxy = spawn_http_sync(move |req| {
    p_srv.fetch_add(1, Ordering::SeqCst);
    ok_text(format!("proxied={}|base={}|req={}", req.path, req.header("x-base").unwrap_or(""), req.header("x-req").unwrap_or("")).into_bytes())
  })
  .await;
  let (ctx, root) = http_client(
    HttpConfig::new()
      .base_url(origin.url())
      .header("x-base", "from-base")
      .header("x-override", "base-val")
      .header("x-omit", "remove-me")
      .retry(RetryConfig::new().max_retries(2).delay(5).max_delay(20).jitter(false)),
  );
  let b1 = req_text(&root, "/flaky", req().header("x-override", "req-val").omit_header("x-omit").header("x-req", "trace-1").timeout(5_000)).await;
  assert_eq!((attempts.swap(0, Ordering::SeqCst), b1.as_str()), (2, "path=/flaky|base=from-base|override=req-val|omitted=|req=trace-1|intercept="));
  let pbody = req_text(&root.extend(HttpConfig::new().proxy(ProxyConfig::http(proxy.url()))), "http://example.invalid/via-proxy", req().header("x-req", "proxy-trace").timeout(5_000)).await;
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
  assert!(pbody.contains("proxied=http://example.invalid/via-proxy") && pbody.contains("base=from-base") && pbody.contains("req=proxy-trace"));
  let ic_ctx = ctx.extend().intercept::<Http>(HttpConfig::new().header("x-intercept", "from-ctx"));
  assert_eq!(
    req_text(&root.for_context(&ic_ctx), "/ctx-check", req().header("x-req", "trace-2")).await,
    "path=/ctx-check|base=from-base|override=base-val|omitted=remove-me|req=trace-2|intercept=from-ctx"
  );
  assert!(req_text(&root.extend(HttpConfig::new().retry(RetryConfig::new().delay(1))), "/flaky", req()).await.starts_with("path=/flaky|"));
  assert_eq!(attempts.swap(0, Ordering::SeqCst), 2);
  let r_ctx = ctx.extend().intercept::<Http>(HttpConfig::new().retry(RetryConfig::new().jitter(false)));
  assert!(req_text(&root.for_context(&r_ctx), "/flaky", req().retry(RetryConfig::new().delay(1))).await.starts_with("path=/flaky|"));
  assert_eq!(attempts.swap(0, Ordering::SeqCst), 2);
  assert_eq!(root.request("/flaky", req().retry(RetryConfig::new().max_retries(0))).await.unwrap().status, 503);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
  // Late-bound intercepts
  let ctx_early = Context::new().intercept::<Http>(HttpConfig::new().header("x-base", "v1"));
  let http_reg = Http::register(&ctx_early, HttpConfig::new().base_url(origin.url())).unwrap();
  assert!(get_text(&http_reg, "/check").await.contains("base=v1"));
  ctx_early.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(http_config_tls_validation_merge_postcard_and_register, {
  let basic = HttpConfig::new().base_url("https://api.example.com").timeout(5_000);
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&basic).unwrap()).unwrap(), basic);
  let tls_a =
    HttpTlsConfig::new().with_require_pq_kex(false).with_webpki_roots(true).with_custom_ca_pem("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----").with_session_cache_capacity(128);
  let tls_b = HttpTlsConfig::new().with_require_pq_kex(true).with_webpki_roots(false).with_custom_ca_der(vec![0x30, 0x82]).with_session_cache_capacity(256);
  assert_ne!(tls_a, tls_b);
  let merged = HttpConfig::merge_all(&[HttpConfig::new().tls(tls_a), HttpConfig::new().tls(tls_b.clone())]);
  assert_eq!((merged.tls.as_ref(), from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&merged).unwrap()).unwrap().tls), (Some(&tls_b), Some(tls_b.clone())));
  let valid_cfg = HttpConfig::new().tls(HttpTlsConfig::default());
  #[cfg(feature = "tls")]
  {
    assert!(validate_http_config(&valid_cfg).is_ok());
    let bad_pem = HttpConfig::new().tls(HttpTlsConfig::new().with_custom_ca_pem("not-a-pem"));
    assert_eq!(validate_http_config(&bad_pem).unwrap_err().path, "tls");
    assert_eq!(validate_http_config(&HttpConfig::new().tls(HttpTlsConfig::new().with_custom_ca_der(vec![]))).unwrap_err().path, "tls");
    assert!(Http::register(&Context::new(), valid_cfg).is_ok());
    assert!(matches!(Http::register(&Context::new(), bad_pem), Err(cordis_core::CoreError::Custom(ref m)) if m.contains("tls")));
  }
  #[cfg(not(feature = "tls"))]
  {
    assert_eq!(validate_http_config(&valid_cfg).unwrap_err().path, "tls");
    assert!(matches!(Http::register(&Context::new(), valid_cfg), Err(cordis_core::CoreError::Custom(ref m)) if m.contains("tls")));
  }
});

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn request_body_form_and_config_limits() {
  #[derive(Serialize)]
  struct LoginForm {
    username: String,
    count: u32,
    remember: bool,
    optional_none: Option<String>,
    optional_some: Option<String>,
  }
  let s = |b: RequestBody| String::from_utf8(b.as_bytes().unwrap().to_vec()).unwrap();
  let body = RequestBody::form(&LoginForm { username: "alice smith".into(), count: 42, remember: true, optional_none: None, optional_some: Some("a&b=c".into()) }).unwrap();
  assert_eq!(body.default_content_type(), Some("application/x-www-form-urlencoded"));
  assert_eq!(s(body), "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc");
  let map = BTreeMap::from([("alpha", "1"), ("beta", "two words")]);
  assert_eq!(s(RequestBody::form(&map).unwrap()), "alpha=1&beta=two+words");
  assert_eq!(s(RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap()), "k=v1&k=v2");
  assert_eq!(s(RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")])), "x=hello+world&y=1%2B2");
  assert_eq!(HttpConfig::default().effective_max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));
  let merged = HttpConfig::merge_all(&[HttpConfig::new().max_body_bytes(1024), HttpConfig::new().max_body_bytes(0)]);
  assert_eq!((merged.max_body_bytes, merged.effective_max_body_bytes()), (Some(0), None));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(form_preserves_explicit_content_type_header, {
  let server = spawn_http_sync(|req| ok_json(&serde_json::json!({ "ct": req.header("content-type").unwrap_or_default(), "body": String::from_utf8_lossy(&req.body) }))).await;
  let (_ctx, http) = http_with_base(server.url());
  let resp: serde_json::Value = http.request("/form", req().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
  assert_eq!((resp["ct"].as_str(), resp["body"].as_str()), (Some("application/x-custom-form"), Some("a=1")));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(consumer_body_limit_rejects_oversized_without_retrying, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let (a_cl, a_ch) = (Arc::clone(&attempts), Arc::clone(&attempts));
  let server = RouteServer::new()
    .route("/cl", move |_| {
      a_cl.fetch_add(1, Ordering::SeqCst);
      RouteAction::ok_typed("application/json", vec![b'a'; 256], false)
    })
    .fallback(move |_| {
      a_ch.fetch_add(1, Ordering::SeqCst);
      RouteAction::chunked("text/plain", &[b"0123456789abcdef0123456789abcdef".as_slice(); 10], false)
    })
    .spawn()
    .await;
  let (_ctx, http) = http_client(HttpConfig::new().base_url(server.url()).max_body_bytes(64).retry(RetryConfig::new().max_retries(3).delay(1)));
  expect_err_code(http.request("/cl", req()).await.unwrap().bytes().await, HttpErrorCode::ResponseBodyTooLarge);
  expect_err_code(http.request("/cl", req()).await.unwrap().text().await, HttpErrorCode::ResponseBodyTooLarge);
  #[cfg(feature = "json")]
  {
    expect_err_code(http.request("/cl", req()).await.unwrap().json::<serde_json::Value>().await, HttpErrorCode::ResponseBodyTooLarge);
    expect_err_code(http.request("/cl", req()).await.unwrap().json_bytes().await, HttpErrorCode::ResponseBodyTooLarge);
  }
  expect_err_code(http.request("/chunked", req()).await.unwrap().text().await, HttpErrorCode::ResponseBodyTooLarge);
  assert_eq!(attempts.load(Ordering::SeqCst), if cfg!(feature = "json") { 5 } else { 3 });
  assert_eq!(req_bytes(&http, "/cl", req().max_body_bytes(0)).await.len(), 256);
  assert_eq!(req_bytes(&http.extend(HttpConfig::new().max_body_bytes(512)), "/cl", req()).await.len(), 256);
});

#[cfg(not(target_arch = "wasm32"))]
struct CaptureTransport {
  last_headers: Mutex<Option<HttpHeaders>>,
  last_timeout: Mutex<Option<u64>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl CaptureTransport {
  fn new() -> Self {
    Self { last_headers: Mutex::new(None), last_timeout: Mutex::new(None) }
  }
  fn take_headers(&self) -> HttpHeaders {
    self.last_headers.lock().unwrap().take().unwrap()
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl HttpTransport for CaptureTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    *self.last_headers.lock().unwrap() = Some(init.headers);
    *self.last_timeout.lock().unwrap() = init.headers_timeout;
    Box::pin(async move { Ok(HttpResponse::new(200, "OK", "ok").with_url(url.as_str())) })
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn make_client(n_headers: usize, extra_patch: &HeaderPatch, auto_decompress: Option<bool>) -> (Context, Http, Arc<CaptureTransport>) {
  let mut patch = HeaderPatch::new();
  for i in 0..n_headers {
    patch.push_set(format!("x-default-{i}"), format!("val-{i}"));
  }
  patch.extend_from(extra_patch);
  let cfg = HttpConfig { base_url: Some("http://example.test".into()), headers: patch, timeout: Some(5_000), auto_decompress, ..Default::default() };
  let transport = Arc::new(CaptureTransport::new());
  let (ctx, http) = http_with_transport(cfg, Arc::clone(&transport) as Arc<dyn HttpTransport>);
  (ctx, http, transport)
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn borrowed_config_view_delta_headers_and_validation() {
  let _tls_guard = tls_cache_read_guard().await;
  for n in [4usize, 64] {
    let (_ctx, http, t) = make_client(n, &HeaderPatch::new(), None);
    http.get("/a").send().await.unwrap();
    let h = t.take_headers();
    assert_eq!((h.len(), h.contains("accept-encoding"), h.get("x-default-0")), (n + 1, true, Some("val-0")));
    assert_eq!(h.get(&format!("x-default-{}", n - 1)), Some(format!("val-{}", n - 1).as_str()));
    #[cfg(feature = "json")]
    {
      http.post("/b").json(&serde_json::json!({"ok": true})).send().await.unwrap();
      let h = t.take_headers();
      assert_eq!((h.len(), h.get("content-type"), h.contains("accept-encoding")), (n + 2, Some("application/json"), true));
    }
    http.get("/c").timeout(1234).send().await.unwrap();
    let h = t.take_headers();
    assert_eq!((*t.last_timeout.lock().unwrap(), h.len(), h.contains("accept-encoding")), (Some(1234), n + 1, true));
    http.get("/d").header("x-override", "yes").append_header("x-default-0", "extra").omit_header("x-default-1").send().await.unwrap();
    let h = t.take_headers();
    assert_eq!((h.get("x-override"), h.get_all("x-default-0"), h.contains("x-default-1"), h.contains("accept-encoding"), h.len()), (Some("yes"), vec!["val-0", "extra"], false, true, n + 1));
    http.get("/e").header("range", "bytes=0-10").send().await.unwrap();
    let h = t.take_headers();
    assert_eq!((h.get("range"), h.contains("accept-encoding")), (Some("bytes=0-10"), false));
    http.get("/f").header("accept-encoding", "identity").send().await.unwrap();
    assert_eq!(t.take_headers().get("accept-encoding"), Some("identity"));
    http.get("/g").auto_decompress(false).send().await.unwrap();
    let h = t.take_headers();
    assert_eq!((h.contains("accept-encoding"), h.len()), (false, n));
  }
  let (_ctx, http, t) = make_client(4, &HeaderPatch::new().set("range", "bytes=0-1"), None);
  http.get("/r1").send().await.unwrap();
  assert!(!t.take_headers().contains("accept-encoding"));
  http.get("/r2").omit_header("range").send().await.unwrap();
  let h = t.take_headers();
  assert!(!h.contains("range") && h.contains("accept-encoding"));
  let (_ctx, http, t) = make_client(4, &HeaderPatch::new(), Some(false));
  http.get("/off").send().await.unwrap();
  assert!(!t.take_headers().contains("accept-encoding"));
  http.get("/on").auto_decompress(true).send().await.unwrap();
  assert!(t.take_headers().contains("accept-encoding"));

  // Per-request validation error paths & HttpFetchEvent hook
  let (ctx, http, _t) = make_client(8, &HeaderPatch::new(), None);
  assert_err_code_msg(&http.request("/x", req().base_url("ftp://bad.example")).await.unwrap_err(), HttpErrorCode::ConfigError, "base_url");
  assert_err_code_msg(&http.get("/x").header("bad header", "v").send().await.unwrap_err(), HttpErrorCode::ConfigError, "headers.bad header");
  assert_err_code_msg(&http.get("/x").retry(RetryConfig::new().delay(1_000).max_delay(100)).send().await.unwrap_err(), HttpErrorCode::ConfigError, "retry.max_delay");
  assert_err_code_msg(&http.get("/x").proxy(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy("10.0.0.0/33")).send().await.unwrap_err(), HttpErrorCode::ConfigError, "proxy.no_proxy");
  let seen = Arc::new(Mutex::new(None));
  let s_cb = Arc::clone(&seen);
  let _disp = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |p, next| {
        let s = Arc::clone(&s_cb);
        Box::pin(async move {
          *s.lock().unwrap() = p.config.timeout;
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  http.get("/hooked").timeout(4321).send().await.unwrap();
  assert_eq!(*seen.lock().unwrap(), Some(4321));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn decompress_all(enc: cordis_http::CompressionEncoding, data: &[u8]) -> Vec<u8> {
  use std::io::Read as _;
  let mut out = Vec::new();
  match enc {
    cordis_http::CompressionEncoding::Gzip => flate2::read::GzDecoder::new(data).read_to_end(&mut out).unwrap(),
    cordis_http::CompressionEncoding::Deflate => flate2::read::ZlibDecoder::new(data).read_to_end(&mut out).unwrap(),
    cordis_http::CompressionEncoding::Br => brotli::Decompressor::new(data, 4096).read_to_end(&mut out).unwrap(),
    cordis_http::CompressionEncoding::Zstd => zstd::stream::read::Decoder::new(data).unwrap().read_to_end(&mut out).unwrap(),
  };
  out
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn compress_stream_inline_after_threshold_and_coalescing() {
  use cordis_http::{CompressionEncoding, codec::compress_stream};
  use futures_util::StreamExt;
  use std::pin::Pin;
  use std::sync::atomic::AtomicBool;
  use std::task::Poll;
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
  rt.block_on(async {
    let threshold = 16 * 1024;
    let block_32k = Bytes::from((0..(32 * 1024)).map(|i| ((i * 31) % 251) as u8).collect::<Vec<u8>>());
    let small = Bytes::from_static(b"small-inline-chunk-after-threshold");
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
      let pending = Arc::new(AtomicBool::new(false));
      let p_s = Arc::clone(&pending);
      let inp = stream::poll_fn(move |cx| match rx.poll_recv(cx) {
        Poll::Ready(Some(i)) => {
          p_s.store(false, Ordering::Release);
          Poll::Ready(Some(i))
        }
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => {
          p_s.store(true, Ordering::Release);
          Poll::Pending
        }
      });
      let mut s = compress_stream(enc, inp, threshold, |e| e);
      let mut compressed = Vec::new();
      async fn drain_until_pending<S: futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Unpin>(s: &mut S, pending: &Arc<AtomicBool>, out: &mut Vec<u8>) {
        while let Some(c) = futures_util::future::poll_fn(|cx| match Pin::new(&mut *s).poll_next(cx) {
          Poll::Ready(Some(i)) => Poll::Ready(Some(i)),
          Poll::Ready(None) => panic!("stream ended early"),
          Poll::Pending if pending.load(Ordering::Acquire) => Poll::Ready(None),
          Poll::Pending => Poll::Pending,
        })
        .await
        {
          out.extend_from_slice(&c.unwrap());
        }
      }
      tx.send(Ok(block_32k.clone())).await.unwrap();
      drain_until_pending(&mut s, &pending, &mut compressed).await;
      let (ent_tx, ent_rx) = tokio::sync::oneshot::channel::<()>();
      let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        let _ = (ent_tx.send(()), rel_rx.recv());
      });
      timed(ent_rx, "blocker start").await.unwrap();
      pending.store(false, Ordering::Release);
      tx.send(Ok(small.clone())).await.unwrap();
      tokio::time::timeout(Duration::from_millis(500), drain_until_pending(&mut s, &pending, &mut compressed)).await.unwrap();
      rel_tx.send(()).unwrap();
      blocker.await.unwrap();
      drop(tx);
      while let Some(c) = s.next().await {
        compressed.extend_from_slice(&c.unwrap());
      }
      assert_eq!(decompress_all(enc, &compressed), [block_32k.as_ref(), small.as_ref()].concat());
    }
    // Single chunk & coalescing paths
    let thr = 8 * 1024;
    let large = Bytes::from((0..(thr + 1024)).map(|i| ((i * 29) % 251) as u8).collect::<Vec<u8>>());
    let sole = Bytes::from_static(b"sole-small-chunk-before-eof");
    let multi = vec![Bytes::from(vec![b'a'; 3 * 1024]), Bytes::new(), Bytes::from(vec![b'b'; 3 * 1024]), Bytes::from(vec![b'c'; 4 * 1024]), Bytes::from_static(b"tail-bytes")];
    let multi_exp: Vec<u8> = multi.iter().flat_map(|c| c.iter().copied()).collect();
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
      for (chunks, exp) in [(vec![large.clone()], large.as_ref()), (vec![sole.clone()], sole.as_ref()), (multi.clone(), multi_exp.as_slice())] {
        let mut s = compress_stream(enc, stream::iter(chunks.into_iter().map(Ok::<Bytes, std::io::Error>)), thr, |e| e);
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
          out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(decompress_all(enc, &out), exp);
      }
    }
    let mut es = compress_stream(CompressionEncoding::Gzip, stream::iter([Ok(Bytes::from_static(b"p")), Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "boom"))]), thr, |e| e);
    assert_eq!(es.next().await.unwrap().unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn bytes_to_native_and_tls_config_digest_caching() {
  use cordis_http::bytes_to_native;
  assert!(bytes_to_native(Bytes::new()).is_empty());
  assert_eq!(bytes_to_native(Bytes::from(vec![1u8, 2, 3, 4, 5])).as_ref(), &[1, 2, 3, 4, 5]);
  let arc_s = Bytes::from(vec![10u8, 20, 30, 40, 50]);
  let arc_c = arc_s.clone();
  assert_eq!((bytes_to_native(arc_s).as_ref(), arc_c.as_ref()), (&[10, 20, 30, 40, 50][..], &[10, 20, 30, 40, 50][..]));
  assert_eq!(bytes_to_native(Bytes::from_static(b"hello-world").slice(6..11)).as_ref(), b"world");
  let base = HttpTlsConfig::new();
  let d = base.digest();
  assert_eq!((base.digest(), base.clone().digest()), (d, d));
  for (m, f) in [
    (base.clone().with_require_pq_kex(true), HttpTlsConfig::new().with_require_pq_kex(true)),
    (base.clone().with_webpki_roots(false), HttpTlsConfig::new().with_webpki_roots(false)),
    (base.clone().with_session_cache_capacity(128), HttpTlsConfig::new().with_session_cache_capacity(128)),
    (base.clone().with_custom_ca_pem(b"dummy-pem".to_vec()), HttpTlsConfig::new().with_custom_ca_pem(b"dummy-pem".to_vec())),
    (base.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec()), HttpTlsConfig::new().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec())),
  ] {
    assert!(m.digest() != d && m.digest() == f.digest());
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bytes_to_native_zero_copy_and_outbound_bodies() {
  let _tls_guard = tls_cache_read_guard().await;
  use cordis_http::bytes_to_native;
  use futures_util::StreamExt;

  // Empty buffers fast-path to empty ntex::util::Bytes.
  assert!(bytes_to_native(Bytes::new()).is_empty());
  assert!(bytes_to_native(Bytes::from(Vec::new())).is_empty());
  assert!(bytes_to_native(Bytes::from(Vec::with_capacity(64))).is_empty());

  // Uniquely-owned Vec-backed Bytes and tail-sliced Bytes convert cleanly via try_into_mut fast path.
  let unique_native = bytes_to_native(Bytes::from(b"uniquely-owned-vec-payload".to_vec()));
  assert_eq!(unique_native.as_ref(), b"uniquely-owned-vec-payload");
  let tail_sliced = bytes_to_native(Bytes::from(b"prefix-suffix".to_vec()).slice(..6));
  assert_eq!(tail_sliced.as_ref(), b"prefix");

  // Native RequestBody handoffs preserve heap WireBytes pointer identity with zero copies.
  let nb_src = ntex::util::Bytes::from(vec![b'n'; 128]);
  let nb_ptr = nb_src.as_ptr();
  match RequestBody::native_bytes(nb_src) {
    RequestBody::Bytes { data, .. } => assert_eq!(data.as_ptr(), nb_ptr),
    other => panic!("expected RequestBody::Bytes, got {other:?}"),
  }
  let nb_clone_src = RequestBody::text("r".repeat(128));
  let nb_clone_ptr = nb_clone_src.as_bytes().unwrap().as_ptr();
  match nb_clone_src.clone() {
    RequestBody::Bytes { data, .. } => assert_eq!(data.as_ptr(), nb_clone_ptr),
    other => panic!("expected RequestBody::Bytes for text(), got {other:?}"),
  }
  let ns_chunk = ntex::util::Bytes::from(vec![b's'; 128]);
  let ns_ptr = ns_chunk.as_ptr();
  let ns_body = RequestBody::native_stream(stream::iter([Ok(ns_chunk)]), None);
  let mut ns_taken = ns_body.take_stream().expect("native stream");
  assert_eq!(ns_taken.next().await.unwrap().unwrap().as_ptr(), ns_ptr);

  // Shared/cloned Bytes falls back to copying without affecting the other clone.
  let shared_a = Bytes::from(b"shared-payload-data".to_vec());
  let shared_b = shared_a.clone();
  let shared_native = bytes_to_native(shared_a);
  assert_eq!(shared_native.as_ref(), b"shared-payload-data");
  assert_eq!(shared_b.as_ref(), b"shared-payload-data");
  assert_ne!(shared_native.as_ptr(), shared_b.as_ptr());

  // Front-sliced Vec-backed Bytes and sliced static Bytes fall back cleanly.
  let front_sliced = bytes_to_native(Bytes::from(b"0123456789".to_vec()).slice(4..9));
  assert_eq!(front_sliced.as_ref(), b"45678");
  let static_sliced = bytes_to_native(Bytes::from_static(b"hello-world").slice(6..11));
  assert_eq!(static_sliced.as_ref(), b"world");

  // End-to-end outbound RequestBody::Bytes and RequestBody::Stream exercise bytes_to_native.
  let server = spawn_http_server(|req| async move { ok_text(req.body) }).await;
  let (_ctx, http) = http_with_base(server.url());

  let kept_clone = Bytes::from(b"shared-body".to_vec());
  for (body, expected) in [
    (RequestBody::bytes(Bytes::new()), b"".as_slice()),
    (RequestBody::bytes(Bytes::from(b"owned-body".to_vec())), b"owned-body".as_slice()),
    (RequestBody::bytes(kept_clone.clone()), b"shared-body".as_slice()),
    (RequestBody::bytes(Bytes::from(b"xx-sliced-yy".to_vec()).slice(3..9)), b"sliced".as_slice()),
  ] {
    let resp = http.post("/echo").body(body).send().await.unwrap();
    assert_eq!((resp.status, resp.bytes().await.unwrap().as_ref()), (200, expected));
  }
  assert_eq!(kept_clone.as_ref(), b"shared-body");

  let stream_shared = Bytes::from(b"[shared]".to_vec());
  let stream_chunks = vec![
    Ok(Bytes::new()),
    Ok(Bytes::from(b"[owned]".to_vec())),
    Ok(stream_shared.clone()),
    Ok(Bytes::from(b"__[sliced]__".to_vec()).slice(2..10)),
    Ok(Bytes::from_static(b"!![static]!!").slice(2..10)),
  ];
  let stream_resp = http.post("/echo").body(RequestBody::stream(stream::iter(stream_chunks), Some("text/plain".into()))).send().await.unwrap();
  assert_eq!((stream_resp.status, stream_resp.text().await.unwrap().as_str()), (200, "[owned][shared][sliced][static]"));
  assert_eq!(stream_shared.as_ref(), b"[shared]");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn fluent_config_builders_timeout_drop_and_connect_codec() {
  let _tls_guard = tls_cache_read_guard().await;
  let rf = RetryConfig::new().max_retries(3).delay(50).max_delay(500).backoff_factor(1.5).jitter(false).methods(["GET", "HEAD"]).status_codes([429, 503]);
  assert_eq!(
    rf,
    RetryConfig {
      max_retries: Some(3),
      delay: Some(50),
      max_delay: Some(500),
      backoff_factor: Some(1.5),
      jitter: Some(false),
      methods: Some(vec!["GET".into(), "HEAD".into()]),
      status_codes: Some(vec![429, 503]),
      ..Default::default()
    }
  );
  validate_http_config(&HttpConfig::new().retry(rf.clone())).unwrap();
  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().backoff_factor(0.5))).unwrap_err().path, "retry.backoff_factor");
  let proxy = ProxyConfig::http("http://127.0.0.1:8080");
  let cfg_f = HttpConfig::new()
    .base_url("http://example.test/api")
    .header("x-one", "1")
    .append_header("x-multi", "a")
    .append_header("x-multi", "b")
    .omit_header("x-drop")
    .user_agent("cordis-test/1.0")
    .bearer_auth("tok-123")
    .timeout(5_000)
    .connect_timeout(1_000)
    .headers_timeout(2_000)
    .body_timeout(3_000)
    .keep_alive(true)
    .pool_idle_timeout(30_000)
    .pool_max_idle_per_host(4)
    .retry(rf.clone())
    .redirect(RedirectMode::Manual)
    .max_redirects(4)
    .max_body_bytes(1024 * 1024)
    .block_private_ips(true)
    .allow_loopback(true)
    .https_only(true)
    .auto_decompress(false)
    .max_decompression_ratio(50)
    .proxy(proxy.clone());
  assert_eq!(
    cfg_f,
    HttpConfig {
      base_url: Some("http://example.test/api".into()),
      headers: cfg_f.headers.clone(),
      timeout: Some(5_000),
      connect_timeout: Some(1_000),
      headers_timeout: Some(2_000),
      body_timeout: Some(3_000),
      read_timeout: None,
      keep_alive: Some(true),
      pool_idle_timeout: Some(30_000),
      pool_max_idle_per_host: Some(4),
      retry: Some(rf),
      redirect: Some(RedirectMode::Manual),
      max_redirects: Some(4),
      max_body_bytes: Some(1024 * 1024),
      block_private_ips: Some(true),
      allow_loopback: Some(true),
      https_only: Some(true),
      http_version: None,
      http2_initial_stream_window_size: None,
      http2_initial_connection_window_size: None,
      http2_max_frame_size: None,
      http2_keep_alive_interval: None,
      auto_decompress: Some(false),
      max_decompression_ratio: Some(50),
      proxy: Some(proxy.clone()),
      tls: None,
      unix_socket: None,
      resolve_overrides: Default::default(),
      local_address: None,
      tcp_nodelay: None,
      tcp_keepalive: None,
      capture_trailers: None,
      capture_timing: None,
      allow_data_urls: None,
      file_root: None,
      cache: None,
      cache_store: None,
      dns_resolver: None,
      on_informational: None,
      expect_continue: None,
      expect_continue_timeout: None,
    }
  );
  validate_http_config(&cfg_f).unwrap();
  assert_eq!(validate_http_config(&HttpConfig::new().base_url("not-a-url")).unwrap_err().path, "base_url");
  let srv = RouteServer::new().fallback(|r| RouteAction::ok_close(r.headers.iter().map(|(k, v)| format!("{k}={v}\n")).collect::<String>().as_bytes())).spawn().await;
  let merged = HttpConfig::new()
    .base_url(srv.url())
    .header("x-keep", "yes")
    .header("x-drop", "removed")
    .user_agent("cordis-fluent/2.0")
    .bearer_auth("secret-token")
    .merge(&HttpConfig::new().omit_header("x-drop").append_header("x-tag", "v1").append_header("x-tag", "v2"));
  let (ctx, http) = single_worker_http(merged);
  let body = get_text(&http, "/echo").await;
  assert!(
    body.contains("user-agent=cordis-fluent/2.0")
      && body.contains("authorization=Bearer secret-token")
      && body.contains("x-keep=yes")
      && !body.contains("x-drop=")
      && body.contains("x-tag=v1")
      && body.contains("x-tag=v2")
  );
  ctx.fiber().dispose().await.unwrap();

  // Timeout & body drop cancel upstream socket promptly
  let spawn_wait_close = |prefix: &'static [u8]| async move {
    let closed = Arc::new(Notify::new());
    let c = Arc::clone(&closed);
    (RouteServer::new().fallback(move |_| RouteAction::wait_close(prefix, Arc::clone(&c))).spawn().await, closed)
  };
  let (stalled, closed_tx) = spawn_wait_close(b"").await;
  let (ctx, http) = single_worker_http(HttpConfig::new().timeout(120));
  assert_err_code(&http.get(stalled.url_for("/hang")).send().await.unwrap_err(), HttpErrorCode::Timeout);
  timed(closed_tx.notified(), "timeout close").await;
  let (drip, body_closed) = spawn_wait_close(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").await;
  drop(http.get(drip.url_for("/drip")).timeout(5_000).send().await.unwrap());
  timed(body_closed.notified(), "drop close").await;
  ctx.fiber().dispose().await.unwrap();

  #[cfg(feature = "tls")]
  for &raw_resp in &[b"HTTP/2.0 200 OK\r\n\r\n".as_slice(), b"HTTP/1.1 200 OK\nX-Bare: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n", b"HTTP/1.1 99 OK\r\n\r\n"] {
    let proxy = spawn_raw_once_server(raw_resp.to_vec()).await;
    let (ctx, http) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(proxy.url())));
    assert_err_code(&http.get("https://example.invalid:443/test").send().await.unwrap_err(), HttpErrorCode::ProtocolError);
    assert_eq!(proxy.accepted_conns(), 1);
    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn perf_fast_paths_noproxy_headers_percent_and_cow_patch() {
  let _tls_guard = tls_cache_read_guard().await;
  use cordis_http::{HostPatternSet, IpRange, decode_percent_lenient, decode_percent_strict, sanitize_parsed_url};
  let p = ProxyConfig::all("http://proxy.test:8080").with_no_proxy("api.test:8080,api.test:9090,wild.test:80,wild.test");
  for (u, is_some) in [("http://api.test:8080/x", false), ("http://api.test:9090/x", false), ("http://api.test:7070/x", true), ("http://wild.test:1234/x", false)] {
    assert_eq!(p.resolve_for(&Url::parse(u).unwrap()).unwrap().is_some(), is_some);
  }
  let mut h = HttpHeaders::new();
  h.set("x-a", "1");
  h.append("x-a", "2");
  let mut dst = ntex::http::HeaderMap::new();
  h.write_to_ntex(&mut dst);
  assert_eq!(HttpHeaders::from_ntex(&dst).get_all("x-a"), &["1", "2"]);
  let mut ne = ntex::http::HeaderMap::new();
  ne.insert(ntex::http::header::HeaderName::from_static("x-b"), ntex::http::header::HeaderValue::from_static("0"));
  h.write_to_ntex(&mut ne);
  let m = HttpHeaders::from_ntex(&ne);
  assert_eq!((m.get("x-b"), m.get_all("x-a")), (Some("0"), vec!["1", "2"]));
  let body = RequestBody::from(b"zero-copy-vec".to_vec());
  assert_eq!((body.as_bytes(), body.content_length(), body.is_replayable()), (Some(b"zero-copy-vec".as_slice()), Some(13), true));
  for (raw, exp) in [
    ("https://u:p@example.com:8443/a/b?c=1", "https://example.com:8443/a/b?c=1"),
    ("https://u:p@example.com:443/a/b", "https://example.com/a/b"),
    ("http://u:p@example.com:80/a/../b", "http://example.com/b"),
    ("https://u:p@EXAMPLE.COM", "https://example.com/"),
  ] {
    assert_eq!(sanitize_url(raw), exp);
  }
  assert_eq!(sanitize_parsed_url(&Url::parse("https://u:p@example.com:8443/x").unwrap()), "https://example.com:8443/x");
  assert_eq!(decode_percent_strict("hello%20world%2F%E2%9C%93").unwrap(), "hello world/\u{2713}");
  assert_eq!((decode_percent_strict("bad%2G"), decode_percent_strict("trunc%2")), (Err("malformed percent-encoding"), Err("malformed percent-encoding")));
  assert_eq!(decode_percent_lenient("a%20b%ZZc%2").as_ref(), "a b%ZZc%2");
  let set = HostPatternSet::from_ip_ranges((10u8..22u8).map(|o| IpRange::parse(&format!("{o}.0.0.0/8")).unwrap()));
  assert!(set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(15, 1, 2, 3))) && !set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(9, 1, 2, 3))) && !set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(22, 0, 0, 1))));
  let proxy = ProxyConfig::all("http://proxy.test:8080").with_no_proxy((0..12).map(|i| format!("svc{i}.internal.test")).collect::<Vec<_>>().join(","));
  assert!(proxy.resolve_for(&Url::parse("https://sub.svc11.internal.test/x").unwrap()).unwrap().is_none());
  assert!(proxy.resolve_for(&Url::parse("https://other.external.test/x").unwrap()).unwrap().is_some());
  let p1 = HeaderPatch::new().set("X-A", "1");
  let mut p2 = p1.clone();
  p2.push_set("X-B", "2");
  let mut p3 = p2.clone();
  p3.push_set("X-B", "3");
  for (p, a, b) in [(&p1, Some("1"), None), (&p2, Some("1"), Some("2")), (&p3, Some("1"), Some("3"))] {
    let mut hh = HttpHeaders::new();
    p.apply_to(&mut hh);
    assert_eq!((hh.get("x-a"), hh.get("x-b")), (a, b));
  }
  #[cfg(feature = "json")]
  assert_eq!(serde_json::from_str::<HeaderPatch>(&serde_json::to_string(&p3).unwrap()).unwrap(), p3);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn deserialized_header_patch_normalizes_case_and_guards_auto_decompress() {
  let _tls_guard = tls_cache_read_guard().await;
  use cordis_http::HeaderPatchOp;
  #[derive(Serialize)]
  struct RawPatchWire<'a> {
    ops: &'a [(&'a str, HeaderPatchOp)],
  }
  let deser = |ops: &[(&str, HeaderPatchOp)]| from_postcard_bytes::<HeaderPatch>(&to_postcard_bytes(&RawPatchWire { ops }).unwrap()).unwrap();
  let p_range = deser(&[("RANGE", HeaderPatchOp::Set("bytes=0-10".into()))]);
  assert_eq!((&p_range, p_range.entries()), (&HeaderPatch::new().set("range", "bytes=0-10"), &[("range".to_owned(), HeaderPatchOp::Set("bytes=0-10".into()))][..]));
  let p_ae = deser(&[("X-Custom", HeaderPatchOp::Set("1".into())), ("Accept-Encoding", HeaderPatchOp::Set("identity".into()))]);
  assert_eq!(p_ae, HeaderPatch::new().set("x-custom", "1").set("accept-encoding", "identity"));
  #[cfg(feature = "json")]
  {
    assert_eq!(serde_json::from_str::<HeaderPatch>(r#"{"ops":[["Range",{"Set":"bytes=0-3"}]]}"#).unwrap(), HeaderPatch::new().set("range", "bytes=0-3"));
    assert_eq!(serde_json::from_str::<HeaderPatch>(r#"{"ops":[["ACCEPT-ENCODING",{"Set":"gzip"}]]}"#).unwrap(), HeaderPatch::new().set("accept-encoding", "gzip"));
  }
  let (_ctx, http, t) = make_client(2, &HeaderPatch::new(), None);
  http.request("/r", RequestConfig { config: HttpConfig { headers: p_range, ..Default::default() }, ..req() }).await.unwrap();
  let h = t.take_headers();
  assert_eq!((h.get("range"), h.contains("accept-encoding")), (Some("bytes=0-10"), false));
  http.request("/ae", RequestConfig { config: HttpConfig { headers: p_ae, ..Default::default() }, ..req() }).await.unwrap();
  let h = t.take_headers();
  assert_eq!((h.get("accept-encoding"), h.get("x-custom")), (Some("identity"), Some("1")));
  let (_ctx_b, http_b, t_b) = make_client(2, &HeaderPatch::new().set("range", "bytes=0-5"), None);
  http_b.request("/o", RequestConfig { config: HttpConfig { headers: deser(&[("RANGE", HeaderPatchOp::Omit)]), ..Default::default() }, ..req() }).await.unwrap();
  let h = t_b.take_headers();
  assert!(!h.contains("range") && h.contains("accept-encoding"));
  #[cfg(feature = "compression")]
  {
    let plain = b"hello-cordis-auto-decompress-guard-payload";
    let gz = Arc::new(compression::gzip_bytes(plain));
    let (gz_s, seen_ae) = (Arc::clone(&gz), Arc::new(Mutex::new(Vec::<Option<String>>::new())));
    let sa_s = Arc::clone(&seen_ae);
    let srv = RouteServer::new()
      .fallback(move |r| {
        sa_s.lock().unwrap().push(r.header("accept-encoding").map(str::to_owned));
        RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "gzip"), ("Content-Length", &gz_s.len().to_string()), ("Connection", "close")], &gz_s), false)
      })
      .spawn()
      .await;
    let (ctx_l, http_l) = single_worker_http(HttpConfig::new().base_url(srv.url()));
    assert_eq!(http_l.get("/base").send().await.unwrap().bytes().await.unwrap().as_ref(), plain);
    for (p, ops) in [("/range", &[("Range", HeaderPatchOp::Set("bytes=0-99".into()))][..]), ("/ae", &[("ACCEPT-ENCODING", HeaderPatchOp::Set("gzip".into()))][..])] {
      assert_eq!(req_bytes(&http_l, p, RequestConfig { config: HttpConfig { headers: deser(ops), ..Default::default() }, ..req() }).await.as_ref(), gz.as_slice());
    }
    let rec = seen_ae.lock().unwrap().clone();
    assert!(rec.len() == 3 && rec[0].is_some() && rec[1].is_none() && rec[2].as_deref() == Some("gzip"));
    ctx_l.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn unified_redirect_state_machine_first_hop_and_multi_hop() {
  let _tls_guard = tls_cache_read_guard().await;
  use cordis_http::{RedirectAction, RedirectHop};
  type RecB = (String, Option<String>, Option<String>, Option<String>, Option<String>, Vec<u8>);
  let seen_b = Arc::new(Mutex::new(Vec::<RecB>::new()));
  let sb = Arc::clone(&seen_b);
  let origin_b = RouteServer::new()
    .route("/final", move |r| {
      sb.lock().unwrap().push((
        r.method.clone(),
        r.header("authorization").map(str::to_owned),
        r.header("proxy-authorization").map(str::to_owned),
        r.header("cookie").map(str::to_owned),
        r.header("x-trace").map(str::to_owned),
        r.body.clone(),
      ));
      RouteAction::ok_close(b"reached-b")
    })
    .route("/stream-big", |_| RouteAction::chunked("application/octet-stream", &[b"0123456789", b"0123456789"], false))
    .route("/stream-small", |_| RouteAction::chunked("application/octet-stream", &[b"01234"], false))
    .spawn()
    .await;
  let (b_final, b_big, b_small) = (Arc::new(origin_b.url_for("/final")), Arc::new(origin_b.url_for("/stream-big")), Arc::new(origin_b.url_for("/stream-small")));
  let seen_a = Arc::new(Mutex::new(Vec::<(String, Option<String>, Option<String>, Vec<u8>)>::new()));
  let (sa1, sa2, bf1, bf2, bf3, bf4, bf5, bb1, bb2, bs1) = (
    Arc::clone(&seen_a),
    Arc::clone(&seen_a),
    Arc::clone(&b_final),
    Arc::clone(&b_final),
    Arc::clone(&b_final),
    Arc::clone(&b_final),
    Arc::clone(&b_final),
    Arc::clone(&b_big),
    Arc::clone(&b_big),
    Arc::clone(&b_small),
  );
  let origin_a = RouteServer::new()
    .route("/cred-start", |_| RouteAction::redirect(302, "/cred-mid"))
    .route("/cred-mid", move |r| {
      sa1.lock().unwrap().push((r.method.clone(), r.header("authorization").map(str::to_owned), r.header("cookie").map(str::to_owned), r.body.clone()));
      RouteAction::redirect(302, &bf1)
    })
    .route("/cred-direct", move |_| RouteAction::redirect(302, &bf2))
    .route("/bad-scheme-first", |_| RouteAction::redirect(302, "ftp://example.test/disallowed"))
    .route("/bad-scheme-multi", |_| RouteAction::redirect(302, "/bad-scheme-hop2"))
    .route("/bad-scheme-hop2", |_| RouteAction::redirect(302, "file:///etc/passwd"))
    .route("/downgrade-301", |_| RouteAction::redirect(301, "/downgrade-302"))
    .route("/downgrade-302", move |_| RouteAction::redirect(302, &bf3))
    .route("/downgrade-303", move |_| RouteAction::redirect(303, &bf4))
    .route("/preserve-307", |_| RouteAction::redirect(307, "/preserve-308"))
    .route("/preserve-308", move |r| {
      sa2.lock().unwrap().push((r.method.clone(), r.header("authorization").map(str::to_owned), r.header("cookie").map(str::to_owned), r.body.clone()));
      RouteAction::redirect(308, &bf5)
    })
    .route("/limit-first", move |_| RouteAction::redirect(302, &bb1))
    .route("/limit-multi", |_| RouteAction::redirect(302, "/limit-hop2"))
    .route("/limit-hop2", move |_| RouteAction::redirect(302, &bb2))
    .route("/limit-ok-multi", |_| RouteAction::redirect(302, "/limit-ok-hop2"))
    .route("/limit-ok-hop2", move |_| RouteAction::redirect(302, &bs1))
    .spawn()
    .await;

  for retries in [0u32, 1] {
    let cfg = if retries > 0 { HttpConfig::new().retry(RetryConfig::new().max_retries(retries).delay(1).jitter(false)) } else { HttpConfig::new() };
    let (ctx, http) = single_worker_http(cfg);
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    assert_eq!(
      http
        .get(origin_a.url_for("/cred-start"))
        .header("authorization", "Bearer secret")
        .header("proxy-authorization", "Basic cHJveHk=")
        .header("cookie", "sid=abc")
        .header("x-trace", "keep-me")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
      "reached-b"
    );
    let a1 = seen_a.lock().unwrap().pop().unwrap();
    assert_eq!((a1.0.as_str(), a1.1.as_deref(), a1.2.as_deref()), ("GET", Some("Bearer secret"), Some("sid=abc")));
    let b1 = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((b1.0.as_str(), b1.1.as_deref(), b1.2.as_deref(), b1.3.as_deref(), b1.4.as_deref()), ("GET", None, None, None, Some("keep-me")));
    assert_eq!(
      http.get(origin_a.url_for("/cred-direct")).header("authorization", "Bearer secret").header("cookie", "sid=abc").header("x-trace", "direct").send().await.unwrap().text().await.unwrap(),
      "reached-b"
    );
    let bd = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((bd.1.as_deref(), bd.3.as_deref(), bd.4.as_deref()), (None, None, Some("direct")));
    expect_err_code(http.get(origin_a.url_for("/bad-scheme-first")).send().await, HttpErrorCode::RedirectError);
    expect_err_code(http.get(origin_a.url_for("/bad-scheme-multi")).send().await, HttpErrorCode::RedirectError);
    for p in ["/downgrade-301", "/downgrade-303"] {
      http.post(origin_a.url_for(p)).body("post-payload").send().await.unwrap().text().await.unwrap();
      let r = seen_b.lock().unwrap().pop().unwrap();
      assert_eq!((r.0.as_str(), r.5.as_slice()), ("GET", b"".as_slice()));
    }
    assert_eq!(http.head(origin_a.url_for("/downgrade-303")).send().await.unwrap().status, 200);
    assert_eq!(seen_b.lock().unwrap().pop().unwrap().0, "HEAD");
    seen_a.lock().unwrap().clear();
    http.post(origin_a.url_for("/preserve-307")).body("keep-body").send().await.unwrap().text().await.unwrap();
    let (a308, r307) = (seen_a.lock().unwrap().pop().unwrap(), seen_b.lock().unwrap().pop().unwrap());
    assert_eq!((a308.0.as_str(), a308.3.as_slice(), r307.0.as_str(), r307.5.as_slice()), ("POST", b"keep-body".as_slice(), "POST", b"keep-body".as_slice()));
    expect_err_code(
      http.post(origin_a.url_for("/preserve-307")).body(RequestBody::stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"non-replayable"))])), None)).send().await,
      HttpErrorCode::RedirectError,
    );
    let hops = Arc::new(Mutex::new(Vec::new()));
    let hc = Arc::clone(&hops);
    type HopFut = std::pin::Pin<Box<dyn Future<Output = Result<RedirectAction, HttpError>> + Send>>;
    assert_eq!(
      http
        .get(origin_a.url_for("/cred-start"))
        .on_redirect(Arc::new(move |h: RedirectHop| {
          hc.lock().unwrap().push((h.hop, h.status, h.previous.len()));
          Box::pin(async { Ok(RedirectAction::follow()) }) as HopFut
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
      "reached-b"
    );
    assert_eq!(*hops.lock().unwrap(), vec![(1, 302, 1), (2, 302, 2)]);
    let stopped = http.get(origin_a.url_for("/cred-start")).on_redirect(Arc::new(|_: RedirectHop| Box::pin(async { Ok(RedirectAction::stop()) }) as HopFut)).send().await.unwrap();
    assert_eq!((stopped.status, stopped.headers.get("location")), (302, Some("/cred-mid")));
    assert_err_code_msg(
      &http.get(origin_a.url_for("/cred-start")).on_redirect(Arc::new(|_: RedirectHop| Box::pin(async { Err(HttpError::config_error("hook-rejected")) }) as HopFut)).send().await.unwrap_err(),
      HttpErrorCode::ConfigError,
      "hook-rejected",
    );
    for p in ["/limit-first", "/limit-multi"] {
      assert_err_code(&http.get(origin_a.url_for(p)).max_body_bytes(10).send().await.unwrap().bytes().await.unwrap_err(), HttpErrorCode::ResponseBodyTooLarge);
    }
    assert_eq!(http.get(origin_a.url_for("/limit-ok-multi")).max_body_bytes(10).send().await.unwrap().bytes().await.unwrap().as_ref(), b"01234");
    ctx.fiber().dispose().await.unwrap();
  }
}

#[test]
fn config_schema_roundtrip_default_populated_and_rejects_phantoms() {
  use cordis_spec::{ConfigObject, ConfigValue};
  let schema = cordis_http::config_schema();
  assert!(schema.validate(&ConfigValue::Object(ConfigObject::new())).is_ok());
  let mut proxy = ConfigObject::new();
  for (k, v) in [
    ("http_proxy", ConfigValue::String("http://127.0.0.1:8080".into())),
    ("https_proxy", ConfigValue::String("http://127.0.0.1:8443".into())),
    ("all_proxy", ConfigValue::Null),
    ("no_proxy", ConfigValue::String("localhost,.internal".into())),
  ] {
    proxy.insert(k, v);
  }
  let mut set_v = ConfigObject::new();
  set_v.insert("Set", ConfigValue::String("ok".into()));
  let mut headers = ConfigObject::new();
  headers.insert(
    "ops",
    ConfigValue::Array(vec![
      ConfigValue::Array(vec![ConfigValue::String("x-custom".into()), ConfigValue::Object(set_v)]),
      ConfigValue::Array(vec![ConfigValue::String("authorization".into()), ConfigValue::String("Omit".into())]),
    ]),
  );
  let mut pop = ConfigObject::new();
  pop.insert("proxy", ConfigValue::Object(proxy));
  pop.insert("headers", ConfigValue::Object(headers));
  pop.insert("max_decompression_ratio", ConfigValue::Int(0));
  pop.insert("https_only", ConfigValue::Bool(true));
  assert!(schema.validate(&ConfigValue::Object(pop)).is_ok());
  for (k, v) in [
    ("proxy_agent", ConfigValue::String("http://127.0.0.1:8080".into())),
    ("max_sse_event_bytes", ConfigValue::Int(1024)),
    ("no_proxy", ConfigValue::String("localhost".into())),
    ("unknown_bogus_field", ConfigValue::Bool(true)),
  ] {
    let mut bad = ConfigObject::new();
    bad.insert(k, v);
    let err = schema.validate(&ConfigValue::Object(bad)).unwrap_err();
    assert!(err.path.contains(k) || err.message.contains(k));
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    let dj = serde_json::to_value(HttpConfig::default()).unwrap();
    assert!(schema.validate(&json_to_cv(&dj)).is_ok());
    let _: HttpConfig = serde_json::from_value(dj).unwrap();
    let full = HttpConfig {
      proxy: Some(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy("localhost,127.0.0.1")),
      headers: HeaderPatch::new().set("x-app", "cordis").omit("x-drop"),
      pool_idle_timeout: Some(45_000),
      pool_max_idle_per_host: Some(6),
      max_decompression_ratio: Some(0),
      https_only: Some(true),
      ..Default::default()
    };
    let fj = serde_json::to_value(&full).unwrap();
    assert!(schema.validate(&json_to_cv(&fj)).is_ok());
    let rt: HttpConfig = serde_json::from_value(fj).unwrap();
    let rp = rt.proxy.unwrap();
    assert_eq!(
      (rp.http_proxy.as_deref(), rp.no_proxy.as_deref(), rt.pool_idle_timeout, rt.pool_max_idle_per_host, rt.max_decompression_ratio, rt.https_only),
      (Some("http://127.0.0.1:8080"), Some("localhost,127.0.0.1"), Some(45_000), Some(6), Some(0), Some(true))
    );
    let pc_rt: HttpConfig = from_postcard_bytes(&to_postcard_bytes(&full).unwrap()).unwrap();
    assert_eq!(pc_rt, full);
  }
  let pc_only = HttpConfig::new().https_only(true);
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&pc_only).unwrap()).unwrap().https_only, Some(true));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
http_test!(current_thread codec_multiframe_stacked_budget_and_bombs, {
  use cordis_http::{CompressionEncoding, codec};
  let zstd_unsized = |d: &[u8]| {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    std::io::Write::write_all(&mut enc, d).unwrap();
    enc.finish().unwrap()
  };
  let (mut mz, mut mg, mut exp) = (Vec::new(), Vec::new(), Vec::new());
  for i in 0..5u8 {
    let p = format!("frame-{i}:payload;").into_bytes();
    mz.extend_from_slice(&zstd_unsized(&p));
    mg.extend_from_slice(&codec::compress_bytes(CompressionEncoding::Gzip, &p).unwrap());
    exp.extend_from_slice(&p);
  }
  assert_eq!((codec::decompress_bytes(CompressionEncoding::Zstd, &mz, None, None).unwrap(), codec::decompress_bytes(CompressionEncoding::Gzip, &mg, None, None).unwrap()), (exp.clone(), exp.clone()));
  let (fe_z, fe_g) = (zstd_unsized(b"").repeat(9), codec::compress_bytes(CompressionEncoding::Gzip, b"").unwrap().repeat(9));
  let (ff_z, ff_g) = (zstd_unsized(b"a").repeat(65), codec::compress_bytes(CompressionEncoding::Gzip, b"a").unwrap().repeat(65));
  for (enc, data) in [(CompressionEncoding::Zstd, &fe_z), (CompressionEncoding::Gzip, &fe_g), (CompressionEncoding::Zstd, &ff_z), (CompressionEncoding::Gzip, &ff_g)] {
    assert_eq!(codec::decompress_bytes(enc, data, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  }
  let va = zstd_unsized(b"first-valid-secret-payload");
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &va[..va.len() / 2], None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &zstd_unsized(b"clean-after-reset"), None, None).unwrap(), b"clean-after-reset");

  let payload = prng_bytes(0x9e37_79b9_7f4a_7c15, 96 * 1024, 0xff);
  let l1_2 = codec::compress_bytes(CompressionEncoding::Deflate, &payload).unwrap();
  let wire_2 = codec::compress_bytes(CompressionEncoding::Gzip, &l1_2).unwrap();
  let tight_2 = wire_2.len() + 64;
  let l1_4 = codec::compress_bytes(CompressionEncoding::Gzip, &payload).unwrap();
  let l2_4 = codec::compress_bytes(CompressionEncoding::Deflate, &l1_4).unwrap();
  let l3_4 = codec::compress_bytes(CompressionEncoding::Zstd, &l2_4).unwrap();
  let wire_4 = codec::compress_bytes(CompressionEncoding::Gzip, &l3_4).unwrap();
  let tight_4 = [payload.len(), l1_4.len(), l2_4.len(), l3_4.len(), wire_4.len()].into_iter().max().unwrap() + 64;
  let mut outer_in = Vec::with_capacity(128 * 1024 + 32);
  outer_in.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
  outer_in.extend_from_slice(&(128 * 1024u32).to_le_bytes());
  outer_in.resize(8 + 128 * 1024, 0u8);
  outer_in.extend_from_slice(&codec::compress_bytes(CompressionEncoding::Zstd, b"ok").unwrap());
  let outer_bomb = codec::compress_bytes(CompressionEncoding::Gzip, &outer_in).unwrap();
  let inner_bomb = codec::compress_bytes(CompressionEncoding::Gzip, &codec::compress_bytes(CompressionEncoding::Zstd, &vec![0u8; 128 * 1024]).unwrap()).unwrap();
  let stacked_wire = codec::compress_bytes(CompressionEncoding::Gzip, &codec::compress_bytes(CompressionEncoding::Zstd, &vec![0u8; 64 * 1024]).unwrap()).unwrap();
  assert!(outer_bomb.len() < 4096 && inner_bomb.len() < 4096);

  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/empty-flood" => (200, vec![("Content-Encoding".into(), "zstd".into())], fe_z.clone()),
    "/frame-flood" => (200, vec![("Content-Encoding".into(), "zstd".into())], ff_z.clone()),
    "/stacked-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], stacked_wire.clone()),
    "/multi-ok" => (200, vec![("Content-Encoding".into(), "zstd".into())], mz.clone()),
    "/stacked-2" => (200, vec![("Content-Encoding".into(), "deflate, gzip".into())], wire_2.clone()),
    "/stacked-4" => (200, vec![("Content-Encoding".into(), "gzip, deflate, zstd, gzip".into())], wire_4.clone()),
    "/outer-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], outer_bomb.clone()),
    "/inner-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], inner_bomb.clone()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (ctx, http) = http_with_base(server.url());
  for p in ["/empty-flood", "/frame-flood"] {
    assert_eq!(http.get(p).send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  }
  assert_eq!(http.get("/stacked-bomb").max_body_bytes(8 * 1024).send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert_eq!(http.get("/multi-ok").send().await.unwrap().bytes().await.unwrap().as_ref(), exp.as_slice());
  assert_eq!(http.get("/stacked-2").max_body_bytes(tight_2).max_decompression_ratio(1).send().await.unwrap().bytes().await.unwrap().as_ref(), payload.as_slice());
  let ticked = Arc::new(AtomicUsize::new(0));
  let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let (tb, db) = (Arc::clone(&ticked), Arc::clone(&done));
  let resp_4 = http.get("/stacked-4").max_body_bytes(tight_4).max_decompression_ratio(2).send().await.unwrap();
  let (decompressed_4, ()) = timed(
    async {
      tokio::join!(
        async {
          let bytes = resp_4.bytes().await.unwrap();
          db.store(true, Ordering::SeqCst);
          bytes
        },
        async move {
          while !done.load(Ordering::SeqCst) {
            tb.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
          }
        }
      )
    },
    "non-blocking stacked decompression",
  )
  .await;
  assert_eq!(decompressed_4.as_ref(), payload.as_slice());
  assert!(ticked.load(Ordering::SeqCst) > 0, "reactor task must tick concurrently before offloaded decompression completes");
  for p in ["/outer-bomb", "/inner-bomb"] {
    assert_eq!(http.get(p).max_body_bytes(16 * 1024).max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
    assert_eq!(http.get(p).max_body_bytes(512 * 1024).max_decompression_ratio(10).send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn codec_forged_zstd_deflate_limits_and_buffer_cap() {
  use cordis_http::{CompressionEncoding, codec};
  // Forged Zstd Frame_Content_Size
  for claimed in [u64::MAX, usize::MAX as u64, isize::MAX as u64, 1u64 << 30] {
    for trunc in [false, true] {
      let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
      f.extend_from_slice(&claimed.to_le_bytes());
      f.extend_from_slice(if trunc { &[0x01][..] } else { &[0x01, 0x00, 0x00][..] });
      for (mb, mr) in [(None, None), (Some(1024), None), (None, Some(10))] {
        let exp = if mb.is_some() && !trunc && claimed < u64::MAX { HttpErrorCode::ResponseBodyTooLarge } else { HttpErrorCode::DecodeError };
        assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &f, mb, mr).unwrap_err().code(), Some(exp));
      }
    }
  }
  for size in [16 * 1024usize, 256 * 1024, 300 * 1024] {
    let p: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let c = codec::compress_bytes(CompressionEncoding::Zstd, &p).unwrap();
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &c, None, None).unwrap(), p);
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &c, Some(size), None).unwrap(), p);
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &c, Some(size - 1), None).unwrap_err().code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  }
  // Deflate trailing empty blocks exact limit
  let deflate_trailing = |payload: &[u8], zlib: bool, finish: bool| {
    let (mut comp, mut out) = (flate2::Compress::new(flate2::Compression::default(), zlib), Vec::new());
    let mut step = |inp: &[u8], flush: flate2::FlushCompress| {
      let mut pos = 0;
      loop {
        if out.len() == out.capacity() {
          out.reserve(out.capacity().max(256));
        }
        let bi = comp.total_in();
        let st = comp.compress_vec(&inp[pos..], &mut out, flush).unwrap();
        pos += (comp.total_in() - bi) as usize;
        if (flush == flate2::FlushCompress::Finish && st == flate2::Status::StreamEnd) || (flush != flate2::FlushCompress::Finish && pos >= inp.len() && out.len() < out.capacity()) {
          break;
        }
      }
    };
    step(payload, flate2::FlushCompress::Sync);
    for _ in 0..4 {
      step(&[], flate2::FlushCompress::Sync);
    }
    if finish {
      step(&[], flate2::FlushCompress::Finish);
    }
    out
  };
  const LIM: usize = 4096;
  let p4k: Vec<u8> = (0..LIM).map(|i| ((i * 17 + 3) % 251) as u8).collect();
  let mut p4k1 = p4k.clone();
  p4k1.push(b'X');
  for zlib in [false, true] {
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Deflate, &deflate_trailing(&p4k, zlib, true), Some(LIM), None).unwrap(), p4k);
    assert_err_code_msg(
      &codec::decompress_bytes(CompressionEncoding::Deflate, &deflate_trailing(&p4k1, zlib, true), Some(LIM), None).unwrap_err(),
      HttpErrorCode::ResponseBodyTooLarge,
      "max_body_bytes",
    );
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Deflate, &deflate_trailing(&p4k, zlib, false), Some(LIM), None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  }
  let mut crc = flate2::Crc::new();
  crc.update(&p4k);
  let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
  gz.extend_from_slice(&deflate_trailing(&p4k, false, true));
  gz.extend_from_slice(&crc.sum().to_le_bytes());
  gz.extend_from_slice(&crc.amount().to_le_bytes());
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &gz, Some(LIM), None).unwrap(), p4k);
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &gz[..gz.len() - 9], Some(LIM), None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));

  // Buffer growth cap
  let cap_lim = 16 * 1024 + 137;
  let (exact, over1, bomb) = (vec![b'A'; cap_lim], vec![b'A'; cap_lim + 1], vec![0u8; 256 * 1024]);
  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let out = codec::decompress_bytes(enc, &codec::compress_bytes(enc, &exact).unwrap(), Some(cap_lim), Some(0)).unwrap();
    assert!(out == exact && out.capacity() <= cap_lim);
    for ov in [&over1, &bomb] {
      assert_err_code_msg(
        &codec::decompress_bytes(enc, &codec::compress_bytes(enc, ov).unwrap(), Some(cap_lim), Some(0)).unwrap_err(),
        HttpErrorCode::ResponseBodyTooLarge,
        "decompressed body exceeded max_body_bytes",
      );
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn decompression_offload_uses_output_expansion_not_only_input_size() {
  use cordis_http::{CompressionEncoding, codec};
  let (small_p, large_p) = (vec![b's'; 1024], vec![0u8; 128 * 1024]);
  let (small_gz, large_gz) = (codec::compress_bytes(CompressionEncoding::Gzip, &small_p).unwrap(), codec::compress_bytes(CompressionEncoding::Gzip, &large_p).unwrap());
  assert!(small_gz.len() < 8192 && large_gz.len() < 8192);
  struct Mock(Vec<u8>, Vec<u8>);
  impl HttpTransport for Mock {
    fn fetch(&self, url: Url, _: FetchInit) -> FetchFuture {
      let (data, streamed) = match url.path() {
        "/small-buf" => (self.0.clone(), false),
        "/large-buf" => (self.1.clone(), false),
        "/large-stream" => (self.1.clone(), true),
        _ => (Vec::new(), false),
      };
      Box::pin(async move {
        let h = HttpHeaders::new().with("content-encoding", "gzip");
        Ok(if streamed { HttpResponse::streaming(200, "OK", stream::once(async move { Ok(Bytes::from(data)) })) } else { HttpResponse::new(200, "OK", data) }.with_url(url.to_string()).with_headers(h))
      })
    }
  }
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
  rt.block_on(async move {
    let (ctx, http) = http_with_transport(HttpConfig::new().max_decompression_ratio(0), Arc::new(Mock(small_gz, large_gz)));
    let (ent_tx, ent_rx) = tokio::sync::oneshot::channel::<()>();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || {
      let _ = (ent_tx.send(()), rel_rx.recv());
    });
    timed(ent_rx, "blocker").await.unwrap();
    assert_eq!(timed(async { http.get("http://codec.test/small-buf").send().await.unwrap().bytes().await.unwrap() }, "inline").await.as_ref(), small_p.as_slice());
    let f1 = async { http.get("http://codec.test/large-buf").send().await.unwrap().bytes().await.unwrap() };
    let f2 = async { http.get("http://codec.test/large-stream").send().await.unwrap().bytes().await.unwrap() };
    tokio::pin!(f1, f2);
    let mut both_pending = true;
    for _ in 0..8 {
      tokio::select! { biased; _ = &mut f1 => { both_pending = false; break; } _ = &mut f2 => { both_pending = false; break; } _ = tokio::task::yield_now() => {} }
    }
    assert!(both_pending);
    rel_tx.send(()).unwrap();
    blocker.await.unwrap();
    assert_eq!((timed(f1, "buf").await.as_ref(), timed(f2, "stream").await.as_ref()), (large_p.as_slice(), large_p.as_slice()));
    ctx.fiber().dispose().await.unwrap();
  });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
http_test!(zstd_streaming_eof_drains_buffered_output_and_enforces_limits, {
  use cordis_http::{CompressionEncoding, codec};
  let p96: Vec<u8> = (0..96 * 1024).map(|i| b"cordis-zstd-eof-"[i % 16]).collect();
  let p300: Vec<u8> = (0..300 * 1024).map(|i| b"zstd-high-ratio-stream-payload!!"[i % 32]).collect();
  let z96 = codec::compress_bytes(CompressionEncoding::Zstd, &p96).unwrap();
  let z300 = codec::compress_bytes(CompressionEncoding::Zstd, &p300).unwrap();
  assert!(z96.len() < 1024 && z300.len() < 1024, "expected high compression ratio: z96={}, z300={}", z96.len(), z300.len());
  let trunc_small = z96[..z96.len() / 2].to_vec();
  let trunc_tail = z300[..z300.len() - 4].to_vec();

  struct ZstdStreamMock {
    z96: Vec<u8>,
    z300: Vec<u8>,
    trunc_small: Vec<u8>,
    trunc_tail: Vec<u8>,
  }
  impl HttpTransport for ZstdStreamMock {
    fn fetch(&self, url: Url, _: FetchInit) -> FetchFuture {
      let (data, step) = match url.path() {
        "/96k-one" => (self.z96.clone(), usize::MAX),
        "/96k-chunks" => (self.z96.clone(), 16),
        "/300k-one" => (self.z300.clone(), usize::MAX),
        "/300k-chunks" => (self.z300.clone(), 16),
        "/trunc-small" => (self.trunc_small.clone(), 8),
        "/trunc-tail" => (self.trunc_tail.clone(), 16),
        _ => (Vec::new(), usize::MAX),
      };
      Box::pin(async move {
        let chunks: Vec<Result<Bytes, HttpError>> = data.chunks(step.max(1)).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        let h = HttpHeaders::new().with("content-encoding", "zstd");
        Ok(HttpResponse::streaming(200, "OK", stream::iter(chunks)).with_url(url.to_string()).with_headers(h))
      })
    }
  }
  let mock = Arc::new(ZstdStreamMock { z96: z96.clone(), z300: z300.clone(), trunc_small: trunc_small.clone(), trunc_tail: trunc_tail.clone() });
  let (ctx, http) = http_with_transport(HttpConfig::new().max_decompression_ratio(0), mock);
  for (path, exp) in [("/96k-one", &p96), ("/96k-chunks", &p96), ("/300k-one", &p300), ("/300k-chunks", &p300)] {
    assert_eq!(http.get(format!("http://zstd.test{path}")).send().await.unwrap().bytes().await.unwrap().as_ref(), exp.as_slice(), "path={path}");
  }
  // Budget enforcement at EOF drain (max_body_bytes exact vs -1, and ratio bomb)
  assert_eq!(http.get("http://zstd.test/96k-one").max_body_bytes(p96.len()).send().await.unwrap().bytes().await.unwrap().as_ref(), p96.as_slice());
  assert_err_code(&http.get("http://zstd.test/96k-one").max_body_bytes(p96.len() - 1).send().await.unwrap().bytes().await.unwrap_err(), HttpErrorCode::ResponseBodyTooLarge);
  assert_err_code(&http.get("http://zstd.test/300k-one").max_decompression_ratio(100).send().await.unwrap().bytes().await.unwrap_err(), HttpErrorCode::DecodeError);
  // Genuinely truncated frames must still fail
  for path in ["/trunc-small", "/trunc-tail"] {
    assert_err_code(&http.get(format!("http://zstd.test{path}")).send().await.unwrap().bytes().await.unwrap_err(), HttpErrorCode::DecodeError);
  }
  ctx.fiber().dispose().await.unwrap();

  // End-to-end streaming HTTP responses over local TCP with chunked transfer encoding
  let (z96_s, z300_s, trunc_s) = (z96, z300, trunc_small);
  let srv = spawn_raw_server(move |mut sock| {
    let (z96_s, z300_s, trunc_s) = (z96_s.clone(), z300_s.clone(), trunc_s.clone());
    async move {
      let mut leftover = Vec::new();
      if let Some((req_line, _, _)) = read_http_request(&mut sock, &mut leftover).await {
        let path = request_path(&req_line);
        let data = match path {
          "/96k" => &z96_s[..],
          "/300k" => &z300_s[..],
          "/trunc" => &trunc_s[..],
          _ => &[],
        };
        let parts: Vec<&[u8]> = data.chunks(16).collect();
        let wire = http_chunked_encoded("zstd", &parts);
        let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, &wire).await;
      }
    }
  })
  .await;
  let (ctx2, http2) = single_worker_http(HttpConfig::new().base_url(srv.url()).max_decompression_ratio(0));
  assert_eq!(http2.get("/96k").send().await.unwrap().bytes().await.unwrap().as_ref(), p96.as_slice());
  assert_eq!(http2.get("/300k").send().await.unwrap().bytes().await.unwrap().as_ref(), p300.as_slice());
  assert_err_code(&http2.get("/trunc").send().await.unwrap().bytes().await.unwrap_err(), HttpErrorCode::DecodeError);
  ctx2.fiber().dispose().await.unwrap();
});

#[test]
fn parse_port_bytes_boundary_cases() {
  use cordis_http::parse_port_bytes;
  for (raw, exp) in [
    (b"".as_slice(), None),
    (b"0", Some(0)),
    (b"80", Some(80)),
    (b"443", Some(443)),
    (b"65535", Some(65535)),
    (b"65536", None),
    (b"99999", None),
    (b"80a", None),
    (b"+80", None),
    (b"-1", None),
    (b" 80", None),
    (b"80 ", None),
    (b"/", None),
    (b":", None),
    (b"00", Some(0)),
    (b"00080", Some(80)),
    (b"000080", Some(80)),
    (b"065535", Some(65535)),
    (b"065536", None),
  ] {
    assert_eq!(parse_port_bytes(raw), exp, "raw={raw:?}");
  }
}

#[test]
fn http_config_resolve_overrides_validation_merge_and_serialization() {
  use std::net::SocketAddr;
  let a1: SocketAddr = "127.0.0.1:8080".parse().unwrap();
  let a2: SocketAddr = "127.0.0.1:8081".parse().unwrap();
  let a3: SocketAddr = "[::1]:9090".parse().unwrap();

  let base = HttpConfig::new().resolve("API.Example.COM", a1);
  assert!(!base.is_empty());
  assert_eq!(base.resolve_overrides.get("api.example.com"), Some(&vec![a1]));
  validate_http_config(&base).unwrap();

  let ov = HttpConfig::new().resolve_to_addrs("API.Example.COM", [a2, a3]).resolve("Other.Test", a3);
  let merged = base.merge(&ov);
  assert_eq!(merged.resolve_overrides.get("api.example.com"), Some(&vec![a2, a3]));
  assert_eq!(merged.resolve_overrides.get("other.test"), Some(&vec![a3]));
  assert_eq!(HttpConfig::merge_all([&base, &ov]), merged);

  let empty_host_err = validate_http_config(&HttpConfig::new().resolve("", a1)).unwrap_err();
  assert!(empty_host_err.message.contains("hostname must not be empty"), "unexpected error: {empty_host_err}");
  let ws_host_err = validate_http_config(&HttpConfig::new().resolve("   ", a1)).unwrap_err();
  assert!(ws_host_err.message.contains("hostname must not be empty"), "unexpected error: {ws_host_err}");
  let empty_addrs_err = validate_http_config(&HttpConfig::new().resolve_to_addrs("empty.test", [])).unwrap_err();
  assert!(empty_addrs_err.message.contains("at least one") || empty_addrs_err.message.contains("empty"), "unexpected error: {empty_addrs_err}");

  let pc_rt: HttpConfig = from_postcard_bytes(&to_postcard_bytes(&merged).unwrap()).unwrap();
  assert_eq!(pc_rt, merged);

  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    let jv = serde_json::to_value(&merged).unwrap();
    assert!(cordis_http::config_schema().validate(&json_to_cv(&jv)).is_ok());
    let json_rt: HttpConfig = serde_json::from_value(jv).unwrap();
    assert_eq!(json_rt, merged);
  }
}

#[test]
fn tls_version_bounds_validation_digest_cache_isolation_and_postcard() {
  use cordis_http::{HttpTlsConfig, TlsVersion};

  assert!(TlsVersion::Tls12 < TlsVersion::Tls13);
  let base = HttpTlsConfig::new();
  assert_eq!((base.min_tls_version(), base.max_tls_version()), (None, None));

  // Builder getters, Option/value ergonomics, and digest invalidation
  let d_base = base.digest();
  let min13 = base.clone().with_min_tls_version(TlsVersion::Tls13);
  let max12 = base.clone().with_max_tls_version(Some(TlsVersion::Tls12));
  let both = base.clone().with_min_tls_version(TlsVersion::Tls12).with_max_tls_version(TlsVersion::Tls13);
  assert_eq!((min13.min_tls_version(), min13.max_tls_version()), (Some(TlsVersion::Tls13), None));
  assert_eq!((max12.min_tls_version(), max12.max_tls_version()), (None, Some(TlsVersion::Tls12)));
  assert_eq!((both.min_tls_version(), both.max_tls_version()), (Some(TlsVersion::Tls12), Some(TlsVersion::Tls13)));
  assert!(min13.digest() != d_base && max12.digest() != d_base && both.digest() != d_base);
  assert!(min13.digest() != max12.digest() && min13.digest() != both.digest() && max12.digest() != both.digest());
  assert_eq!(min13.digest(), HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls13).digest());
  assert_eq!(max12.digest(), HttpTlsConfig::new().with_max_tls_version(TlsVersion::Tls12).digest());
  assert_eq!(min13.clone().with_min_tls_version(None).digest(), d_base);

  // Validation rejects inverted bounds and require_pq_kex + Tls12 min/max bounds on all targets
  let inverted = HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls13).with_max_tls_version(TlsVersion::Tls12);
  let pq_tls12 = HttpTlsConfig::new().with_require_pq_kex(true).with_max_tls_version(TlsVersion::Tls12);
  let pq_min_tls12 = HttpTlsConfig::new().with_require_pq_kex(true).with_min_tls_version(TlsVersion::Tls12);
  let pq_min12_max13 = HttpTlsConfig::new().with_require_pq_kex(true).with_min_tls_version(TlsVersion::Tls12).with_max_tls_version(TlsVersion::Tls13);
  let pq_tls12_bounded = HttpTlsConfig::new().with_require_pq_kex(true).with_min_tls_version(TlsVersion::Tls12).with_max_tls_version(TlsVersion::Tls12);
  for bad in [&inverted, &pq_tls12, &pq_min_tls12, &pq_min12_max13, &pq_tls12_bounded] {
    let err = validate_http_config(&HttpConfig::new().tls(bad.clone())).unwrap_err();
    assert_eq!(err.path, "tls");
  }
  assert!(validate_http_config(&HttpConfig::new().tls(pq_min_tls12.clone())).unwrap_err().message.contains("min_tls_version Tls12"));
  assert!(validate_http_config(&HttpConfig::new().tls(pq_tls12.clone())).unwrap_err().message.contains("max_tls_version Tls12"));

  // Postcard round-trip serialization
  for v in [TlsVersion::Tls12, TlsVersion::Tls13] {
    assert_eq!(from_postcard_bytes::<TlsVersion>(&to_postcard_bytes(&v).unwrap()).unwrap(), v);
  }
  for cfg in [&base, &min13, &max12, &both] {
    let dec: HttpTlsConfig = from_postcard_bytes(&to_postcard_bytes(cfg).unwrap()).unwrap();
    assert_eq!((&dec, dec.digest()), (cfg, cfg.digest()));
    let http_cfg = HttpConfig::new().tls(cfg.clone());
    assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&http_cfg).unwrap()).unwrap(), http_cfg);
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  {
    use cordis_http::build_rustls_client_config;
    let _tls_guard = tls_cache_read_guard_blocking();

    // Valid combinations pass validation
    for ok in [
      &base,
      &min13,
      &max12,
      &both,
      &HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls12).with_max_tls_version(TlsVersion::Tls12),
      &HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls13).with_max_tls_version(TlsVersion::Tls13),
      &HttpTlsConfig::new().with_require_pq_kex(true),
      &HttpTlsConfig::new().with_require_pq_kex(true).with_min_tls_version(TlsVersion::Tls13),
      &HttpTlsConfig::new().with_require_pq_kex(true).with_max_tls_version(TlsVersion::Tls13),
    ] {
      validate_http_config(&HttpConfig::new().tls(ok.clone())).unwrap();
    }

    // Direct rustls builder and cache reject invalid bounds with ConfigError
    for bad in [&inverted, &pq_tls12, &pq_min_tls12, &pq_min12_max13, &pq_tls12_bounded] {
      assert_eq!(build_rustls_client_config(bad, vec![b"http/1.1".to_vec()]).unwrap_err().code(), Some(HttpErrorCode::ConfigError));
      assert_eq!(cached_http_rustls_client_config(bad).unwrap_err().code(), Some(HttpErrorCode::ConfigError));
    }

    // Cache isolation across distinct version bounds
    let c_base = cached_http_rustls_client_config(&base.clone().with_session_cache_capacity(611)).unwrap();
    let c_min13 = cached_http_rustls_client_config(&min13.clone().with_session_cache_capacity(611)).unwrap();
    let c_max12 = cached_http_rustls_client_config(&max12.clone().with_session_cache_capacity(611)).unwrap();
    let c_both = cached_http_rustls_client_config(&both.clone().with_session_cache_capacity(611)).unwrap();
    let c_min13_again = cached_http_rustls_client_config(&HttpTlsConfig::new().with_session_cache_capacity(611).with_min_tls_version(TlsVersion::Tls13)).unwrap();
    assert!(Arc::ptr_eq(&c_min13, &c_min13_again));
    assert!(!Arc::ptr_eq(&c_base, &c_min13) && !Arc::ptr_eq(&c_base, &c_max12) && !Arc::ptr_eq(&c_base, &c_both));
    assert!(!Arc::ptr_eq(&c_min13, &c_max12) && !Arc::ptr_eq(&c_min13, &c_both) && !Arc::ptr_eq(&c_max12, &c_both));
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
http_test!(decompress_bytes_layers_enforces_ratio_budget_and_error_reasons, {
  use cordis_http::{CompressionEncoding, codec};

  // Empty raw or empty layers return Ok(raw) immediately
  assert_eq!(codec::decompress_bytes_layers(Bytes::new(), vec![CompressionEncoding::Gzip], Some(1), Some(0)).await.unwrap(), Bytes::new());
  assert_eq!(codec::decompress_bytes_layers(Bytes::from_static(b"passthrough"), Vec::new(), Some(1), Some(0)).await.unwrap(), Bytes::from_static(b"passthrough"));

  // raw.len() > max_body returns "compressed body exceeded max_body_bytes"
  let sample = vec![b'x'; 256];
  let gz_sample = Bytes::from(codec::compress_bytes(CompressionEncoding::Gzip, &sample).unwrap());
  assert_err_code_msg(
    &codec::decompress_bytes_layers(gz_sample.clone(), vec![CompressionEncoding::Gzip], Some(gz_sample.len() - 1), None).await.unwrap_err(),
    HttpErrorCode::ResponseBodyTooLarge,
    "compressed body exceeded max_body_bytes",
  );
  assert_err_code_msg(
    &codec::decompress_bytes_layers(gz_sample.clone(), vec![CompressionEncoding::Deflate, CompressionEncoding::Gzip], Some(gz_sample.len() - 1), Some(10)).await.unwrap_err(),
    HttpErrorCode::ResponseBodyTooLarge,
    "compressed body exceeded max_body_bytes",
  );

  // max_ratio = Some(0) enforces the 64 KiB floor on single-layer and multi-layer inputs
  let floor_ok = vec![b'A'; 64 * 1024];
  let floor_over = vec![b'A'; 64 * 1024 + 1];
  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let ok_raw = Bytes::from(codec::compress_bytes(enc, &floor_ok).unwrap());
    let over_raw = Bytes::from(codec::compress_bytes(enc, &floor_over).unwrap());
    assert_eq!(codec::decompress_bytes_layers(ok_raw.clone(), vec![enc], Some(256 * 1024), Some(0)).await.unwrap().as_ref(), floor_ok.as_slice());
    assert_eq!(codec::decompress_bytes_layers(ok_raw.clone(), vec![enc], None, Some(0)).await.unwrap().as_ref(), floor_ok.as_slice());
    assert_err_code_msg(
      &codec::decompress_bytes_layers(over_raw.clone(), vec![enc], Some(256 * 1024), Some(0)).await.unwrap_err(),
      HttpErrorCode::DecodeError,
      "decompressed body exceeded safety ratio",
    );
    assert_err_code_msg(&codec::decompress_bytes_layers(over_raw, vec![enc], None, Some(0)).await.unwrap_err(), HttpErrorCode::DecodeError, "decompressed body exceeded safety ratio");
    assert_err_code_msg(
      &codec::decompress_bytes_layers(ok_raw, vec![enc], Some(32 * 1024), Some(0)).await.unwrap_err(),
      HttpErrorCode::ResponseBodyTooLarge,
      "decompressed body exceeded max_body_bytes",
    );
  }

  let multi_ok = Bytes::from(codec::compress_bytes(CompressionEncoding::Zstd, &codec::compress_bytes(CompressionEncoding::Gzip, &floor_ok).unwrap()).unwrap());
  let multi_over = Bytes::from(codec::compress_bytes(CompressionEncoding::Zstd, &codec::compress_bytes(CompressionEncoding::Gzip, &floor_over).unwrap()).unwrap());
  assert_eq!(codec::decompress_bytes_layers(multi_ok, vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd], Some(256 * 1024), Some(0)).await.unwrap().as_ref(), floor_ok.as_slice());
  assert_err_code_msg(
    &codec::decompress_bytes_layers(multi_over, vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd], Some(256 * 1024), Some(0)).await.unwrap_err(),
    HttpErrorCode::DecodeError,
    "decompressed body exceeded safety ratio",
  );

  // Non-zero max_ratio tighter than max_body on single-layer (both inline <= 64 KiB cap and probed > 64 KiB cap) and multi-layer inputs
  let big = vec![b'Z'; 192 * 1024];
  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let raw = Bytes::from(codec::compress_bytes(enc, &big).unwrap());
    assert!(raw.len() < 8 * 1024);
    // Ratio cap == 64 KiB floor (inline budget directly, no probe)
    assert_err_code_msg(&codec::decompress_bytes_layers(raw.clone(), vec![enc], Some(512 * 1024), Some(2)).await.unwrap_err(), HttpErrorCode::DecodeError, "decompressed body exceeded safety ratio");
    // Ratio cap > 64 KiB and < big.len() (triggers inline probe sentinel -> offload -> exact safety ratio error)
    let ratio = (96 * 1024) / raw.len().max(1);
    assert!(raw.len() * ratio > 64 * 1024 && raw.len() * ratio < big.len());
    assert_err_code_msg(&codec::decompress_bytes_layers(raw, vec![enc], Some(512 * 1024), Some(ratio)).await.unwrap_err(), HttpErrorCode::DecodeError, "decompressed body exceeded safety ratio");
  }

  let multi_big = Bytes::from(codec::compress_bytes(CompressionEncoding::Deflate, &codec::compress_bytes(CompressionEncoding::Gzip, &big).unwrap()).unwrap());
  assert_err_code_msg(
    &codec::decompress_bytes_layers(multi_big, vec![CompressionEncoding::Gzip, CompressionEncoding::Deflate], Some(512 * 1024), Some(10)).await.unwrap_err(),
    HttpErrorCode::DecodeError,
    "decompressed body exceeded safety ratio",
  );
});

#[test]
fn http_version_policy_config_serde_schema_merge_and_builders() {
  use cordis_http::HttpVersionPolicy;
  use cordis_spec::ConfigValue;

  assert_eq!(HttpVersionPolicy::default(), HttpVersionPolicy::Auto);
  let def = HttpConfig::new();
  assert!(def.is_empty());
  assert_eq!(def.effective_http_version(), HttpVersionPolicy::Auto);

  let c1 = HttpConfig::new().http1_only();
  let c2 = HttpConfig::new().http2_only();
  let c3 = HttpConfig::new().http2_prior_knowledge();
  let ca = HttpConfig::new().http_version(HttpVersionPolicy::Auto);
  assert!(!c1.is_empty() && !c2.is_empty() && !c3.is_empty() && !ca.is_empty());
  assert_eq!(
    (c1.effective_http_version(), c2.effective_http_version(), c3.effective_http_version(), ca.effective_http_version()),
    (HttpVersionPolicy::Http1Only, HttpVersionPolicy::Http2Only, HttpVersionPolicy::Http2PriorKnowledge, HttpVersionPolicy::Auto)
  );

  // Merge and merge_all precedence
  assert_eq!(c1.merge(&HttpConfig::new()).http_version, Some(HttpVersionPolicy::Http1Only));
  assert_eq!(c1.merge(&c2).http_version, Some(HttpVersionPolicy::Http2Only));
  assert_eq!(HttpConfig::merge_all([&c1, &c2, &c3]).http_version, Some(HttpVersionPolicy::Http2PriorKnowledge));
  assert_eq!(HttpConfig::merge_all([&c3, &ca]).http_version, Some(HttpVersionPolicy::Auto));

  // Postcard roundtrip
  for policy in [HttpVersionPolicy::Auto, HttpVersionPolicy::Http1Only, HttpVersionPolicy::Http2Only, HttpVersionPolicy::Http2PriorKnowledge] {
    let cfg = HttpConfig::new().http_version(policy);
    validate_http_config(&cfg).unwrap();
    let rt: HttpConfig = from_postcard_bytes(&to_postcard_bytes(&cfg).unwrap()).unwrap();
    assert_eq!(rt, cfg);
  }

  // RequestConfig builders & try_clone
  #[cfg(not(target_arch = "wasm32"))]
  {
    let r1 = RequestConfig::new().http1_only();
    let r2 = RequestConfig::new().http2_only();
    let r3 = RequestConfig::new().http2_prior_knowledge();
    assert_eq!(
      (r1.config.http_version, r2.config.http_version, r3.config.http_version),
      (Some(HttpVersionPolicy::Http1Only), Some(HttpVersionPolicy::Http2Only), Some(HttpVersionPolicy::Http2PriorKnowledge))
    );
    assert_eq!(r2.try_clone().unwrap().config.http_version, Some(HttpVersionPolicy::Http2Only));
  }

  // Schema validation
  let schema = cordis_http::config_schema();
  for valid in ["auto", "http1_only", "http2_only", "http2_prior_knowledge"] {
    let mut obj = cordis_spec::ConfigObject::new();
    obj.insert("http_version", ConfigValue::String(valid.into()));
    assert!(schema.validate(&ConfigValue::Object(obj)).is_ok(), "schema should accept {valid}");
  }
  let mut bad = cordis_spec::ConfigObject::new();
  bad.insert("http_version", ConfigValue::String("http3_only".into()));
  let schema_err = schema.validate(&ConfigValue::Object(bad)).unwrap_err();
  assert!(schema_err.path.contains("http_version"), "expected http_version schema error, got: {schema_err}");

  #[cfg(feature = "json")]
  {
    for (policy, expected) in [
      (HttpVersionPolicy::Auto, "\"auto\""),
      (HttpVersionPolicy::Http1Only, "\"http1_only\""),
      (HttpVersionPolicy::Http2Only, "\"http2_only\""),
      (HttpVersionPolicy::Http2PriorKnowledge, "\"http2_prior_knowledge\""),
    ] {
      assert_eq!(serde_json::to_string(&policy).unwrap(), expected);
      assert_eq!(serde_json::from_str::<HttpVersionPolicy>(expected).unwrap(), policy);
    }
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  {
    let _tls_guard = tls_cache_read_guard_blocking();
    use cordis_http::{cached_http_rustls_client_config_for_version, cached_http_rustls_client_config_with_digest};
    let tls = HttpTlsConfig::new().with_session_cache_capacity(73);
    let (c_auto, d_auto) = cached_http_rustls_client_config_for_version(&tls, HttpVersionPolicy::Auto).unwrap();
    let (c_h1, d_h1) = cached_http_rustls_client_config_for_version(&tls, HttpVersionPolicy::Http1Only).unwrap();
    let (c_h2, d_h2) = cached_http_rustls_client_config_for_version(&tls, HttpVersionPolicy::Http2Only).unwrap();
    let (c_pk, d_pk) = cached_http_rustls_client_config_for_version(&tls, HttpVersionPolicy::Http2PriorKnowledge).unwrap();
    assert_eq!(d_auto, d_h1);
    assert_eq!(d_h1, d_h2);
    assert_eq!(d_h2, d_pk);
    assert_eq!(c_auto.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(c_h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
    assert_eq!(c_h2.alpn_protocols, vec![b"h2".to_vec()]);
    assert_eq!(c_pk.alpn_protocols, vec![b"h2".to_vec()]);
    assert!(!Arc::ptr_eq(&c_auto, &c_h1) && !Arc::ptr_eq(&c_auto, &c_h2) && !Arc::ptr_eq(&c_h1, &c_h2));
    // Existing helpers delegate to Auto
    let (c_def_d, _) = cached_http_rustls_client_config_with_digest(&tls).unwrap();
    let c_def = cached_http_rustls_client_config(&tls).unwrap();
    assert!(Arc::ptr_eq(&c_auto, &c_def_d) && Arc::ptr_eq(&c_auto, &c_def));
    // Second lookup hits LRU cache per policy
    let hits_before = validated_tls_cache_hits();
    let (c_h1_again, _) = cached_http_rustls_client_config_for_version(&tls, HttpVersionPolicy::Http1Only).unwrap();
    assert!(Arc::ptr_eq(&c_h1, &c_h1_again));
    assert!(validated_tls_cache_hits() > hits_before);
  }
}

#[test]
fn tcp_socket_options_config_merge_validation_and_wasm_stub() {
  use cordis_http::{FetchInit, HttpTransport, TcpKeepaliveConfig, WasmStubTransport};
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use std::time::Duration;

  let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
  let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
  let ka1 = TcpKeepaliveConfig::new(Duration::from_secs(30)).interval(Duration::from_secs(10)).retries(3);
  let ka2 = TcpKeepaliveConfig::new(Duration::from_secs(60));

  // is_empty detects each field
  assert!(HttpConfig::default().is_empty());
  assert!(!HttpConfig::new().local_address(v4).is_empty());
  assert!(!HttpConfig::new().tcp_nodelay(true).is_empty());
  assert!(!HttpConfig::new().tcp_keepalive(ka1).is_empty());

  // merge and merge_all propagate and override all three fields
  let base = HttpConfig::new().local_address(v4).tcp_nodelay(true).tcp_keepalive(ka1);
  let empty = HttpConfig::default();
  let merged_keep = base.merge(&empty);
  assert_eq!((merged_keep.local_address, merged_keep.tcp_nodelay, merged_keep.tcp_keepalive), (Some(v4), Some(true), Some(ka1)));

  let ov = HttpConfig::new().local_address(v6).tcp_nodelay(false).tcp_keepalive(ka2);
  let merged = HttpConfig::merge_all([&base, &ov]);
  assert_eq!((merged.local_address, merged.tcp_nodelay, merged.tcp_keepalive), (Some(v6), Some(false), Some(ka2)));

  // RequestConfig builders and try_clone
  let req_cfg = RequestConfig::new().local_address(v4).tcp_nodelay(true).tcp_keepalive(ka1);
  assert_eq!((req_cfg.config.local_address, req_cfg.config.tcp_nodelay, req_cfg.config.tcp_keepalive), (Some(v4), Some(true), Some(ka1)));
  let cloned = req_cfg.try_clone().unwrap();
  assert_eq!((cloned.config.local_address, cloned.config.tcp_nodelay, cloned.config.tcp_keepalive), (Some(v4), Some(true), Some(ka1)));

  // Valid configs pass validation
  validate_http_config(&base).unwrap();
  validate_http_config(&ov).unwrap();

  // Invalid tcp_keepalive durations / retries fail validation
  let err_idle = validate_http_config(&HttpConfig::new().tcp_keepalive(TcpKeepaliveConfig::new(Duration::ZERO))).unwrap_err();
  assert_eq!(err_idle.path, "tcp_keepalive.idle");
  let err_interval = validate_http_config(&HttpConfig::new().tcp_keepalive(TcpKeepaliveConfig::new(Duration::from_secs(10)).interval(Duration::ZERO))).unwrap_err();
  assert_eq!(err_interval.path, "tcp_keepalive.interval");
  let err_retries = validate_http_config(&HttpConfig::new().tcp_keepalive(TcpKeepaliveConfig::new(Duration::from_secs(10)).retries(0))).unwrap_err();
  assert_eq!(err_retries.path, "tcp_keepalive.retries");

  // Incompatible unix_socket + local_address fails validation
  let err_uds = validate_http_config(&HttpConfig::new().unix_socket("/tmp/test.sock").local_address(v4)).unwrap_err();
  assert_eq!(err_uds.path, "unix_socket");
  assert!(err_uds.message.contains("local_address"), "unexpected message: {}", err_uds.message);

  // Postcard roundtrip
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&base).unwrap()).unwrap(), base);

  // JSON + config_schema roundtrip
  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    let jv = serde_json::to_value(&base).unwrap();
    assert!(cordis_http::config_schema().validate(&json_to_cv(&jv)).is_ok());
    let rt: HttpConfig = serde_json::from_value(jv).unwrap();
    assert_eq!(rt, base);
  }

  // WasmStubTransport rejects unsupported TCP socket options clearly
  use futures_util::FutureExt;
  let url = Url::parse("https://example.test/").unwrap();
  let mut i1 = FetchInit { method: "GET".into(), ..FetchInit::default() };
  i1.local_address = Some(v4);
  let e1 = WasmStubTransport.fetch(url.clone(), i1).now_or_never().unwrap().unwrap_err();
  assert_eq!(e1.code(), Some(HttpErrorCode::ConfigError));
  assert!(e1.message().contains("local_address"), "unexpected wasm error: {}", e1.message());

  let mut i2 = FetchInit { method: "GET".into(), ..FetchInit::default() };
  i2.tcp_nodelay = Some(true);
  let e2 = WasmStubTransport.fetch(url.clone(), i2).now_or_never().unwrap().unwrap_err();
  assert_eq!(e2.code(), Some(HttpErrorCode::ConfigError));
  assert!(e2.message().contains("tcp_nodelay"), "unexpected wasm error: {}", e2.message());

  let mut i3 = FetchInit { method: "GET".into(), ..FetchInit::default() };
  i3.tcp_keepalive = Some(ka1);
  let e3 = WasmStubTransport.fetch(url, i3).now_or_never().unwrap().unwrap_err();
  assert_eq!(e3.code(), Some(HttpErrorCode::ConfigError));
  assert!(e3.message().contains("tcp_keepalive"), "unexpected wasm error: {}", e3.message());
}

#[test]
fn dns_resolver_config_partial_eq_merge_serde_postcard_and_wasm_stub() {
  use cordis_http::{DnsResolveFuture, DnsResolver, SharedDnsResolver, WasmStubTransport};
  use futures_util::FutureExt;
  use std::net::SocketAddr;

  struct StubResolver(u8);
  impl DnsResolver for StubResolver {
    fn resolve(&self, _host: &str, port: u16) -> DnsResolveFuture {
      let octet = self.0;
      Box::pin(async move { Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet)), port)]) })
    }
  }

  let r1: Arc<dyn DnsResolver> = Arc::new(StubResolver(1));
  let r2: Arc<dyn DnsResolver> = Arc::new(StubResolver(2));

  assert_eq!(SharedDnsResolver::new(Arc::clone(&r1)), SharedDnsResolver::new(Arc::clone(&r1)));
  assert_ne!(SharedDnsResolver::new(Arc::clone(&r1)), SharedDnsResolver::new(Arc::clone(&r2)));

  let cfg1 = HttpConfig::new().base_url("https://svc.example.test").timeout(2_500).dns_resolver(Arc::clone(&r1));
  let cfg1_same = HttpConfig::new().base_url("https://svc.example.test").timeout(2_500).dns_resolver(Arc::clone(&r1));
  let cfg2 = HttpConfig::new().base_url("https://svc.example.test").timeout(2_500).dns_resolver(Arc::clone(&r2));
  assert!(!HttpConfig::new().dns_resolver(Arc::clone(&r1)).is_empty());
  assert_eq!(cfg1, cfg1_same);
  assert_ne!(cfg1, cfg2);
  assert!(format!("{cfg1:?}").contains("dns_resolver"));

  // Merge preserves base resolver when override omits it, and overrides when set.
  let merged_keep = cfg1.merge(&HttpConfig::new().timeout(5_000));
  assert_eq!(merged_keep.dns_resolver, cfg1.dns_resolver);
  assert_eq!(merged_keep.timeout, Some(5_000));
  let merged_ov = cfg1.merge(&HttpConfig::new().dns_resolver(Arc::clone(&r2)));
  assert_eq!(merged_ov.dns_resolver, cfg2.dns_resolver);

  // Postcard round-trip with dns_resolver set and unset.
  let expected_no_resolver = HttpConfig { dns_resolver: None, ..cfg1.clone() };
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&cfg1).unwrap()).unwrap(), expected_no_resolver);
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&expected_no_resolver).unwrap()).unwrap(), expected_no_resolver);

  // JSON round-trip with dns_resolver set and unset.
  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    let jv = serde_json::to_value(&cfg1).unwrap();
    assert!(cordis_http::config_schema().validate(&json_to_cv(&jv)).is_ok());
    let rt: HttpConfig = serde_json::from_value(jv).unwrap();
    assert_eq!(rt, expected_no_resolver);
  }

  // WasmStubTransport rejects custom dns_resolver with ConfigError.
  let url = Url::parse("https://example.test/").unwrap();
  let mut init = FetchInit { method: "GET".into(), ..FetchInit::default() };
  init.dns_resolver = Some(SharedDnsResolver::new(r1));
  let err = WasmStubTransport.fetch(url, init).now_or_never().unwrap().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().contains("dns_resolver"), "unexpected wasm error: {}", err.message());
}

#[cfg(not(target_arch = "wasm32"))]
http_test!(data_url_builtin_handling_parity_limits_and_policy, {
  let (_ctx, http) = http_client(HttpConfig::new().allow_data_urls(true));

  // Default media type + percent decoding + fragment stripping.
  let r1 = http.get("data:,Hello%2C%20World%21#ignored").send().await.unwrap();
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers.get("content-type"), Some("text/plain;charset=US-ASCII"));
  assert_eq!(r1.headers.get("content-length"), Some("13"));
  assert_eq!(r1.text().await.unwrap(), "Hello, World!");

  // Explicit media type + base64 (including whitespace and missing padding).
  let r2 = http.get("data:text/plain;charset=utf-8;base64,SGVs%20bG8").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers.get("content-type"), Some("text/plain;charset=utf-8"));
  assert_eq!(r2.text().await.unwrap(), "Hello");

  // Leading semicolon media type prepends text/plain.
  let r3 = http.get("data:;charset=utf-8,hi").send().await.unwrap();
  assert_eq!(r3.headers.get("content-type"), Some("text/plain;charset=utf-8"));
  assert_eq!(r3.text().await.unwrap(), "hi");

  // HEAD returns headers + empty body; non-GET/HEAD returns 405 Method Not Allowed.
  let r_head = http.head("data:application/json;base64,eyJvayI6dHJ1ZX0=").send().await.unwrap();
  assert_eq!(r_head.status, 200);
  assert_eq!(r_head.headers.get("content-type"), Some("application/json"));
  assert_eq!(r_head.headers.get("content-length"), Some("11"));
  assert!(r_head.bytes().await.unwrap().is_empty());

  let r_post = http.post("data:text/plain,hello").send().await.unwrap();
  assert_eq!(r_post.status, 405);

  // max_body_bytes enforced for both plain and base64 data: URLs.
  assert_err_code(&http.get("data:text/plain,0123456789").max_body_bytes(5).send().await.unwrap_err(), HttpErrorCode::ResponseBodyTooLarge);
  assert_err_code(&http.get("data:text/plain;base64,MDEyMzQ1Njc4OQ==").max_body_bytes(5).send().await.unwrap_err(), HttpErrorCode::ResponseBodyTooLarge);

  // Invalid data: URLs rejected cleanly.
  assert_err_code(&http.get("data:text/plain-no-comma").send().await.unwrap_err(), HttpErrorCode::ConfigError);
  assert_err_code(&http.get("data:text/plain;base64,!!!not-base64!!!").send().await.unwrap_err(), HttpErrorCode::DecodeError);

  // https_only still rejects data: URLs even when allow_data_urls=true.
  assert_err_code(&http.get("data:text/plain,hello").https_only(true).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);

  // Schema validates allow_data_urls and file_root.
  #[cfg(feature = "json")]
  {
    let jv = serde_json::to_value(HttpConfig::new().allow_data_urls(true).file_root("/tmp")).unwrap();
    assert!(cordis_http::config_schema().validate(&json_to_cv(&jv)).is_ok());
  }
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(file_url_confined_reading_security_checks_and_max_body_bytes, {
  let root = TempDir::new("http-file-root");
  let outside = TempDir::new("http-file-outside");
  let txt = root.write_file("hello.txt", "hello from confined file");
  let json_f = root.write_file("sub/data.json", r#"{"ok":true}"#);
  let secret = outside.write_file("secret.txt", "do-not-leak");

  // Validation rejects empty or NUL file_root.
  assert_eq!(validate_http_config(&HttpConfig::new().file_root("")).unwrap_err().path, "file_root");
  assert_eq!(validate_http_config(&HttpConfig::new().file_root("/tmp/\0bad")).unwrap_err().path, "file_root");

  let (ctx, http) = http_client(HttpConfig::new().file_root(root.path().to_str().unwrap()));

  // Confined regular files succeed with proper MIME type and Content-Length.
  let txt_url = Url::from_file_path(&txt).unwrap();
  let r_txt = http.get(txt_url.as_str()).send().await.unwrap();
  assert_eq!(r_txt.status, 200);
  assert_eq!(r_txt.headers.get("content-type"), Some("text/plain; charset=utf-8"));
  assert_eq!(r_txt.headers.get("content-length"), Some("24"));
  assert_eq!(r_txt.text().await.unwrap(), "hello from confined file");

  let json_url = Url::from_file_path(&json_f).unwrap();
  let r_json = http.get(json_url.as_str()).send().await.unwrap();
  assert_eq!(r_json.headers.get("content-type"), Some("application/json; charset=utf-8"));
  assert_eq!(r_json.text().await.unwrap(), r#"{"ok":true}"#);

  // HEAD returns metadata with empty body; POST returns 405.
  let r_head = http.head(txt_url.as_str()).send().await.unwrap();
  assert_eq!(r_head.status, 200);
  assert_eq!(r_head.headers.get("content-length"), Some("24"));
  assert!(r_head.bytes().await.unwrap().is_empty());
  assert_eq!(http.post(txt_url.as_str()).send().await.unwrap().status, 405);

  // Missing file inside file_root returns 404.
  let missing_url = Url::from_file_path(root.path().join("does-not-exist.txt")).unwrap();
  assert_eq!(http.get(missing_url.as_str()).send().await.unwrap().status, 404);

  // max_body_bytes enforced on file: URLs.
  assert_err_code(&http.get(txt_url.as_str()).max_body_bytes(8).send().await.unwrap_err(), HttpErrorCode::ResponseBodyTooLarge);

  // Security: path outside file_root, traversal (..), directory target, non-local host, and https_only are all PolicyDenied.
  let secret_url = Url::from_file_path(&secret).unwrap();
  assert_err_code(&http.get(secret_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);
  let trav_url = format!("{}/../{}", Url::from_directory_path(root.path()).unwrap().as_str().trim_end_matches('/'), "outside.txt");
  assert_err_code(&http.get(&trav_url).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);
  let dir_url = Url::from_directory_path(root.path()).unwrap();
  assert_err_code(&http.get(dir_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);
  assert_err_code(&http.get("file://evil.example/etc/passwd").send().await.unwrap_err(), HttpErrorCode::PolicyDenied);
  assert_err_code(&http.get(txt_url.as_str()).https_only(true).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);

  // Security: symlinks (leaf or intermediate directory, pointing outside or inside file_root) MUST be rejected with PolicyDenied.
  #[cfg(unix)]
  {
    let link_path = root.path().join("escape_link.txt");
    std::os::unix::fs::symlink(&secret, &link_path).unwrap();
    let link_url = Url::from_file_path(&link_path).unwrap();
    assert_err_code(&http.get(link_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);

    let internal_leaf_link = root.path().join("internal_link.txt");
    std::os::unix::fs::symlink(&txt, &internal_leaf_link).unwrap();
    let internal_leaf_url = Url::from_file_path(&internal_leaf_link).unwrap();
    assert_err_code(&http.get(internal_leaf_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);

    let dir_link = root.path().join("symdir");
    std::os::unix::fs::symlink(outside.path(), &dir_link).unwrap();
    let dir_link_url = Url::from_file_path(dir_link.join("secret.txt")).unwrap();
    assert_err_code(&http.get(dir_link_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);

    let internal_dir_link = root.path().join("sub_link");
    std::os::unix::fs::symlink(root.path().join("sub"), &internal_dir_link).unwrap();
    let internal_dir_url = Url::from_file_path(internal_dir_link.join("data.json")).unwrap();
    assert_err_code(&http.get(internal_dir_url.as_str()).send().await.unwrap_err(), HttpErrorCode::PolicyDenied);
  }

  // Security: HTTP redirect to file:// MUST remain blocked even when file_root is configured.
  let redir_srv = spawn_redirect_server(302, txt_url.as_str().into()).await;
  assert_err_code(&http.get(redir_srv.url_for("/r")).redirect(RedirectMode::Follow).send().await.unwrap_err(), HttpErrorCode::RedirectError);

  ctx.fiber().dispose().await.unwrap();
});
