use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_http::ssrf::*;
use cordis_http::{
  HeaderPatch, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta, HttpHeaders, HttpRequestMeta, HttpResponse, ResolvedRetryPolicy, ResponseBody, RetryConfig, compute_backoff_delay,
  compute_backoff_delay_with_random, from_postcard_bytes, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, mime_type_for_path, resolve_retry_policy, sanitize_header_value,
  to_postcard_bytes, validate_http_config, validate_http_headers,
};
use futures_util::stream;

#[cfg(not(target_arch = "wasm32"))]
use crate::common::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
use crate::transport::{ServerKexMode, mtls_config_a, mtls_config_b, spawn_tls_server};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, EventOptions, LruCache, Service};
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::{
  AbortController, ClientIdentity, DEFAULT_MAX_BODY_BYTES, FetchFuture, FetchInit, Http, HttpFetchEvent, HttpTlsConfig, HttpTransport, NtexHttpTransport, NtexTransportConfig, ProxyConfig,
  RedirectMode, RequestBody, RequestConfig, parse_retry_after, resolve_url, sanitize_url,
};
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
fn error_code_as_str_and_retryability() {
  for (code, s, retryable) in [
    (HttpErrorCode::Timeout, "TIMEOUT", true),
    (HttpErrorCode::StatusError, "STATUS_ERROR", false),
    (HttpErrorCode::NetworkError, "NETWORK_ERROR", true),
    (HttpErrorCode::ConfigError, "CONFIG_ERROR", false),
    (HttpErrorCode::DecodeError, "DECODE_ERROR", false),
    (HttpErrorCode::RedirectError, "REDIRECT_ERROR", false),
    (HttpErrorCode::Aborted, "ABORTED", false),
  ] {
    assert_eq!((code.as_str(), code.is_retryable()), (s, retryable));
  }
}

#[test]
fn network_error_display_and_postcard_preserve_sanitized_url() {
  let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
  let err = HttpError::network("GET", "https://bob:topsecret@api.example.com/v1", "connection refused", Some(Arc::new(io_err)));
  assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
  assert_eq!(err.url(), Some("https://api.example.com/v1"));
  let display = err.to_string();
  assert!(display.contains("https://api.example.com/v1"));
  assert!(!display.contains("bob"));
  assert!(!display.contains("topsecret"));
  let bytes = to_postcard_bytes(err.meta()).unwrap();
  let decoded: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
  assert_eq!(&decoded, err.meta());
}

#[test]
fn postcard_round_trip_all_error_codes() {
  let codes =
    [HttpErrorCode::Timeout, HttpErrorCode::StatusError, HttpErrorCode::NetworkError, HttpErrorCode::ConfigError, HttpErrorCode::DecodeError, HttpErrorCode::RedirectError, HttpErrorCode::Aborted];
  for code in codes {
    let meta = HttpErrorMeta { code: Some(code), method: Some("GET".to_owned()), url: Some("https://example.com/".to_owned()), status: None, timeout_ms: None };
    let bytes = to_postcard_bytes(&meta).unwrap();
    let back: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(back, meta);
  }
}

#[test]
fn error_predicates_cover_all_variants_and_none() {
  type Expected = [bool; 8];
  let check = |err: &HttpError, expected: Expected| {
    let actual = [err.is_timeout(), err.is_status(), err.is_redirect(), err.is_decode(), err.is_network(), err.is_config(), err.is_aborted(), err.is_retryable()];
    assert_eq!(actual, expected, "predicate mismatch for {:?}", err.code());
  };
  let cases: &[(Option<HttpErrorCode>, Expected)] = &[
    (Some(HttpErrorCode::Timeout), [true, false, false, false, false, false, false, true]),
    (Some(HttpErrorCode::StatusError), [false, true, false, false, false, false, false, false]),
    (Some(HttpErrorCode::RedirectError), [false, false, true, false, false, false, false, false]),
    (Some(HttpErrorCode::DecodeError), [false, false, false, true, false, false, false, false]),
    (Some(HttpErrorCode::NetworkError), [false, false, false, false, true, false, false, true]),
    (Some(HttpErrorCode::ConfigError), [false, false, false, false, false, true, false, false]),
    (Some(HttpErrorCode::Aborted), [false, false, false, false, false, false, true, false]),
    (None, [false, false, false, false, false, false, false, false]),
  ];
  for &(code, expected) in cases {
    let err = HttpError::new("test error", code, None, None, None, None, None);
    check(&err, expected);
  }
  check(&HttpError::timeout("GET", "https://example.com", 500), [true, false, false, false, false, false, false, true]);
  check(&HttpError::status_error("GET", "https://example.com", 502, "Bad Gateway", None), [false, true, false, false, false, false, false, false]);
  check(&HttpError::redirect_error("GET", "https://example.com", "too many redirects"), [false, false, true, false, false, false, false, false]);
  check(&HttpError::decode_error("bad json"), [false, false, false, true, false, false, false, false]);
  check(&HttpError::network("GET", "https://example.com", "reset", None), [false, false, false, false, true, false, false, true]);
  check(&HttpError::config_error("bad header"), [false, false, false, false, false, true, false, false]);
  check(&HttpError::invalid_url("not a url"), [false, false, false, false, false, true, false, false]);
  check(&HttpError::aborted("cancelled"), [false, false, false, false, false, false, true, false]);
}

fn test_policy(delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool) -> ResolvedRetryPolicy {
  resolve_retry_policy(&RetryConfig {
    max_retries: Some(5),
    delay: Some(delay),
    max_delay: Some(max_delay),
    backoff_factor: Some(backoff_factor),
    jitter: Some(jitter),
    methods: None,
    status_codes: None,
    ..RetryConfig::default()
  })
}

#[test]
fn jitter_defaults_to_true_and_can_be_disabled() {
  let default_policy = resolve_retry_policy(&RetryConfig {
    max_retries: Some(2),
    delay: Some(100),
    max_delay: Some(1000),
    backoff_factor: Some(2.0),
    jitter: None,
    methods: None,
    status_codes: None,
    ..RetryConfig::default()
  });
  assert!(default_policy.jitter);
  let no_jitter = test_policy(100, 500, 2.0, false);
  assert!(!no_jitter.jitter);
  for (attempt, rand, expected_ms) in [(0, 0.0, 100), (0, 1.0, 100), (1, 0.0, 200), (2, 0.0, 400), (3, 0.0, 500)] {
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, attempt, rand), Duration::from_millis(expected_ms));
  }
}

#[test]
fn deterministic_jitter_bounds_and_zero_edges() {
  let policy = test_policy(100, 500, 2.0, true);
  let low = compute_backoff_delay_with_random(&policy, 0, 0.0);
  let high = compute_backoff_delay_with_random(&policy, 0, 1.0);
  assert!(low <= high);
  assert!(high <= Duration::from_millis(500));
  let zero_max = test_policy(100, 0, 2.0, true);
  assert_eq!(compute_backoff_delay_with_random(&zero_max, 0, 1.0), Duration::ZERO);
  let zero_delay = test_policy(0, 500, 2.0, true);
  assert_eq!(compute_backoff_delay_with_random(&zero_delay, 2, 1.0), Duration::ZERO);
}

#[test]
fn live_jittered_compute_backoff_delay_is_bounded_and_spread() {
  let policy = test_policy(50, 1_000, 2.0, true);
  let mut distinct = BTreeSet::new();
  for _ in 0..64 {
    let d = compute_backoff_delay(&policy, 1);
    assert!(d <= policy.max_delay);
    distinct.insert(d);
  }
  assert!(distinct.len() > 4, "expected jittered delays to spread across window, got {distinct:?}");
}

#[test]
fn retry_allows_method_case_insensitive_and_long_custom_methods() {
  let default_policy = test_policy(50, 1_000, 2.0, false);
  for m in ["GET", "get", "Get", "HEAD", "head", "OPTIONS", "PUT", "DELETE", "DeLeTe"] {
    assert!(default_policy.allows_method(m), "expected {m} to be allowed");
  }
  for m in ["POST", "post", "PATCH", "CONNECT", "CUSTOM_LONG_HTTP_METHOD_NAME"] {
    assert!(!default_policy.allows_method(m), "expected {m} to be disallowed");
  }
  let custom = resolve_retry_policy(&RetryConfig { methods: Some(vec!["post".into(), "VERY_LONG_CUSTOM_RETRY_METHOD".into()]), ..RetryConfig::default() });
  for m in ["POST", "post", "Post", "VERY_LONG_CUSTOM_RETRY_METHOD", "very_long_custom_retry_method", "Very_Long_Custom_Retry_Method"] {
    assert!(custom.allows_method(m), "expected {m} allowed");
  }
  for m in ["GET", "very-long-other-custom-method", "géT"] {
    assert!(!custom.allows_method(m), "expected {m} disallowed");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lru_eviction_order_and_touch_promotion() {
  let mut cache = LruCache::with_capacity(3);
  assert!(cache.is_empty());
  assert_eq!(cache.len(), 0);
  assert_eq!(cache.insert("a", 1), None);
  assert_eq!(cache.insert("b", 2), None);
  assert_eq!(cache.insert("c", 3), None);
  assert_eq!(cache.len(), 3);
  assert!(!cache.is_empty());
  assert_eq!(cache.get(&"a"), Some(&1));
  assert_eq!(cache.insert("d", 4), Some(2));
  assert_eq!(cache.get(&"b"), None);
  assert_eq!(cache.get(&"a"), Some(&1));
  assert_eq!(cache.get(&"c"), Some(&3));
  assert_eq!(cache.insert("e", 5), Some(4));
  assert_eq!(cache.get(&"d"), None);
  assert_eq!(cache.get(&"e"), Some(&5));
  assert_eq!(cache.len(), 3);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lru_update_in_place_promotes_and_returns_previous() {
  let mut cache = LruCache::with_capacity(2);
  assert_eq!(cache.insert("a", 10), None);
  assert_eq!(cache.insert("b", 20), None);
  assert_eq!(cache.insert("a", 11), Some(10));
  assert_eq!(cache.len(), 2);
  assert_eq!(cache.slab_len(), 2);
  assert_eq!(cache.insert("c", 30), Some(20));
  assert_eq!(cache.get(&"b"), None);
  assert_eq!(cache.get(&"a"), Some(&11));
  assert_eq!(cache.get(&"c"), Some(&30));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lru_slab_reuses_freed_slots_without_unbounded_growth() {
  let mut cache = LruCache::with_capacity(4);
  for i in 0..500usize {
    let evicted = cache.insert(i, i * 10);
    if i < 4 {
      assert_eq!(evicted, None);
    } else {
      assert_eq!(evicted, Some((i - 4) * 10));
    }
    assert!(cache.len() <= 4);
    assert!(cache.slab_len() <= 4, "slab grew beyond capacity: {}", cache.slab_len());
  }
  assert_eq!(cache.len(), 4);
  assert_eq!(cache.slab_len(), 4);
  for i in 496..500usize {
    assert_eq!(cache.get(&i), Some(&(i * 10)));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lru_zero_and_single_capacity_edge_cases() {
  let mut zero = LruCache::with_capacity(0);
  assert_eq!(zero.insert("a", 1), None);
  assert_eq!(zero.get(&"a"), None);
  assert!(zero.is_empty());
  assert_eq!(zero.slab_len(), 0);
  let mut one = LruCache::with_capacity(1);
  assert_eq!(one.insert("a", 1), None);
  assert_eq!(one.get(&"a"), Some(&1));
  assert_eq!(one.insert("b", 2), Some(1));
  assert_eq!(one.get(&"a"), None);
  assert_eq!(one.get(&"b"), Some(&2));
  assert_eq!(one.len(), 1);
  assert_eq!(one.slab_len(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lru_clear_and_drain_all_reset_state_and_allow_reuse() {
  let mut cache = LruCache::with_capacity(3);
  cache.insert("a", 1);
  cache.insert("b", 2);
  cache.insert("c", 3);
  cache.clear();
  assert!(cache.is_empty());
  assert_eq!(cache.len(), 0);
  assert_eq!(cache.slab_len(), 0);
  assert_eq!(cache.get(&"a"), None);
  cache.insert("x", 10);
  cache.insert("y", 20);
  cache.insert("z", 30);
  let mut drained = cache.drain_all();
  drained.sort_unstable();
  assert_eq!(drained, vec![10, 20, 30]);
  assert!(cache.is_empty());
  assert_eq!(cache.len(), 0);
  assert_eq!(cache.slab_len(), 0);
  assert_eq!(cache.insert("k", 99), None);
  assert_eq!(cache.get(&"k"), Some(&99));
  assert_eq!(cache.len(), 1);
}

#[test]
fn ipv4_blocklist_covers_all_private_and_reserved_ranges() {
  let blocked = [
    Ipv4Addr::new(0, 0, 0, 0),
    Ipv4Addr::new(0, 255, 255, 255),
    Ipv4Addr::new(10, 0, 0, 1),
    Ipv4Addr::new(10, 255, 255, 254),
    Ipv4Addr::new(100, 64, 0, 1),
    Ipv4Addr::new(100, 127, 255, 254),
    Ipv4Addr::new(127, 0, 0, 1),
    Ipv4Addr::new(127, 255, 255, 254),
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(172, 16, 0, 1),
    Ipv4Addr::new(172, 31, 255, 254),
    Ipv4Addr::new(192, 0, 0, 0),
    Ipv4Addr::new(192, 0, 0, 1),
    Ipv4Addr::new(192, 0, 0, 255),
    Ipv4Addr::new(192, 168, 0, 1),
    Ipv4Addr::new(192, 168, 255, 254),
    Ipv4Addr::new(198, 18, 0, 0),
    Ipv4Addr::new(198, 18, 0, 1),
    Ipv4Addr::new(198, 19, 255, 255),
    Ipv4Addr::new(224, 0, 0, 1),
    Ipv4Addr::new(239, 255, 255, 255),
    Ipv4Addr::new(240, 0, 0, 0),
    Ipv4Addr::new(240, 0, 0, 1),
    Ipv4Addr::new(254, 1, 2, 3),
    Ipv4Addr::new(255, 255, 255, 255),
  ];
  for ip in blocked {
    assert!(is_private_ipv4(ip), "expected blocked IPv4: {ip}");
    assert!(is_private_ip(IpAddr::V4(ip)));
  }
  let public = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(93, 184, 216, 34),
    Ipv4Addr::new(100, 63, 255, 255),
    Ipv4Addr::new(100, 128, 0, 1),
    Ipv4Addr::new(172, 15, 255, 255),
    Ipv4Addr::new(172, 32, 0, 1),
    Ipv4Addr::new(192, 0, 1, 1),
    Ipv4Addr::new(192, 167, 255, 255),
    Ipv4Addr::new(198, 17, 255, 255),
    Ipv4Addr::new(198, 20, 0, 1),
    Ipv4Addr::new(223, 255, 255, 255),
  ];
  for ip in public {
    assert!(!is_private_ipv4(ip), "expected public IPv4: {ip}");
    assert!(!is_private_ip(IpAddr::V4(ip)));
  }
}

#[test]
fn ipv6_blocklist_covers_transition_and_discard_prefixes() {
  let blocked = [
    "::", "::1", "fc00::1", "fd12:3456:789a::1", "fe80::1", "febf::1", "fec0::1", "feff::ffff", "ff02::1", "::127.0.0.1", "::169.254.169.254", "::10.0.0.1", "::192.168.1.1", "::ffff:127.0.0.1",
    "::ffff:169.254.169.254", "::ffff:192.0.0.1", "::ffff:198.18.0.1", "::ffff:240.0.0.1", "::ffff:0:127.0.0.1", "::ffff:0:93.184.216.34", "100::", "100::1", "100::ffff:ffff:ffff:ffff",
    "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::93.184.216.34", "64:ff9b:1::1", "64:ff9b:1:abcd::127.0.0.1", "2002:7f00:0001::1", "2002:a9fe:a9fe::1", "2002:5db8:d822::1", "2001::1",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
  ];
  for raw in blocked {
    let ip: Ipv6Addr = raw.parse().unwrap();
    assert!(is_private_ipv6(ip), "expected blocked IPv6: {ip}");
    assert!(is_private_ip(IpAddr::V6(ip)));
  }
  let public = ["2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946", "::93.184.216.34", "::ffff:93.184.216.34", "100:0:0:1::1", "64:ff9b:2::1", "2001:1::1", "2003::1"];
  for raw in public {
    let ip: Ipv6Addr = raw.parse().unwrap();
    assert!(!is_private_ipv6(ip), "expected public IPv6: {ip}");
    assert!(!is_private_ip(IpAddr::V6(ip)));
  }
}

#[test]
fn blocked_hostname_and_normalization() {
  for blocked in ["localhost", "LOCALHOST", "localhost.", "LOCALHOST...", "sub.localhost", "a.b.LOCALHOST."] {
    assert!(is_blocked_hostname(blocked), "expected blocked hostname: {blocked}");
  }
  for allowed in ["example.com", "localhost.example.com", "notlocalhost", ".localhost"] {
    assert!(!is_blocked_hostname(allowed), "expected allowed hostname: {allowed}");
  }
  assert_eq!(normalize_hostname("Example.COM."), "example.com");
  assert_eq!(normalize_hostname("[2001:DB8::1]"), "2001:db8::1");
}

#[test]
fn shared_network_helpers_ip_range_and_host_parsing() {
  use cordis_http::{IpRange, parse_bracketed_ipv6, split_host_port};
  // IpRange CIDR boundaries and IPv4-mapped IPv6 normalization
  let v4_all = IpRange::parse("0.0.0.0/0").unwrap();
  assert!(v4_all.contains("93.184.216.34".parse().unwrap()));
  assert!(v4_all.contains("::ffff:93.184.216.34".parse().unwrap()));
  assert!(!v4_all.contains("::1".parse().unwrap()));
  let v4_exact = IpRange::parse("10.0.0.1/32").unwrap();
  assert!(v4_exact.contains("10.0.0.1".parse().unwrap()));
  assert!(v4_exact.contains("::ffff:10.0.0.1".parse().unwrap()));
  assert!(!v4_exact.contains("10.0.0.2".parse().unwrap()));
  let v6_mapped_cidr = IpRange::parse("::ffff:10.0.0.0/104").unwrap();
  assert!(v6_mapped_cidr.contains("10.255.0.1".parse().unwrap()));
  assert!(v6_mapped_cidr.contains("::ffff:10.255.0.1".parse().unwrap()));
  assert!(!v6_mapped_cidr.contains("11.0.0.1".parse().unwrap()));
  let v6_exact = IpRange::parse("2001:db8::1/128").unwrap();
  assert!(v6_exact.contains("2001:db8::1".parse().unwrap()));
  assert!(!v6_exact.contains("2001:db8::2".parse().unwrap()));
  assert!(IpRange::parse("10.0.0.0/33").is_none());
  assert!(IpRange::parse("::1/129").is_none());
  assert!(IpRange::parse("not-an-ip/8").is_none());
  // parse_bracketed_ipv6
  assert_eq!(parse_bracketed_ipv6("[::1]"), Some(("::1".parse().unwrap(), None)));
  assert_eq!(parse_bracketed_ipv6("[2001:db8::1]:8443"), Some(("2001:db8::1".parse().unwrap(), Some(8443))));
  assert!(parse_bracketed_ipv6("[::1").is_none());
  assert!(parse_bracketed_ipv6("[::1]:abc").is_none());
  assert!(parse_bracketed_ipv6("[::1]extra").is_none());
  // split_host_port
  assert_eq!(split_host_port("example.com"), Some(("example.com", None)));
  assert_eq!(split_host_port("example.com:8080"), Some(("example.com", Some(8080))));
  assert_eq!(split_host_port("127.0.0.1:443"), Some(("127.0.0.1", Some(443))));
  assert!(split_host_port("example.com:notaport").is_none());
  assert!(split_host_port("2001:db8::1").is_none());
}

#[test]
fn is_loopback_and_is_blocked_ip_cover_native_and_ipv4_mapped_loopback() {
  for raw in ["127.0.0.1", "127.0.1.1", "127.255.255.254", "::1", "::ffff:127.0.0.1", "::ffff:127.0.0.2", "::ffff:127.255.255.254"] {
    let ip: IpAddr = raw.parse().unwrap();
    assert!(is_loopback_ip(ip), "expected loopback: {ip}");
    assert!(is_blocked_ip(ip, false), "loopback must be blocked when allow_loopback=false: {ip}");
    assert!(!is_blocked_ip(ip, true), "loopback must be allowed when allow_loopback=true: {ip}");
  }
  for raw in [
    "::ffff:10.0.0.1", "::127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001::1", "2001:0:4136:e378:8000:63bf:80ff:fffe", "0.0.0.0", "10.0.0.1", "100.64.0.1",
    "169.254.169.254", "172.16.0.1", "192.168.1.1", "::", "fc00::1", "fe80::1", "fec0::1",
  ] {
    let ip: IpAddr = raw.parse().unwrap();
    assert!(!is_loopback_ip(ip), "must not be loopback: {ip}");
    assert!(is_blocked_ip(ip, false), "must be blocked (strict): {ip}");
    assert!(is_blocked_ip(ip, true), "must remain blocked when allow_loopback=true: {ip}");
  }
  for raw in ["1.1.1.1", "93.184.216.34", "2001:4860:4860::8888"] {
    let ip: IpAddr = raw.parse().unwrap();
    assert!(!is_loopback_ip(ip));
    assert!(!is_blocked_ip(ip, false));
    assert!(!is_blocked_ip(ip, true));
  }
}

#[test]
fn policy_aware_ssrf_ip_blocking_matrix_covers_all_v4_and_v6_special_ranges() {
  use cordis_http::{is_blocked_hostname_for_policy, is_blocked_ip_for_policy};

  // Unspecified is always blocked regardless of (allow_loopback, block_private_ips).
  for raw in ["0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0", "::0.0.0.0", "64:ff9b::0.0.0.0", "2002:0000:0000::1"] {
    let ip: IpAddr = raw.parse().unwrap();
    for allow_lb in [false, true] {
      for block_priv in [false, true] {
        assert!(is_blocked_ip_for_policy(ip, allow_lb, block_priv), "unspecified must always be blocked: ip={ip} allow_lb={allow_lb} block_priv={block_priv}");
      }
    }
  }

  // Native & IPv4-mapped loopback: blocked iff !allow_loopback (independent of block_private_ips).
  for raw in ["127.0.0.1", "127.0.1.1", "127.255.255.254", "::1", "::ffff:127.0.0.1", "::ffff:127.255.255.254"] {
    let ip: IpAddr = raw.parse().unwrap();
    for block_priv in [false, true] {
      assert!(is_blocked_ip_for_policy(ip, false, block_priv), "loopback must be blocked when allow_lb=false: ip={ip} block_priv={block_priv}");
      assert!(!is_blocked_ip_for_policy(ip, true, block_priv), "loopback must be allowed when allow_lb=true: ip={ip} block_priv={block_priv}");
    }
  }

  // Embedded/transition loopback (IPv4-compatible, NAT64, 6to4, Teredo): blocked when !allow_loopback || block_private_ips.
  for raw in ["::127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001:0:4136:e378:8000:63bf:80ff:fffe"] {
    let ip: IpAddr = raw.parse().unwrap();
    assert!(is_blocked_ip_for_policy(ip, false, false), "embedded loopback blocked when allow_lb=false: {ip}");
    assert!(is_blocked_ip_for_policy(ip, false, true), "embedded loopback blocked when strict: {ip}");
    assert!(is_blocked_ip_for_policy(ip, true, true), "embedded loopback blocked when block_priv=true: {ip}");
    assert!(!is_blocked_ip_for_policy(ip, true, false), "embedded loopback allowed when allow_lb=true & block_priv=false: {ip}");
  }

  // Non-public IPv4 & IPv6 special ranges: blocked iff block_private_ips is true.
  let non_public = [
    // IPv4 private, CGNAT, link-local, documentation, benchmarking, multicast, broadcast, reserved
    "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1", "100.64.0.1", "100.127.255.254", "169.254.169.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "198.19.255.254",
    "224.0.0.1", "239.255.255.250", "255.255.255.255", "192.0.0.1", "240.0.0.1", // IPv4-mapped IPv6
    "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.1.1", "::ffff:100.64.0.1", // IPv4-compatible IPv6 (non-public)
    "::10.0.0.1", "::169.254.169.254", // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    "64:ff9b::10.0.0.1", "64:ff9b::8.8.8.8", "64:ff9b:1::1", // 6to4 (2002::/16)
    "2002:0a00:0001::1", "2002:0808:0808::1", // Teredo (2001:0000::/32)
    "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", // IPv4-translated (::ffff:0:0:0/96)
    "::ffff:0:10.0.0.1", "::ffff:0:8.8.8.8", // ULA (fc00::/7), site-local (fec0::/10), link-local (fe80::/10), multicast (ff00::/8)
    "fc00::1", "fd12:3456::1", "fec0::1", "fe80::1", "ff02::1", // Discard (100::/64) and documentation (2001:db8::/32)
    "100::1", "2001:db8::1",
  ];
  for raw in non_public {
    let ip: IpAddr = raw.parse().unwrap();
    for allow_lb in [false, true] {
      assert!(is_blocked_ip_for_policy(ip, allow_lb, true), "non-public must be blocked when block_priv=true: ip={ip} allow_lb={allow_lb}");
      assert!(!is_blocked_ip_for_policy(ip, allow_lb, false), "non-public must be allowed when block_priv=false: ip={ip} allow_lb={allow_lb}");
    }
    assert_eq!(is_blocked_ip(ip, false), is_blocked_ip_for_policy(ip, false, true));
    assert_eq!(is_blocked_ip(ip, true), is_blocked_ip_for_policy(ip, true, true));
  }

  // Public IPv4 & IPv6 are never blocked under any policy combination.
  for raw in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34", "::93.184.216.34"] {
    let ip: IpAddr = raw.parse().unwrap();
    for allow_lb in [false, true] {
      for block_priv in [false, true] {
        assert!(!is_blocked_ip_for_policy(ip, allow_lb, block_priv), "public must never be blocked: ip={ip} allow_lb={allow_lb} block_priv={block_priv}");
      }
    }
  }

  // Hostname policy matrix: empty / dot-only always blocked
  for empty in ["", "   ", ".", "...", "[]", "[]."] {
    for allow_lb in [false, true] {
      for block_priv in [false, true] {
        assert!(is_blocked_hostname_for_policy(empty, allow_lb, block_priv), "empty host must be blocked: {empty:?}");
      }
    }
  }

  // localhost / *.localhost: blocked iff !allow_loopback
  for lb_host in ["localhost", "LOCALHOST", "LocalHost.", "localhost...", "api.localhost", "A.B.LOCALHOST."] {
    for block_priv in [false, true] {
      assert!(is_blocked_hostname_for_policy(lb_host, false, block_priv), "expected blocked when allow_lb=false: {lb_host}");
      assert!(!is_blocked_hostname_for_policy(lb_host, true, block_priv), "expected allowed when allow_lb=true: {lb_host}");
    }
  }

  // metadata.google.internal, *.internal, *.local: blocked iff block_private_ips
  for priv_host in ["metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "svc.internal", "A.B.INTERNAL..", "printer.local", "MY-HOST.LOCAL."] {
    for allow_lb in [false, true] {
      assert!(is_blocked_hostname_for_policy(priv_host, allow_lb, true), "expected blocked when block_priv=true: {priv_host}");
      assert!(!is_blocked_hostname_for_policy(priv_host, allow_lb, false), "expected allowed when block_priv=false: {priv_host}");
    }
  }

  // IP literal hostnames (bracketed, trailing dots, mixed case, IPv4-mapped IPv6)
  for (host, expected_ff, expected_ft, expected_tf, expected_tt) in [
    ("0.0.0.0", true, true, true, true),
    ("[::]", true, true, true, true),
    ("[::].", true, true, true, true),
    ("127.0.0.1", true, true, false, false),
    ("[::1]", true, true, false, false),
    ("[::1].", true, true, false, false),
    ("[::FFFF:127.0.0.1]", true, true, false, false),
    ("10.0.0.1", false, true, false, true),
    ("[2001:DB8::1]", false, true, false, true),
    ("[::FFFF:169.254.169.254]", false, true, false, true),
    ("93.184.216.34", false, false, false, false),
    ("[2001:4860:4860::8888]", false, false, false, false),
    ("example.com.", false, false, false, false),
    ("localhost.example.com", false, false, false, false),
    ("internal.example.com", false, false, false, false),
    (".localhost", false, false, false, false),
    (".internal", false, false, false, false),
    (".local", false, false, false, false),
  ] {
    assert_eq!(is_blocked_hostname_for_policy(host, false, false), expected_ff, "host={host} (false,false)");
    assert_eq!(is_blocked_hostname_for_policy(host, false, true), expected_ft, "host={host} (false,true)");
    assert_eq!(is_blocked_hostname_for_policy(host, true, false), expected_tf, "host={host} (true,false)");
    assert_eq!(is_blocked_hostname_for_policy(host, true, true), expected_tt, "host={host} (true,true)");
    assert_eq!(is_blocked_hostname(host), expected_ft, "legacy is_blocked_hostname mismatch for {host}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cache_blocks_private_ips_and_allows_loopback_when_configured() {
  let cache = SsrfDnsCache::with_config(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) });
  assert!(matches!(cache.resolve_host_port_with_loopback("127.0.0.1", 80, false).await, Err(SsrfError::BlockedIp { .. })));
  assert!(matches!(cache.resolve_host_port_with_loopback("localhost", 80, false).await, Err(SsrfError::BlockedHostname { .. })));
  assert!(matches!(cache.resolve_host_port_with_loopback("169.254.169.254", 80, true).await, Err(SsrfError::BlockedIp { .. })));
  let lb = cache.resolve_host_port_with_loopback("127.0.0.1", 8080, true).await.expect("loopback allowed when allow_loopback=true");
  assert_eq!(lb, vec!["127.0.0.1:8080".parse().unwrap()]);
  let pub_res = cache.resolve_host_port_with_loopback("93.184.216.34", 443, false).await.expect("public IP allowed");
  assert_eq!(pub_res, vec!["93.184.216.34:443".parse().unwrap()]);
}

#[test]
fn override_from_replaces_keys_preserves_multi_value_and_set_cookie_and_handles_empty() {
  // Empty fast paths
  let mut empty = HttpHeaders::new();
  let mut src = HttpHeaders::new();
  src.set("content-type", "application/problem+json");
  src.append("vary", "Accept-Encoding");
  src.append("vary", "Origin");
  src.append("set-cookie", "a=1; Path=/");
  empty.override_from(&HttpHeaders::new());
  assert!(empty.is_empty());
  empty.override_from(&src);
  assert_eq!(empty.get("content-type"), Some("application/problem+json"));
  assert_eq!(empty.get_all("vary"), vec!["Accept-Encoding", "Origin"]);
  assert_eq!(empty.get_all("set-cookie"), vec!["a=1; Path=/"]);

  // Non-empty base overridden by non-empty other
  let mut base = HttpHeaders::new();
  base.set("content-type", "application/json");
  base.set("x-keep", "stay");
  base.append("vary", "User-Agent");
  base.append("vary", "Accept-Language");
  base.append("set-cookie", "inner=1; Path=/");

  let mut outer = HttpHeaders::new();
  outer.set("Content-Type", "application/vnd.custom+json");
  outer.set("x-added", "new");
  outer.append("Vary", "Accept-Encoding");
  outer.append("Vary", "Origin");
  outer.append("Set-Cookie", "outer1=2; Path=/");
  outer.append("Set-Cookie", "outer2=3; Path=/");

  base.override_from(&HttpHeaders::new());
  assert_eq!(base.get("content-type"), Some("application/json"));

  base.override_from(&outer);
  assert_eq!(base.get_all("content-type"), vec!["application/vnd.custom+json"]);
  assert_eq!(base.get("x-keep"), Some("stay"));
  assert_eq!(base.get("x-added"), Some("new"));
  assert_eq!(base.get_all("vary"), vec!["Accept-Encoding", "Origin"]);
  assert_eq!(base.get_all("set-cookie"), vec!["inner=1; Path=/", "outer1=2; Path=/", "outer2=3; Path=/"]);
}

#[test]
fn shared_arc_delta_overlay_set_append_remove_eq_and_serde() {
  let mut base = HttpHeaders::new();
  for (k, v) in [("X-Base", "v1"), ("X-Remove", "gone"), ("X-Keep", "stay")] {
    base.set(k, v);
  }
  base.append("X-Multi", "a");
  let (shared_ref, mut overlay) = (base.clone(), base.clone());
  overlay.set("X-Base", "v2");
  overlay.append("X-Multi", "b");
  for (k, expected) in [("X-Remove", Some(vec!["gone".to_owned()])), ("X-Remove", None), ("X-Nonexistent", None)] {
    assert_eq!(overlay.remove(k), expected);
  }
  overlay.set("X-Added", "new");
  overlay.append("X-New-Multi", "m1");
  overlay.append("X-New-Multi", "m2");
  assert_eq!(overlay.remove("X-New-Multi"), Some(vec!["m1".to_owned(), "m2".to_owned()]));
  assert_eq!(overlay.remove("X-New-Multi"), None);
  // Base remains unchanged.
  assert_eq!((&base, base.len(), base.get("x-base"), base.get_all("x-multi")), (&shared_ref, 4, Some("v1"), vec!["a"]));
  assert!(base.contains("x-remove") && !base.contains("x-added"));
  // Overlay reflects delta mutations and tombstones.
  assert_eq!((overlay.len(), overlay.is_empty(), overlay.contains("x-remove"), overlay.get("x-remove")), (4, false, false, None));
  assert!(overlay.get_all("x-remove").is_empty());
  for (k, expected) in [("X-Base", Some("v2")), ("x-added", Some("new")), ("x-keep", Some("stay"))] {
    assert_eq!(overlay.get(k), expected);
  }
  assert_eq!(overlay.get_all("X-Multi"), &["a", "b"]);
  // Re-appending a tombstoned key starts fresh without base value.
  overlay.append("X-Remove", "reborn");
  assert_eq!((overlay.get_all("x-remove"), overlay.len()), (vec!["reborn"], 5));
  assert_eq!((overlay.remove("x-remove"), overlay.len()), (Some(vec!["reborn".to_owned()]), 4));
  // Equivalence with a freshly constructed flat HttpHeaders.
  let mut flat = HttpHeaders::new();
  for (k, v) in [("x-base", "v2"), ("x-keep", "stay"), ("x-added", "new")] {
    flat.set(k, v);
  }
  for v in ["a", "b"] {
    flat.append("x-multi", v);
  }
  assert_eq!((&overlay, &flat), (&flat, &overlay));
  let collect_map = |h: &HttpHeaders| {
    h.iter().fold(BTreeMap::<String, Vec<String>>::new(), |mut acc, (k, v)| {
      acc.entry(k.to_owned()).or_default().push(v.to_owned());
      acc
    })
  };
  assert_eq!(collect_map(&overlay), collect_map(&flat));
  // JSON & postcard round-trips materialize live entries without tombstones.
  #[cfg(feature = "json")]
  {
    let json = serde_json::to_string(&overlay).unwrap();
    assert!(!json.contains("x-remove"), "tombstoned key leaked into JSON: {json}");
    let from_json: HttpHeaders = serde_json::from_str(&json).unwrap();
    assert_eq!((&from_json, &from_json), (&overlay, &flat));
  }
  let from_pc: HttpHeaders = from_postcard_bytes(&to_postcard_bytes(&overlay).unwrap()).unwrap();
  assert_eq!(&from_pc, &overlay);
  for k in ["x-base", "x-multi", "x-keep", "x-added"] {
    assert!(overlay.remove(k).is_some());
  }
  assert_eq!((overlay.is_empty(), overlay.len(), overlay.iter().count(), &overlay), (true, 0, 0, &HttpHeaders::new()));
}

#[test]
fn retain_keys_get_joined_sanitized_and_shared_codec_round_trip() {
  let mut base = HttpHeaders::new();
  base.set_sanitized("X-Keep", "a\r\nb");
  base.append_sanitized("X-Keep", "c\0d");
  base.set_sanitized("X-Drop-Base", "v");
  base.set_sanitized("bad name", "ignored");
  assert_eq!(base.get_joined("x-keep").as_deref(), Some("ab, cd"));
  assert!(!base.contains("bad name"));
  let _shared = base.clone();
  let mut overlay = base.clone();
  overlay.remove("x-drop-base");
  overlay.set("x-drop-delta", "tmp");
  overlay.set("x-keep-delta", "ok");
  overlay.retain_keys(|k| k == "x-keep" || k == "x-keep-delta" || k == "x-drop-base");
  assert_eq!(overlay.len(), 2);
  assert!(overlay.contains("x-keep"));
  assert!(overlay.contains("x-keep-delta"));
  assert!(!overlay.contains("x-drop-base"));
  assert!(!overlay.contains("x-drop-delta"));
  assert_eq!(base.len(), 2);
  #[cfg(feature = "compression")]
  {
    use cordis_http::{CompressionEncoding, codec};
    let payload = b"cordis-shared-codec-round-trip-".repeat(4096);
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
      let compressed = codec::compress_bytes(enc, &payload).unwrap();
      assert_eq!(codec::decompress_bytes(enc, &compressed, None, None).unwrap(), payload);
      assert_eq!(codec::decompress_bytes(enc, &compressed, Some(1024), None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
      assert_eq!(codec::decompress_bytes(enc, &compressed, None, Some(2)).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
    }
  }
}

#[test]
fn content_length_tracks_buffered_and_declared_without_falsely_marking_empty() {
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
}

#[test]
fn status_class_predicates_cover_all_http_ranges() {
  for (statuses, expected) in [
    (&[100, 101, 199][..], [true, false, false, false, false]),
    (&[200, 204, 299], [false, true, false, false, false]),
    (&[300, 302, 399], [false, false, true, false, false]),
    (&[400, 404, 499], [false, false, false, true, false]),
    (&[500, 503, 599], [false, false, false, false, true]),
    (&[99, 600], [false, false, false, false, false]),
  ] {
    for &status in statuses {
      let r = HttpResponse::empty(status, "");
      assert_eq!([r.is_informational(), r.is_success(), r.is_redirection(), r.is_client_error(), r.is_server_error()], expected, "status {status}");
    }
  }
}

#[tokio::test]
async fn error_for_status_ref_preserves_response_ownership_and_body_reads() {
  let ok = HttpResponse::new(200, "OK", b"ok-body".as_slice());
  assert_eq!(ok.error_for_status_ref().unwrap().status, 200);
  assert_eq!(ok.text().await.unwrap(), "ok-body");
  let client_err = HttpResponse::new(404, "Not Found", b"missing-item".as_slice())
    .with_url("https://user:secret@api.example.com/items/1")
    .with_meta(HttpRequestMeta { method: "POST".to_owned(), url: "https://user:secret@api.example.com/items/1".to_owned() });
  let err = client_err.error_for_status_ref().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
  assert_eq!(err.status(), Some(404));
  assert_eq!(err.method(), Some("POST"));
  assert_eq!(err.url(), Some("https://api.example.com/items/1"));
  assert!(err.response().is_none(), "error_for_status_ref must not move the response into HttpError");
  assert_eq!(client_err.text().await.unwrap(), "missing-item");
  let server_err = HttpResponse::new(502, "Bad Gateway", b"upstream-down".as_slice()).with_url("http://svc.local/api");
  let err5 = server_err.error_for_status_ref().unwrap_err();
  assert_eq!(err5.code(), Some(HttpErrorCode::StatusError));
  assert_eq!(err5.status(), Some(502));
  assert!(err5.response().is_none());
  assert_eq!(server_err.text().await.unwrap(), "upstream-down");
}

#[tokio::test]
async fn response_body_chunk_handles_buffered_empty_multichunk_limits_and_cancel() {
  let mut empty = ResponseBody::empty();
  assert_eq!(empty.chunk().await.unwrap(), None);
  let mut buffered = HttpResponse::new(200, "OK", b"hello".as_slice());
  assert_eq!(buffered.chunk().await.unwrap(), Some(Bytes::from_static(b"hello")));
  assert_eq!(buffered.chunk().await.unwrap(), None);
  assert_eq!(buffered.chunk().await.unwrap(), None);
  let mut multi = HttpResponse::streaming(200, "OK", stream::iter(vec![Ok(Bytes::from_static(b"one")), Ok(Bytes::from_static(b"two")), Ok(Bytes::from_static(b"three"))]));
  assert_eq!(multi.chunk().await.unwrap(), Some(Bytes::from_static(b"one")));
  assert_eq!(multi.chunk().await.unwrap(), Some(Bytes::from_static(b"two")));
  assert_eq!(multi.chunk().await.unwrap(), Some(Bytes::from_static(b"three")));
  assert_eq!(multi.chunk().await.unwrap(), None);
  // Declared Content-Length exceeding max_body_bytes fails immediately.
  let mut over_decl = HttpResponse::new(200, "OK", b"0123456789".as_slice()).with_max_body_bytes(Some(5));
  let decl_err = over_decl.chunk().await.unwrap_err();
  assert_eq!(decl_err.code(), Some(HttpErrorCode::DecodeError));
  // Streaming body exceeding max_body_bytes fails on the chunk that crosses the limit.
  let mut over_stream = HttpResponse::streaming(200, "OK", stream::iter(vec![Ok(Bytes::from_static(b"1234")), Ok(Bytes::from_static(b"5678"))])).with_max_body_bytes(Some(6));
  assert_eq!(over_stream.chunk().await.unwrap(), Some(Bytes::from_static(b"1234")));
  let lim_err = over_stream.chunk().await.unwrap_err();
  assert_eq!(lim_err.code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(over_stream.chunk().await.unwrap(), None);
  // Cancellation between chunks stops iteration immediately.
  let mut cancelled = HttpResponse::streaming(200, "OK", stream::iter(vec![Ok(Bytes::from_static(b"first")), Ok(Bytes::from_static(b"second"))]));
  assert_eq!(cancelled.chunk().await.unwrap(), Some(Bytes::from_static(b"first")));
  cancelled.cancel();
  assert_eq!(cancelled.chunk().await.unwrap(), None);
  // Stream error drops the stream and returns None on subsequent calls.
  let mut errored =
    ResponseBody::from_stream(stream::iter(vec![Ok(Bytes::from_static(b"ok")), Err(HttpError::network("GET", "http://example.com/", "reset", None)), Ok(Bytes::from_static(b"unreachable"))]));
  assert_eq!(errored.chunk().await.unwrap(), Some(Bytes::from_static(b"ok")));
  assert_eq!(errored.chunk().await.unwrap_err().code(), Some(HttpErrorCode::NetworkError));
  assert_eq!(errored.chunk().await.unwrap(), None);
}

#[tokio::test]
async fn response_body_into_stream_enforces_declared_len_and_drops_upstream_on_error() {
  use futures_util::{Stream, StreamExt};
  use std::pin::Pin;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::task::{Context as TaskContext, Poll};
  struct DropTrackedStream {
    items: std::collections::VecDeque<Result<Bytes, HttpError>>,
    polls: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
  }
  impl Drop for DropTrackedStream {
    fn drop(&mut self) {
      self.dropped.store(true, Ordering::SeqCst);
    }
  }
  impl Stream for DropTrackedStream {
    type Item = Result<Bytes, HttpError>;
    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
      self.polls.fetch_add(1, Ordering::SeqCst);
      Poll::Ready(self.items.pop_front())
    }
  }
  // 1. Declared Content-Length > max_body_bytes fails immediately without polling upstream and drops upstream.
  let polls = Arc::new(AtomicUsize::new(0));
  let dropped = Arc::new(AtomicBool::new(false));
  let mut body =
    ResponseBody::from_stream(DropTrackedStream { items: vec![Ok(Bytes::from_static(b"never-polled"))].into(), polls: Arc::clone(&polls), dropped: Arc::clone(&dropped) }).with_max_body_bytes(Some(5));
  body.set_declared_content_length(Some(10));
  let mut s = body.into_stream();
  assert!(dropped.load(Ordering::SeqCst), "declared_len overflow must cancel and drop upstream immediately");
  assert_eq!(polls.load(Ordering::SeqCst), 0, "upstream stream must not be polled when Content-Length exceeds limit");
  let err = s.next().await.expect("expected error item").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
  assert!(s.next().await.is_none(), "stream must terminate after declared_len error");
  // 2. Streaming overflow drops upstream immediately and returns None on subsequent polls.
  let polls2 = Arc::new(AtomicUsize::new(0));
  let dropped2 = Arc::new(AtomicBool::new(false));
  let resp = HttpResponse::streaming(
    200,
    "OK",
    DropTrackedStream {
      items: vec![Ok(Bytes::from_static(b"1234")), Ok(Bytes::from_static(b"5678")), Ok(Bytes::from_static(b"extra"))].into(),
      polls: Arc::clone(&polls2),
      dropped: Arc::clone(&dropped2),
    },
  )
  .with_max_body_bytes(Some(6));
  let mut s2 = resp.stream();
  assert_eq!(s2.next().await.unwrap().unwrap().as_ref(), b"1234");
  assert!(!dropped2.load(Ordering::SeqCst));
  let err2 = s2.next().await.expect("expected overflow error").unwrap_err();
  assert_eq!(err2.code(), Some(HttpErrorCode::DecodeError));
  assert!(dropped2.load(Ordering::SeqCst), "upstream stream must be dropped immediately on overflow");
  assert!(s2.next().await.is_none(), "subsequent polls after overflow must return None");
  assert_eq!(polls2.load(Ordering::SeqCst), 2, "must not poll upstream again after overflow");
  // 3. Upstream stream error also drops upstream immediately and returns None on subsequent polls.
  let dropped3 = Arc::new(AtomicBool::new(false));
  let resp3 = HttpResponse::streaming(
    200,
    "OK",
    DropTrackedStream {
      items: vec![Err(HttpError::network("GET", "http://example.com/", "boom", None)), Ok(Bytes::from_static(b"after"))].into(),
      polls: Arc::new(AtomicUsize::new(0)),
      dropped: Arc::clone(&dropped3),
    },
  );
  let mut s3 = resp3.stream();
  assert_eq!(s3.next().await.unwrap().unwrap_err().code(), Some(HttpErrorCode::NetworkError));
  assert!(dropped3.load(Ordering::SeqCst), "upstream stream must be dropped immediately on upstream error");
  assert!(s3.next().await.is_none(), "subsequent polls after upstream error must return None");
}

#[test]
fn is_valid_http_field_value_boundaries() {
  for valid in ["", "text/plain; charset=utf-8", " ", "~", "a\tb", "\t", "café", "日本語", "obs-\u{0080}-text"] {
    assert!(is_valid_http_field_value(valid), "expected valid HTTP field value: {valid:?}");
    assert!(is_valid_http_header_value(valid), "expected valid HTTP header value: {valid:?}");
  }
  for invalid in ["\x00", "bad\x00val", "\x08", "\x0B", "\x0C", "\x1F", "\x7F", "ok\r\nX-Injected: 1", "line1\rline2", "line1\nline2"] {
    assert!(!is_valid_http_field_value(invalid), "expected invalid HTTP field value: {invalid:?}");
    assert!(!is_valid_http_header_value(invalid), "expected invalid HTTP header value: {invalid:?}");
  }
  for b in 0u8..=0x7F {
    let bytes = [b];
    let s = std::str::from_utf8(&bytes).unwrap();
    let expected = b == b'\t' || (0x20..=0x7E).contains(&b);
    assert_eq!(is_valid_http_field_value(s), expected, "unexpected result for ASCII byte 0x{b:02X}");
  }
}

#[test]
fn http_token_and_header_validators_reject_injection_and_malformed_inputs() {
  for valid_name in ["X-Custom-Header", "content-type", "Accept", "!#$%&'*+-.^_`|~09AZaz"] {
    assert!(is_valid_http_token(valid_name), "expected valid token: {valid_name:?}");
  }
  for invalid_name in [
    "", " ", "X Test", "X\tTest", "X:Test", "X/Test", "X(Test)", "X<Test>", "X=Test", "X?Test", "X@Test", "X[Test]", "X\\Test", "X{Test}", "X\"Test\"", "X,Test", "X;Test", "X\r\nInjected",
    "X\nInjected", "X\0Null", "X\x7fDel", "X-café",
  ] {
    assert!(!is_valid_http_token(invalid_name), "expected invalid token: {invalid_name:?}");
  }
  assert_eq!(validate_http_headers(&[("X-Ok".into(), "value\t1".into()), ("Accept".into(), "*/*".into())]), Ok(()));
  for bad_name in ["", "Bad Name", "Bad:Name", "Bad\r\nName", "Bad\0Name", "X-é"] {
    assert_eq!(validate_http_headers(&[(bad_name.into(), "ok".into())]), Err("invalid HTTP header name"), "expected name rejection for {bad_name:?}");
  }
  for bad_val in ["ok\r\nX-Evil: 1", "ok\nX-Evil: 1", "ok\rX-Evil: 1", "nul\0byte", "bel\x07char", "bs\x08char", "del\x7fchar", "ctl\x01char", "vt\x0bchar", "ff\x0cchar", "esc\x1bchar"] {
    assert_eq!(validate_http_headers(&[("X-Test".into(), bad_val.into())]), Err("invalid HTTP header value"), "expected value rejection for {bad_val:?}");
    let sanitized = sanitize_header_value(bad_val);
    assert!(is_valid_http_field_value(&sanitized) && !sanitized.contains(['\r', '\n', '\0']));
  }
  assert!(matches!(sanitize_header_value("clean\tvalue"), Cow::Borrowed("clean\tvalue")));
  assert_eq!(sanitize_header_value("a\r\nb\0c\x7fd\x01e\tf").as_ref(), "abcde\tf");
  let mut hdrs = HttpHeaders::new();
  hdrs.set_sanitized("Bad Name", "val");
  hdrs.append_sanitized("Bad\r\nName", "val");
  assert!(hdrs.is_empty());
  hdrs.set_sanitized("X-Safe", "v1\r\nInjected: 1\0");
  hdrs.append_sanitized("X-Safe", "v2\x7f");
  assert_eq!(hdrs.len(), 1);
  assert_eq!(hdrs.get_all("x-safe"), &["v1Injected: 1".to_owned(), "v2".to_owned()]);
  let mut cloned = hdrs.clone();
  cloned.set("x-safe", "mutated");
  cloned.set("x-extra", "added");
  assert_eq!((hdrs.get("x-safe"), hdrs.contains("x-extra"), cloned.get("x-safe"), cloned.get("x-extra")), (Some("v1Injected: 1"), false, Some("mutated"), Some("added")));
  for bad_patch in
    [HeaderPatch::new().set("Bad:Name", "ok"), HeaderPatch::new().set("X-Test", "val\r\nX-Injected: 1"), HeaderPatch::new().append("X-Test", "val\0null"), HeaderPatch::new().omit("Bad Name")]
  {
    let err = validate_http_config(&HttpConfig { headers: bad_patch, ..HttpConfig::default() }).expect_err("validate_http_config must reject invalid header patch");
    assert!(err.path.starts_with("headers"), "expected headers validation error, got: {err}");
  }
  // Verify HttpHeaders mutators, with(), HeaderPatch::apply_to(), and Deserialize reject CRLF/NUL/C0/DEL values
  // while preserving valid ASCII, empty, HTAB, and obs-text values.
  let mut h = HttpHeaders::new().with("X-Good", "ok\tvalue").with("X-Empty", "");
  let bad_vals = ["a\r\nb", "a\nb", "a\rb", "a\0b", "a\x01b", "a\x08b", "a\x0bb", "a\x1fb", "a\x7fb"];
  for bad in bad_vals {
    h.set("X-Bad", bad);
    h.append("X-Bad", bad);
    h.set_str("X-Bad", bad);
    h.append_str("X-Bad", bad);
    h = h.with("X-Bad", bad);
    HeaderPatch::new().set("X-Bad", bad).append("X-Bad", bad).apply_to(&mut h);
    assert!(!h.contains("x-bad"), "invalid header value must be dropped: {bad:?}");
    #[cfg(feature = "json")]
    {
      let json = serde_json::json!({ "entries": { "x-bad": [bad], "x-ok": ["valid"] } });
      let de: HttpHeaders = serde_json::from_value(json).unwrap();
      assert!(!de.contains("x-bad"), "Deserialize must drop invalid header value: {bad:?}");
      assert_eq!(de.get("x-ok"), Some("valid"));
    }
  }
  assert_eq!(h.get("x-good"), Some("ok\tvalue"));
  assert_eq!(h.get("x-empty"), Some(""));
}

#[test]
fn mime_type_for_path_boundaries() {
  let expected = [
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
    ("archive.tar.gz", "application/octet-stream"),
    ("file.unknown", "application/octet-stream"),
    ("file.abcdef", "application/octet-stream"),
    ("file.pngé", "application/octet-stream"),
    ("file.", "application/octet-stream"),
    ("noext", "application/octet-stream"),
    ("html", "application/octet-stream"),
    ("htm", "application/octet-stream"),
    ("svg", "application/octet-stream"),
    ("js", "application/octet-stream"),
    ("mjs", "application/octet-stream"),
    ("xml", "application/octet-stream"),
    ("css", "application/octet-stream"),
    ("dir.v1/svg", "application/octet-stream"),
    ("dir.v1\\svg", "application/octet-stream"),
    ("dir.html/", "application/octet-stream"),
    ("dir.html\\", "application/octet-stream"),
    (".html", "application/octet-stream"),
    (".js", "application/octet-stream"),
    ("/a/.svg", "application/octet-stream"),
    (".hidden.html", "text/html; charset=utf-8"),
    ("dir\\photo.PNG", "image/png"),
    ("", "application/octet-stream"),
  ];
  for (path, mime) in expected {
    assert_eq!(mime_type_for_path(path), mime, "unexpected MIME type for {path:?}");
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "tls"))]
#[test]
fn with_tls_config_returns_config_error() {
  let err = match NtexHttpTransport::with_config(NtexTransportConfig::new().tls(HttpTlsConfig::default())) {
    Ok(_) => panic!("expected config error when tls feature is disabled"),
    Err(e) => e,
  };
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().contains("tls"));
}

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "tls"))]
#[test]
fn validate_http_config_rejects_tls_when_disabled() {
  let cfg = HttpConfig::default().with_tls(HttpTlsConfig::default());
  let err = validate_http_config(&cfg).expect_err("expected validation error");
  assert_eq!(err.path, "tls");
  assert!(err.message.contains("tls"));
}

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "tls"))]
http_test!(https_request_and_custom_tls_return_config_error, {
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let err = transport.fetch(Url::parse("https://example.com/").unwrap(), FetchInit::default()).await.expect_err("HTTPS must fail when tls feature is disabled");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  let init_with_tls = FetchInit { tls: Some(Arc::new(HttpTlsConfig::default())), ..FetchInit::default() };
  let err = transport.fetch(Url::parse("http://127.0.0.1:9/").unwrap(), init_with_tls).await.expect_err("custom TLS config must fail when tls feature is disabled");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).expect("register plain http");
  let err = http.get("https://example.com/").send().await.expect_err("Http::get(https://...) must fail when tls feature is disabled");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  let err = http
    .request("http://127.0.0.1:9/", RequestConfig { config: HttpConfig::default().with_tls(HttpTlsConfig::default()), ..req() })
    .await
    .expect_err("Http::request with custom tls must fail when tls feature is disabled");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
});

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "tls"))]
http_test!(plain_http_still_succeeds_without_tls_feature, {
  let server = spawn_http_server(|_req| async { crate::common::status_resp(200, b"plain-ok".to_vec()) }).await;
  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let resp = http.get(server.url_for("/hello")).send().await.expect("plain HTTP must succeed without tls");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "plain-ok");
});

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "compression"))]
http_test!(compressed_response_returns_decode_error_when_compression_disabled, {
  for encoding in ["gzip", "deflate", "br"] {
    let server = crate::common::spawn_http_sync(move |_req| (200, vec![("Content-Encoding".into(), encoding.into())], b"fake-compressed-bytes".to_vec())).await;
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let err = http.get(server.url_for("/compressed")).send().await.expect_err("compressed response must fail with decode_error");
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError), "expected DecodeError for Content-Encoding: {encoding}");
    assert!(err.message().contains("compression"));
  }
  // Repeated Content-Encoding headers report the joined value when compression is disabled.
  let multi_server = spawn_http_server(|_req| async { (200, vec![("Content-Encoding".into(), "gzip".into()), ("Content-Encoding".into(), "br".into())], b"fake-stacked-bytes".to_vec()) }).await;
  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let err = http.get(multi_server.url_for("/stacked")).send().await.expect_err("repeated Content-Encoding must fail when compression is disabled");
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
  assert!(err.message().contains("gzip, br"), "expected joined header value in error message, got: {}", err.message());
});

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
#[cfg(not(feature = "compression"))]
http_test!(identity_and_uncompressed_and_opt_out_pass_through_without_compression_feature, {
  let server = crate::common::spawn_http_sync(|req| match req.path.as_str() {
    "/identity" => (200, vec![("Content-Encoding".into(), "identity".into())], b"plain-identity".to_vec()),
    "/raw" => (200, vec![("Content-Encoding".into(), "gzip".into())], b"raw-gzip-payload".to_vec()),
    _ => crate::common::status_resp(404, Vec::new()),
  })
  .await;
  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let resp = http.get(server.url_for("/identity")).send().await.unwrap();
  assert_eq!(resp.text().await.unwrap(), "plain-identity");
  let resp2 = http.get(server.url_for("/raw")).auto_decompress(false).send().await.unwrap();
  assert_eq!(resp2.bytes().await.unwrap().as_ref(), b"raw-gzip-payload");
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(file_and_non_http_schemes_are_rejected_as_unsupported, {
  let (_ctx, http) = http_client(HttpConfig::default());
  for (url, scheme) in [("file:///etc/hosts", "file"), ("FILE:///etc/hosts", "file"), ("ftp://example.com/resource.txt", "ftp")] {
    let err = http.get(url).send().await.expect_err(&format!("{url} must be rejected as unsupported"));
    assert_err_code(&err, HttpErrorCode::ConfigError);
    assert!(err.message().contains("unsupported URL scheme"), "expected unsupported scheme error for {url}, got: {}", err.message());
    assert!(err.message().contains(scheme), "expected scheme '{scheme}' in error message, got: {}", err.message());
    let ssrf_err = http.get(url).block_private_ips(true).send().await.expect_err(&format!("{url} with block_private_ips must fail closed with SSRF"));
    assert_ssrf_blocked(&ssrf_err);
  }
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let direct_err = transport.fetch(Url::parse("file:///etc/hosts").unwrap(), FetchInit::default()).await.expect_err("direct transport fetch for file:// must be rejected");
  assert_err_code(&direct_err, HttpErrorCode::ConfigError);
  assert!(direct_err.message().contains("unsupported URL scheme"), "expected unsupported scheme error, got: {}", direct_err.message());
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(basic_get_post_put_patch_delete_head_and_auto_json, {
  let server = spawn_http_sync(|req| {
    let payload = serde_json::json!({
        "method": req.method,
        "path": req.path,
        "contentType": req.header("content-type"),
        "customHeader": req.header("x-test"),
        "body": String::from_utf8_lossy(&req.body),
    });
    if req.method == "HEAD" {
      return (200, vec![("Content-Type".into(), "application/json".into()), ("X-Head-Marker".into(), "present".into())], Vec::new());
    }
    if req.path == "/text" {
      return (200, vec![("Content-Type".into(), "text/plain; charset=utf-8".into())], b"hello world".to_vec());
    }
    if req.path == "/vnd-json" {
      return (200, vec![("Content-Type".into(), "application/vnd.api+json".into())], br#"{"ok":true}"#.to_vec());
    }
    (200, vec![("Content-Type".into(), "application/json; charset=utf-8".into())], serde_json::to_vec(&payload).unwrap())
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  // GET text
  let text = http.get("/text").send().await.unwrap().text().await.unwrap();
  assert_eq!(text, "hello world");
  // GET JSON with charset
  let json: serde_json::Value = http.get("/echo").header("X-Test", "abc").send().await.unwrap().json().await.unwrap();
  assert_eq!(json["method"], "GET");
  assert_eq!(json["path"], "/echo");
  assert_eq!(json["customHeader"], "abc");
  // GET +json suffix
  let vnd: serde_json::Value = http.get("/vnd-json").send().await.unwrap().json().await.unwrap();
  assert_eq!(vnd["ok"], true);
  // POST JSON
  let posted: serde_json::Value = http.post("/items").json(&serde_json::json!({"a": 1})).send().await.unwrap().json().await.unwrap();
  assert_eq!(posted["method"], "POST");
  assert_eq!(posted["contentType"], "application/json");
  assert_eq!(posted["body"], r#"{"a":1}"#);
  // POST form-urlencoded
  let form: serde_json::Value = http
    .post("/form")
    .body(RequestBody::Bytes { data: Bytes::from_static(b"foo=bar+baz&n=42"), content_type: Some("application/x-www-form-urlencoded".into()) })
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(form["contentType"], "application/x-www-form-urlencoded");
  assert_eq!(form["body"], "foo=bar+baz&n=42");
  // PUT / PATCH / DELETE
  let put: serde_json::Value = http.put("/r").body(RequestBody::text("up")).send().await.unwrap().json().await.unwrap();
  assert_eq!(put["method"], "PUT");
  assert_eq!(put["body"], "up");
  let patch: serde_json::Value = http.patch("/r").body(RequestBody::bytes(b"bin".as_slice())).send().await.unwrap().json().await.unwrap();
  assert_eq!(patch["method"], "PATCH");
  assert_eq!(patch["body"], "bin");
  let del: serde_json::Value = http.delete("/r").send().await.unwrap().json().await.unwrap();
  assert_eq!(del["method"], "DELETE");
  // HEAD returns headers
  let head_headers = http.head("/h").send().await.unwrap().headers;
  assert_eq!(head_headers.get("x-head-marker"), Some("present"));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(config_merging_headers_omission_extend_and_intercept, {
  // Case-insensitive header merging with nullable removal
  let base_headers = HeaderPatch::new().set("Authorization", "Bearer a").set("X-Keep", "1");
  let override_headers = HeaderPatch::new().omit("authorization").set("x-keep", "2").set("X-New", "3");
  let mut merged = HttpHeaders::new();
  base_headers.apply_to(&mut merged);
  override_headers.apply_to(&mut merged);
  assert_eq!(merged.get("authorization"), None);
  assert_eq!(merged.get("x-keep"), Some("2"));
  assert_eq!(merged.get("x-new"), Some("3"));
  // URL resolution with base_url and params
  let params = vec![("b".to_string(), "2".to_string()), ("c".to_string(), "hello world".to_string())];
  let resolved = resolve_url("/api/v1/items?a=1", Some("https://example.com/root/"), &params).unwrap();
  assert_eq!(resolved.as_str(), "https://example.com/api/v1/items?a=1&b=2&c=hello+world");
  // Absolute URL overrides base_url
  let abs = resolve_url("https://other.test/path", Some("https://example.com/root/"), &[]).unwrap();
  assert_eq!(abs.as_str(), "https://other.test/path");
  // Service extend + intercept merging
  let (_ctx, http) = http_client(HttpConfig { base_url: Some("https://base.example".into()), timeout: Some(5000), headers: base_headers.clone(), ..HttpConfig::default() });
  let child = http.extend(HttpConfig { timeout: Some(2500), headers: override_headers.clone(), ..HttpConfig::default() });
  let effective = child.resolve_config(None);
  assert_eq!(effective.base_url.as_deref(), Some("https://base.example"));
  assert_eq!(effective.timeout, Some(2500));
  let intercepted = http.merge_intercept(&[HttpConfig { timeout: Some(1500), ..HttpConfig::default() }, HttpConfig { base_url: Some("https://override.example".into()), ..HttpConfig::default() }]);
  assert_eq!(intercepted.base_url.as_deref(), Some("https://override.example"));
  assert_eq!(intercepted.timeout, Some(1500));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(status_error_validate_status_and_sanitize_url, {
  let server = spawn_http_sync(|req| {
    if req.path == "/404" {
      return (404, vec![("Content-Type".into(), "text/plain".into())], b"not found".to_vec());
    }
    status_resp(500, b"boom".to_vec())
  })
  .await;
  let (_ctx, http) = http_default();
  // Non-2xx error_for_status returns HttpError::StatusError with sanitized URL (credentials stripped)
  let url_with_creds = server.url().replace("http://", "http://alice:supersecret@") + "/500";
  let err = expect_err_code(http.get(&url_with_creds).send().await.unwrap().error_for_status(), HttpErrorCode::StatusError);
  assert_eq!(err.status(), Some(500));
  let meta = err.meta();
  let meta_url = meta.url.as_deref().unwrap_or("");
  assert!(!meta_url.contains("alice"));
  assert!(!meta_url.contains("supersecret"));
  assert!(!err.to_string().contains("supersecret"));
  let resp = http.get(server.url_for("/404")).send().await.unwrap();
  assert_eq!(resp.status, 404);
  assert_eq!(resp.text().await.unwrap(), "not found");
  // sanitize_url standalone
  assert_eq!(sanitize_url("https://user:pass@example.com:8443/a?b=1"), "https://example.com:8443/a?b=1");
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(timeout_and_abort_signal, {
  let mid_flight_received = Arc::new(Notify::new());
  let mid_flight_srv = Arc::clone(&mid_flight_received);
  let server = spawn_http_server(move |req| {
    let mid_flight_srv = Arc::clone(&mid_flight_srv);
    async move {
      if req.path == "/abort-mid-flight" {
        mid_flight_srv.notify_one();
      }
      std::future::pending().await
    }
  })
  .await;
  let (_ctx, http) = http_default();
  // Timeout
  let url_with_creds = server.url().replace("http://", "http://u:p@") + "/slow";
  let err = expect_err_code(http.get(&url_with_creds).timeout(100).send().await, HttpErrorCode::Timeout);
  assert!(!err.meta().url.as_deref().unwrap_or("").contains("u:p"));
  // Pre-aborted signal
  let controller = AbortController::new();
  controller.abort_with_reason("cancelled early");
  expect_err_code(http.get(server.url_for("/slow")).signal(controller.signal()).send().await, HttpErrorCode::Aborted);
  // Mid-flight abort
  let controller2 = AbortController::new();
  let signal2 = controller2.signal();
  let mid_flight_url = server.url_for("/abort-mid-flight");
  let aborter = tokio::spawn(async move {
    timed(mid_flight_received.notified(), "server did not receive /abort-mid-flight").await;
    controller2.abort_with_reason("mid-flight");
  });
  let err2 = http.get(&mid_flight_url).signal(signal2).send().await.unwrap_err();
  aborter.await.unwrap();
  assert_err_code(&err2, HttpErrorCode::Aborted);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(redirect_follow_manual_and_error, {
  let server = spawn_http_sync(|req| {
    if req.path == "/start" {
      return (302, vec![("Location".into(), "/dest".into())], Vec::new());
    }
    ok_text(b"arrived".to_vec())
  })
  .await;
  let (_ctx, http) = http_default();
  let start_url = server.url_for("/start");
  // Follow (default)
  assert_eq!(get_text(&http, &start_url).await, "arrived");
  // Manual
  let manual_cfg = RequestConfig { redirect: RedirectMode::Manual, ..Default::default() };
  let resp = http.request(&start_url, manual_cfg).await.unwrap();
  assert_eq!(resp.status, 302);
  assert_eq!(resp.headers.get("location"), Some("/dest"));
  // Error
  expect_err_code(http.get(&start_url).redirect(RedirectMode::Error).send().await, HttpErrorCode::RedirectError);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(retry_policy_backoff_retry_after_and_live_retries, {
  // Unit checks on retry helpers
  let policy = resolve_retry_policy(&RetryConfig {
    max_retries: Some(3),
    delay: Some(100),
    backoff_factor: Some(2.0),
    max_delay: Some(500),
    jitter: Some(false),
    status_codes: None,
    methods: None,
    ..RetryConfig::default()
  });
  assert_eq!(policy.max_retries, 3);
  assert_eq!(compute_backoff_delay(&policy, 0), Duration::from_millis(100));
  assert_eq!(compute_backoff_delay(&policy, 1), Duration::from_millis(200));
  assert_eq!(compute_backoff_delay(&policy, 2), Duration::from_millis(400));
  assert_eq!(compute_backoff_delay(&policy, 3), Duration::from_millis(500));
  // parse_retry_after delta-seconds
  assert_eq!(parse_retry_after("12"), Some(Duration::from_secs(12)));
  assert_eq!(parse_retry_after("0"), Some(Duration::from_secs(0)));
  assert_eq!(parse_retry_after("-5"), None);
  // Live server: fails twice with 503 + Retry-After: 0, succeeds on 3rd attempt
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);
  let server = spawn_http_sync(move |req| {
    let attempts_srv = Arc::clone(&attempts_srv);
    let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
    if req.path == "/flaky" && n < 3 {
      return (503, vec![("Retry-After".into(), "0".into())], format!("fail {n}").into_bytes());
    }
    if req.path == "/post-fail" {
      return status_resp(503, b"unavailable".to_vec());
    }
    ok_text(format!("ok:{}:{n}", req.method).into_bytes())
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig {
    retry: Some(RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None, ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  // GET retries and succeeds on 3rd try
  assert_eq!(get_text(&http, &server.url_for("/flaky")).await, "ok:GET:3");
  assert_eq!(attempts.load(Ordering::SeqCst), 3);
  // POST does not retry by default
  attempts.store(0, Ordering::SeqCst);
  let post_resp = http.post(server.url_for("/post-fail")).body(RequestBody::text("x")).send().await.unwrap();
  assert_eq!(post_resp.status, 503);
  assert_eq!(attempts.load(Ordering::SeqCst), 1);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(retry_after_http_date_parsing_and_live_max_delay_clamping, {
  use cordis_http::parse_retry_after_at;
  use std::time::{SystemTime, UNIX_EPOCH};

  // Sun, 06 Nov 1994 08:49:37 GMT == 784111777 seconds since UNIX_EPOCH.
  let target_epoch = 784_111_777u64;
  let now_before = UNIX_EPOCH + Duration::from_secs(target_epoch - 45);
  let now_equal = UNIX_EPOCH + Duration::from_secs(target_epoch);
  let now_after = UNIX_EPOCH + Duration::from_secs(target_epoch + 120);

  // IMF-fixdate, RFC 850, and asctime formats.
  assert_eq!(parse_retry_after_at("Sun, 06 Nov 1994 08:49:37 GMT", now_before), Some(Duration::from_secs(45)));
  assert_eq!(parse_retry_after_at("  Sun, 06 Nov 1994 08:49:37 GMT  ", now_before), Some(Duration::from_secs(45)));
  assert_eq!(parse_retry_after_at("Sunday, 06-Nov-94 08:49:37 GMT", now_before), Some(Duration::from_secs(45)));
  assert_eq!(parse_retry_after_at("Sun Nov  6 08:49:37 1994", now_before), Some(Duration::from_secs(45)));

  // Equal and past dates return Some(Duration::ZERO).
  assert_eq!(parse_retry_after_at("Sun, 06 Nov 1994 08:49:37 GMT", now_equal), Some(Duration::ZERO));
  assert_eq!(parse_retry_after_at("Sun, 06 Nov 1994 08:49:37 GMT", now_after), Some(Duration::ZERO));

  // Integer seconds fast path and invalid values.
  assert_eq!(parse_retry_after_at("  30 ", now_before), Some(Duration::from_secs(30)));
  assert_eq!(parse_retry_after_at("0", now_before), Some(Duration::ZERO));
  assert_eq!(parse_retry_after_at("-1", now_before), None);
  assert_eq!(parse_retry_after_at("", now_before), None);
  assert_eq!(parse_retry_after_at("   ", now_before), None);
  assert_eq!(parse_retry_after_at("not-a-valid-date", now_before), None);
  assert_eq!(parse_retry_after_at("99999999999999999999999999999", now_before), None);

  // parse_retry_after returns Some(Duration::ZERO) for past HTTP-date and Some(>0) for far-future HTTP-date.
  assert_eq!(parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT"), Some(Duration::ZERO));
  let future_d = parse_retry_after("Wed, 21 Oct 2099 07:28:00 GMT").expect("future HTTP-date must parse");
  assert!(future_d > Duration::from_secs(60));
  let _ = SystemTime::now();

  // Live HTTP retry test: server returns 503 with far-future HTTP-date Retry-After; client clamps to max_delay (10ms) and succeeds on 2nd attempt.
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);
  let server = spawn_http_sync(move |_req| {
    let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
    if n == 1 {
      return (503, vec![("Retry-After".into(), "Wed, 21 Oct 2099 07:28:00 GMT".into())], b"try later".to_vec());
    }
    ok_text(format!("recovered:{n}").into_bytes())
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig {
    retry: Some(RetryConfig { max_retries: Some(2), delay: Some(5), backoff_factor: Some(1.0), max_delay: Some(10), jitter: Some(false), status_codes: None, methods: None, ..RetryConfig::default() }),
    ..HttpConfig::default()
  });
  let body = timed(get_text(&http, &server.url_for("/http-date-retry")), "HTTP-date Retry-After must be clamped to max_delay").await;
  assert_eq!(body, "recovered:2");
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
http_test!(multi_value_headers_patch_merge_postcard_and_transport, {
  // 1. HeaderPatch::append / set / omit & HttpHeaders multi-value operations + postcard round-trip
  let patch1 = HeaderPatch::new().set("X-Trace", "first").append("Cookie", "a=1").append("Cookie", "b=2").append("Accept", "text/html").append("Accept", "application/json");
  let patch2 = HeaderPatch::new().append("cookie", "c=3").set("x-trace", "replaced").omit("x-removed");
  let encoded_patch = to_postcard_bytes(&patch1).expect("encode HeaderPatch");
  let decoded_patch: HeaderPatch = from_postcard_bytes(&encoded_patch).expect("decode HeaderPatch");
  assert_eq!(decoded_patch, patch1);
  let mut merged = HttpHeaders::new();
  patch1.apply_to(&mut merged);
  patch2.apply_to(&mut merged);
  assert_eq!(merged.get("x-trace"), Some("replaced"));
  assert_eq!(merged.get("cookie"), Some("a=1"));
  assert_eq!(merged.get_all("cookie"), &["a=1", "b=2", "c=3"]);
  assert_eq!(merged.get_all("accept"), &["text/html", "application/json"]);
  assert_eq!(merged.get_all("missing"), &[] as &[String]);
  let encoded_headers = to_postcard_bytes(&merged).expect("encode HttpHeaders");
  let decoded_headers: HttpHeaders = from_postcard_bytes(&encoded_headers).expect("decode HttpHeaders");
  assert_eq!(decoded_headers, merged);
  // Round-trip through HeaderPatch preserves all multi-value entries
  let mut rt_patch = HeaderPatch::new();
  for (k, v) in merged.iter() {
    rt_patch = rt_patch.append(k, v);
  }
  let mut roundtrip = HttpHeaders::new();
  rt_patch.apply_to(&mut roundtrip);
  assert_eq!(roundtrip.get_all("cookie"), &["a=1", "b=2", "c=3"]);
  assert_eq!(roundtrip.get_all("accept"), &["text/html", "application/json"]);
  // 2. End-to-end transport test: repeated request headers & repeated Set-Cookie response headers
  let server = RouteServer::new()
    .fallback(|r| {
      let body: String = r.headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
      let cl = body.len().to_string();
      let wire = http_raw_response(200, &[("Set-Cookie", "s1=alpha; Path=/"), ("Set-Cookie", "s2=beta; HttpOnly"), ("Content-Length", &cl), ("Connection", "close")], body.as_bytes());
      RouteAction::raw(wire, false)
    })
    .spawn()
    .await;
  let (ctx, http) = http_default();
  let cfg = req().append_header("cookie", "k1=v1").append_header("cookie", "k2=v2").append_header("x-multi", "one").append_header("x-multi", "two");
  let resp = http.request(&server.url_for("/multi"), cfg).await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get_all("set-cookie"), &["s1=alpha; Path=/", "s2=beta; HttpOnly"]);
  assert_eq!(resp.headers.get("set-cookie"), Some("s1=alpha; Path=/"));
  let echoed = resp.text().await.unwrap();
  let lower_echoed = echoed.to_ascii_lowercase();
  assert!(lower_echoed.contains("k1=v1") && lower_echoed.contains("k2=v2"), "expected both cookie values in request: {echoed}");
  assert!(lower_echoed.contains("x-multi: one") && lower_echoed.contains("x-multi: two"), "expected both x-multi headers in request: {echoed}");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(direct_fetch_rejects_invalid_headers_with_config_error, {
  let (ctx, http) = http_default();
  // Direct fetch: invalid header name
  expect_err_code(http.request("http://127.0.0.1:1/test", req().header("X-Bad Name", "ok")).await, HttpErrorCode::ConfigError);
  // Direct fetch: invalid header value (CRLF injection)
  expect_err_code(http.request("http://127.0.0.1:1/test", req().header("X-Test", "ok\r\nX-Injected: 1")).await, HttpErrorCode::ConfigError);
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(direct_fetch_honors_keep_alive_false_with_connection_close, {
  let server = RouteServer::new()
    .fallback(|r| {
      let body: String = r.headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
      RouteAction::ok_typed("text/plain", body.as_bytes(), false)
    })
    .spawn()
    .await;
  let (ctx, http) = http_client(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });
  let echoed1 = http.get(server.url_for("/close-default")).send().await.unwrap().text().await.unwrap();
  assert!(echoed1.to_ascii_lowercase().contains("connection: close"), "expected Connection: close when keep_alive=Some(false), got:\n{echoed1}");
  // Explicit Connection: keep-alive header is not overridden with Connection: close.
  let echoed2 = http.get(server.url_for("/explicit-conn")).header("Connection", "keep-alive").send().await.unwrap().text().await.unwrap();
  assert!(!echoed2.to_ascii_lowercase().contains("connection: close"), "expected explicit Connection header not to be overridden with close, got:\n{echoed2}");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(head_validates_status_by_default_and_respects_custom_validator, {
  let server = spawn_http_sync(|req| {
    assert_eq!(req.method, "HEAD");
    match req.path.as_str() {
      "/ok" => (200, vec![("X-Head-Status".into(), "ok".into())], Vec::new()),
      "/missing" => (404, vec![("X-Head-Status".into(), "missing".into())], Vec::new()),
      "/boom" => (500, vec![("X-Head-Status".into(), "boom".into())], Vec::new()),
      _ => status_resp(204, Vec::new()),
    }
  })
  .await;
  let (_ctx, http) = http_with_base(server.url());
  // 2xx succeeds and returns headers.
  let ok_resp = http.head("/ok").send().await.unwrap().error_for_status().unwrap();
  assert_eq!(ok_resp.headers.get("x-head-status"), Some("ok"));
  // 4xx/5xx error_for_status fails with StatusError.
  let err_404 = expect_err_code(http.head("/missing").send().await.unwrap().error_for_status(), HttpErrorCode::StatusError);
  assert_eq!(err_404.status(), Some(404));
  let err_500 = expect_err_code(http.head("/boom").send().await.unwrap().error_for_status(), HttpErrorCode::StatusError);
  assert_eq!(err_500.status(), Some(500));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(cross_origin_redirect_strips_caller_host_on_direct_and_cascade_paths, {
  for with_cascade in [false, true] {
    let (target_server, mut target_rx) =
      spawn_host_capture_server(|head| format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len())).await;
    let target_port = target_server.port();
    let target_host = format!("127.0.0.1:{target_port}");
    let (origin_server, mut origin_rx) =
      spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
    let (ctx, http) = http_default();
    let cascade_hits = Arc::new(AtomicUsize::new(0));
    let _hook = with_cascade.then(|| {
      let hits = Arc::clone(&cascade_hits);
      ctx
        .on_cascade_async::<HttpFetchEvent, _>(
          move |_payload, next| {
            let hits = Arc::clone(&hits);
            Box::pin(async move {
              hits.fetch_add(1, Ordering::SeqCst);
              next().await
            })
          },
          cordis_core::EventOptions::default(),
        )
        .unwrap()
    });
    let resp = http.request(&origin_server.url_for("/start"), req().header("HoSt", "spoofed.direct.test")).await.unwrap();
    assert_eq!(resp.status, 200);
    let _ = resp.text().await.unwrap();
    assert_eq!(cascade_hits.load(Ordering::SeqCst), usize::from(with_cascade));
    assert_eq!(timed(origin_rx.recv(), "origin server must record Host header").await.unwrap().as_deref(), Some("spoofed.direct.test"));
    assert_eq!(timed(target_rx.recv(), "target server must record Host header").await.unwrap().as_deref(), Some(target_host.as_str()));
    ctx.fiber().dispose().await.unwrap();
  }
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(multi_hop_cross_origin_redirect_chain_does_not_reintroduce_original_host, {
  let (hop3_server, mut hop3_rx) = spawn_host_capture_server(|_| "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()).await;
  let hop3_port = hop3_server.port();
  let (hop2_server, mut hop2_rx) =
    spawn_host_capture_server(move |_| format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{hop3_port}/hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
  let hop2_port = hop2_server.port();
  let (hop1_server, mut hop1_rx) =
    spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop2_port}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
  let (ctx, http) = http_default();
  let resp = http.request(&hop1_server.url_for("/hop1"), req().header("hOsT", "initial.multihop.test")).await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "ok");
  assert_eq!(timed(hop1_rx.recv(), "hop1 server must record Host header").await.unwrap().as_deref(), Some("initial.multihop.test"));
  assert_eq!(timed(hop2_rx.recv(), "hop2 server must record Host header").await.unwrap().as_deref(), Some(format!("127.0.0.1:{hop2_port}").as_str()));
  assert_eq!(timed(hop3_rx.recv(), "hop3 server must record Host header").await.unwrap().as_deref(), Some(format!("127.0.0.1:{hop3_port}").as_str()));
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(same_origin_redirect_and_manual_mode_preserve_caller_host, {
  let (server, mut host_rx) = spawn_host_capture_server(|head| {
    if head.starts_with("GET /start ") {
      "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    } else if head.starts_with("GET /dest ") {
      "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
    } else {
      "HTTP/1.1 302 Found\r\nLocation: http://other.example.test/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    }
    .into()
  })
  .await;
  let (ctx, http) = http_default();
  let resp = http.request(&server.url_for("/start"), req().header("Host", "vhost.same-origin.test")).await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.unwrap(), "done");
  let manual_resp = http.request(&server.url_for("/manual"), req().header("Host", "vhost.manual.test").redirect(RedirectMode::Manual)).await.unwrap();
  assert_eq!(manual_resp.status, 302);
  manual_resp.cancel();
  assert_eq!(timed(host_rx.recv(), "server must record first Host header").await.unwrap().as_deref(), Some("vhost.same-origin.test"));
  assert_eq!(timed(host_rx.recv(), "server must record redirected Host header").await.unwrap().as_deref(), Some("vhost.same-origin.test"));
  assert_eq!(timed(host_rx.recv(), "server must record manual Host header").await.unwrap().as_deref(), Some("vhost.manual.test"));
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
  fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
  where
    S: serde::Serializer,
  {
    Err(serde::ser::Error::custom("intentional serialize failure"))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(fluent_chaining_verbs_headers_auth_query_and_json_roundtrip, {
  let server = spawn_http_sync(|req| {
    if req.method == "HEAD" {
      return (200, vec![("X-Head-Ok".into(), "yes".into())], Vec::new());
    }
    let reply = EchoResponse {
      auth: req.header("authorization").map(str::to_owned),
      omitted_present: req.headers.contains_key("x-default-drop"),
      multi: req.headers_all("x-multi").to_vec(),
      content_type: req.header("content-type").map(str::to_owned),
      method: req.method,
      path: req.path,
      body: String::from_utf8_lossy(&req.body).into_owned(),
    };
    ok_json(&reply)
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), headers: HeaderPatch::new().set("X-Default-Drop", "should-omit"), ..HttpConfig::default() });
  // POST with bearer_auth, headers, append_header, omit_header, param, params, query, and serde_json JSON
  let payload = ItemPayload { name: "widget".into(), count: 7 };
  let filter = QueryFilter { page: 2, tag: "rust".into() };
  let echoed: EchoResponse = http
    .post("/items")
    .bearer_auth("tok_live_123")
    .omit_header("x-default-drop")
    .header("X-Single", "one")
    .append_header("X-Multi", "a")
    .append_header("X-Multi", "b")
    .param("k", "v")
    .params([("p1", "1"), ("p2", "2")])
    .query(&filter)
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
  // basic_auth with & without password, plus headers(HeaderPatch)
  for (path, user, pass, expected_auth) in [("/auth", "alice", Some("s3cr3t"), "Basic YWxpY2U6czNjcjN0"), ("/auth-nopw", "bob", None, "Basic Ym9iOg==")] {
    let mut req = http.get(path).basic_auth(user, pass);
    if pass.is_some() {
      req = req.headers(HeaderPatch::new().set("X-Custom", "patch"));
    }
    let resp: EchoResponse = req.send().await.unwrap().json().await.unwrap();
    assert_eq!((resp.method.as_str(), resp.auth.as_deref()), ("GET", Some(expected_auth)));
  }
  // PUT, PATCH, DELETE, custom OPTIONS, and HEAD
  let verb_cases = [
    (http.put("/res").body("put-data"), "PUT", "put-data"),
    (http.patch("/res").body(Bytes::from_static(b"patch-bytes")), "PATCH", "patch-bytes"),
    (http.delete("/res"), "DELETE", ""),
    (http.request_builder("OPTIONS", "/res"), "OPTIONS", ""),
  ];
  for (req, expected_method, expected_body) in verb_cases {
    let resp: EchoResponse = req.send().await.unwrap().json().await.unwrap();
    assert_eq!((resp.method.as_str(), resp.body.as_str()), (expected_method, expected_body));
  }
  let head_resp = http.head("/res").send().await.unwrap();
  assert_eq!((head_resp.status, head_resp.headers.get("x-head-ok")), (200, Some("yes")));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(postcard_request_and_response_roundtrip_and_decode_errors, {
  let server = spawn_http_sync(|req| {
    if req.path == "/rpc" {
      assert_eq!(req.header("content-type").unwrap_or_default(), "application/x-postcard");
      let decoded: ItemPayload = cordis_integrity::codec::decode_postcard(&req.body).unwrap();
      let reply = ItemPayload { name: format!("ack:{}", decoded.name), count: decoded.count + 1 };
      let encoded = cordis_integrity::codec::encode_postcard(&reply).unwrap();
      return (200, vec![("Content-Type".into(), "application/x-postcard".into())], encoded);
    }
    if req.path == "/trailing" {
      let mut encoded = cordis_integrity::codec::encode_postcard(&ItemPayload { name: "ok".into(), count: 1 }).unwrap();
      encoded.push(0xFF);
      return (200, vec![("Content-Type".into(), "application/x-postcard".into())], encoded);
    }
    (200, vec![("Content-Type".into(), "application/x-postcard".into())], vec![0xFF, 0xFF])
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // Direct RequestBody::postcard sets application/x-postcard
  let req_payload = ItemPayload { name: "sensor".into(), count: 41 };
  let rb = RequestBody::postcard(&req_payload).unwrap();
  assert_eq!(rb.default_content_type(), Some("application/x-postcard"));
  // End-to-end binary postcard round-trip via RequestBuilder::postcard + HttpResponse::postcard
  let reply: ItemPayload = http.post("/rpc").postcard(&req_payload).send().await.unwrap().error_for_status().unwrap().postcard().await.unwrap();
  assert_eq!(reply, ItemPayload { name: "ack:sensor".into(), count: 42 });
  // Trailing unconsumed bytes are rejected with DecodeError
  expect_err_code(http.get("/trailing").send().await.unwrap().postcard::<ItemPayload>().await, HttpErrorCode::DecodeError);
  // Corrupt postcard bytes are rejected with DecodeError
  expect_err_code(http.get("/corrupt").send().await.unwrap().postcard::<ItemPayload>().await, HttpErrorCode::DecodeError);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(forms_form_pairs_multipart_and_response_extraction, {
  let server = spawn_http_sync(|req| {
    if req.path == "/err" {
      return (404, vec![("Content-Type".into(), "text/plain".into())], b"not here".to_vec());
    }
    let ct = req.header("content-type").unwrap_or_default();
    let text = format!("{}|{ct}|{}", req.method, String::from_utf8_lossy(&req.body));
    ok_text(text.into_bytes())
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // .form(&struct)
  let form_out = http.post("/form").form(&QueryFilter { page: 3, tag: "hello world".into() }).send().await.unwrap().text().await.unwrap();
  assert_eq!(form_out, "POST|application/x-www-form-urlencoded|page=3&tag=hello+world");
  // .form_pairs(...)
  let pairs_out = http.post("/pairs").form_pairs([("a", "1"), ("b", "two words")]).send().await.unwrap().text().await.unwrap();
  assert_eq!(pairs_out, "POST|application/x-www-form-urlencoded|a=1&b=two+words");
  // error_for_status() on 404
  let status_err = expect_err_code(http.get("/err").send().await.unwrap().error_for_status(), HttpErrorCode::StatusError);
  assert_eq!(status_err.status(), Some(404));
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(deferred_builder_errors_surface_without_sending_network_request, {
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |_| {
    let hits = Arc::clone(&hits_srv);
    hits.fetch_add(1, Ordering::SeqCst);
    status_resp(200, b"ok".to_vec())
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // 1. bearer_auth error
  expect_err_code(http.get("/never").bearer_auth("bad\r\ntoken").send().await, HttpErrorCode::ConfigError);
  // 2. basic_auth error
  expect_err_code(http.get("/never").basic_auth("user:colon", Some("pw")).send().await, HttpErrorCode::ConfigError);
  // 3. query error
  expect_err_code(http.get("/never").query(&"bare-string").send().await, HttpErrorCode::ConfigError);
  // 4. json error
  #[cfg(feature = "json")]
  expect_err_code(http.post("/never").json(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  // 5. postcard error
  expect_err_code(http.post("/never").postcard(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  // 6. form error
  expect_err_code(http.post("/never").form(&"bare-string").send().await, HttpErrorCode::ConfigError);
  // 7. First error wins when multiple fallible builder steps fail
  #[cfg(feature = "json")]
  let first_err = expect_err_code(http.post("/never").bearer_auth("bad\r\ntoken").json(&FailingSerialize).postcard(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  #[cfg(not(feature = "json"))]
  let first_err = expect_err_code(http.post("/never").bearer_auth("bad\r\ntoken").postcard(&FailingSerialize).send().await, HttpErrorCode::ConfigError);
  assert!(first_err.to_string().to_ascii_lowercase().contains("bearer"), "expected first error (bearer_auth) to win, got: {first_err}");
  // Zero network requests should have reached the server
  assert_eq!(hits.load(Ordering::SeqCst), 0);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(builder_options_cookies_redirects_limits_retry_abort_and_ssrf, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);
  let server = spawn_http_sync(move |req| {
    let attempts = Arc::clone(&attempts_srv);
    match req.path.as_str() {
      "/set-cookie" => (200, vec![("Set-Cookie".into(), "sid=abc; Path=/".into()), ("Content-Type".into(), "text/plain".into())], b"cookie-set".to_vec()),
      "/check-cookie" => {
        let cookie = req.header("cookie").unwrap_or_default().to_owned();
        ok_text(cookie.into_bytes())
      }
      "/redir" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
      "/final" => ok_text(b"final-ok".to_vec()),
      "/flaky" => {
        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 { (503, vec![("Retry-After".into(), "0".into())], b"retry".to_vec()) } else { ok_text(format!("ok:{n}").into_bytes()) }
      }
      "/big" => ok_text(vec![b'x'; 256]),
      _ => status_resp(200, b"ok".to_vec()),
    }
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // timeouts + decompression limits + pinned_addrs + block_private_ips + allow_loopback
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
  // redirect + max_redirects
  let redir_manual = http.get("/redir").redirect(RedirectMode::Manual).send().await.unwrap();
  assert_eq!(redir_manual.status, 302);
  expect_err_code(http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await, HttpErrorCode::RedirectError);
  // max_body_bytes
  expect_err_code(http.get("/big").max_body_bytes(32).send().await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  // retry
  let retry_text = http
    .get("/flaky")
    .retry(RetryConfig { max_retries: Some(2), delay: Some(5), backoff_factor: Some(1.0), max_delay: Some(20), jitter: Some(false), status_codes: None, methods: None, ..RetryConfig::default() })
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert_eq!(retry_text, "ok:2");
  // signal (pre-aborted)
  let ctrl = AbortController::new();
  ctrl.abort_with_reason("builder-abort");
  expect_err_code(http.get("/final").signal(ctrl.signal()).timeout(Duration::from_secs(2).as_millis() as u64).send().await, HttpErrorCode::Aborted);
});

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(try_clone_replayable_executes_independently_and_rejects_streams, {
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |req| {
    let hits = Arc::clone(&hits_srv);
    hits.fetch_add(1, Ordering::SeqCst);
    let reply = EchoResponse {
      auth: req.header("authorization").map(str::to_owned),
      omitted_present: req.headers.contains_key("x-clone-only"),
      multi: req.headers_all("x-shared").to_vec(),
      content_type: req.header("content-type").map(str::to_owned),
      method: req.method,
      path: req.path,
      body: String::from_utf8_lossy(&req.body).into_owned(),
    };
    ok_json(&reply)
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // Direct RequestConfig::try_clone: replayable succeeds, streaming returns None
  let replayable_cfg = req().method("POST").header("X-Test", "1").param("k", "v").body("hello");
  let cloned_cfg = replayable_cfg.try_clone().expect("replayable RequestConfig should clone");
  assert_eq!(cloned_cfg.method.as_deref(), Some("POST"));
  assert_eq!(cloned_cfg.params, vec![("k".into(), "v".into())]);
  assert!(cloned_cfg.body.is_replayable());
  let streaming_cfg = req().body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"chunk"))]), Some("application/octet-stream".into())));
  assert!(streaming_cfg.try_clone().is_none());
  // Replayable RequestBuilder::try_clone executes both original and mutated clone independently
  let payload = ItemPayload { name: "cloned-item".into(), count: 9 };
  let original = http.post("/items").bearer_auth("tok_clone").header("X-Shared", "base").param("a", "1").json(&payload);
  let cloned = original.try_clone().expect("replayable RequestBuilder should clone").header("X-Clone-Only", "yes").param("b", "2");
  let orig_resp: EchoResponse = original.send().await.unwrap().json().await.unwrap();
  let clone_resp: EchoResponse = cloned.send().await.unwrap().json().await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 2);
  assert_eq!(orig_resp.method, "POST");
  assert_eq!(orig_resp.path, "/items?a=1");
  assert_eq!(orig_resp.auth.as_deref(), Some("Bearer tok_clone"));
  assert!(!orig_resp.omitted_present);
  assert_eq!(orig_resp.multi, vec!["base".to_string()]);
  assert_eq!(serde_json::from_str::<ItemPayload>(&orig_resp.body).unwrap(), payload);
  assert_eq!(clone_resp.method, "POST");
  assert_eq!(clone_resp.path, "/items?a=1&b=2");
  assert_eq!(clone_resp.auth.as_deref(), Some("Bearer tok_clone"));
  assert!(clone_resp.omitted_present);
  assert_eq!(clone_resp.multi, vec!["base".to_string()]);
  assert_eq!(serde_json::from_str::<ItemPayload>(&clone_resp.body).unwrap(), payload);
  // Streaming RequestBuilder::try_clone returns None (direct stream and stream + build_err)
  let stream_builder = http.post("/stream").body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"part1"))]), Some("application/octet-stream".into())));
  assert!(stream_builder.try_clone().is_none());
  let stream_with_err = http.post("/stream").body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"part1"))]), None)).bearer_auth("bad\r\ntoken");
  assert!(stream_with_err.try_clone().is_none());
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(try_clone_preserves_deferred_build_err_for_replayable_builder, {
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let server = spawn_http_sync(move |_| {
    let hits = Arc::clone(&hits_srv);
    hits.fetch_add(1, Ordering::SeqCst);
    status_resp(200, b"ok".to_vec())
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  let original = http.post("/never").body("replayable").bearer_auth("invalid\r\ntoken");
  let cloned = original.try_clone().expect("replayable builder with deferred build_err should still clone");
  let err_orig = original.send().await.unwrap_err();
  let err_clone = cloned.send().await.unwrap_err();
  assert!(err_orig.is_config());
  assert!(err_clone.is_config());
  assert_eq!(err_orig.message(), err_clone.message());
  assert_eq!(hits.load(Ordering::SeqCst), 0);
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(live_http_error_predicates_match_server_failures, {
  let server = spawn_http_server(|req| async move {
    match req.path.as_str() {
      "/status" => (404, vec![("Content-Type".into(), "text/plain".into())], b"missing".to_vec()),
      "/redir" => (302, vec![("Location".into(), "/status".into())], Vec::new()),
      "/bad-json" => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
      "/slow" => std::future::pending().await,
      _ => status_resp(200, b"ok".to_vec()),
    }
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() });
  // StatusError
  let status_err = http.get("/status").send().await.unwrap().error_for_status().unwrap_err();
  assert!(status_err.is_status());
  assert!(!status_err.is_retryable());
  assert_eq!(status_err.status(), Some(404));
  // RedirectError
  let redir_err = http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await.unwrap_err();
  assert!(redir_err.is_redirect());
  assert!(!redir_err.is_retryable());
  // DecodeError
  #[cfg(feature = "json")]
  {
    let decode_err = http.get("/bad-json").send().await.unwrap().json::<ItemPayload>().await.unwrap_err();
    assert!(decode_err.is_decode());
    assert!(!decode_err.is_retryable());
  }
  // ConfigError
  let config_err = http.get("/status").bearer_auth("bad\r\ntoken").send().await.unwrap_err();
  assert!(config_err.is_config());
  assert!(!config_err.is_retryable());
  // Aborted
  let ctrl = AbortController::new();
  ctrl.abort_with_reason("live-abort");
  let abort_err = http.get("/status").signal(ctrl.signal()).send().await.unwrap_err();
  assert!(abort_err.is_aborted());
  assert!(!abort_err.is_retryable());
  // Timeout (retryable)
  let timeout_err = http.get("/slow").timeout(50).send().await.unwrap_err();
  assert!(timeout_err.is_timeout());
  assert!(timeout_err.is_retryable());
  // NetworkError (retryable): closed ephemeral port refuses connections
  let closed_port = closed_ephemeral_port().await;
  let net_err = http.get(format!("http://127.0.0.1:{closed_port}/unreachable")).send().await.unwrap_err();
  assert!(net_err.is_network());
  assert!(net_err.is_retryable());
});

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "tls")]
fn attach_tls_swap_hook(ctx: &Context, tls: HttpTlsConfig) -> cordis_core::Disposable {
  let replacement = Arc::new(tls);
  ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |payload, next| {
        let replacement = Arc::clone(&replacement);
        Box::pin(async move {
          if let Ok(mut guard) = payload.init.lock() {
            guard.tls = Some(replacement);
          }
          next().await
        })
      },
      EventOptions::prepend(),
    )
    .unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "tls")]
#[tokio::test]
async fn overridden_requests_inheriting_custom_tls_trigger_zero_tls_cache_hits() {
  let _tls_guard = tls_cache_write_guard().await;
  let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let url = format!("https://localhost:{}/delta-tls", server.port());
  let unique_tls = mtls_config_a().with_session_cache_capacity(811);
  let (ctx, http) = single_worker_http(HttpConfig { headers: HeaderPatch::new().set("x-base", "base-val"), tls: Some(unique_tls.clone()), ..HttpConfig::default() });
  let builds_before = validated_tls_cache_builds();
  for cfg in [req(), req().header("x-request-id", "req-1"), req().timeout(5_000), RequestConfig { config: HttpConfig::default().with_tls(unique_tls), ..req() }] {
    let resp = http.request(&url, cfg).await.expect("custom-TLS request must succeed");
    assert_eq!(resp.status, 200);
    assert!(resp.text().await.unwrap().contains("client=client-a"));
    assert_eq!(validated_tls_cache_builds(), builds_before, "request must not rebuild TLS config");
  }
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(feature = "tls")]
#[tokio::test]
async fn http_fetch_interceptor_replacing_init_tls_falls_back_to_cache_instead_of_stale_handle() {
  let _tls_guard = tls_cache_write_guard().await;
  let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let url = format!("https://localhost:{}/intercept-tls", server.port());
  let tls_a = mtls_config_a().with_session_cache_capacity(812);
  let tls_b = mtls_config_b().with_session_cache_capacity(813);
  let _ = cached_http_rustls_client_config(&tls_b).unwrap();
  let (ctx, http) = single_worker_http(HttpConfig::default().with_tls(tls_a));
  let before = http.request(&url, req().header("x-phase", "before")).await.unwrap().text().await.unwrap();
  assert!(before.contains("client=client-a"), "expected client-a before interceptor, got: {before}");
  let hook = attach_tls_swap_hook(&ctx, tls_b);
  let hits_before_swap = validated_tls_cache_hits();
  let after = http.request(&url, req().header("x-phase", "after")).await.unwrap().text().await.unwrap();
  assert!(after.contains("client=client-b"), "interceptor-swapped init.tls must present client-b, got: {after}");
  assert!(validated_tls_cache_hits() > hits_before_swap, "replacing init.tls with a different digest must fall back to cached_http_rustls_client_config");
  hook.dispose().await.unwrap();
  let _bad_hook = attach_tls_swap_hook(&ctx, HttpTlsConfig::new().with_custom_ca_pem(b"not-valid-pem".to_vec()));
  let err = http.request(&url, req()).await.expect_err("invalid interceptor-swapped init.tls must fail closed");
  assert_err_code(&err, HttpErrorCode::ConfigError);
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
http_test!(invalid_per_request_overrides_match_full_validation_errors_exactly, {
  let ctx = Context::new();
  let base_cfg = HttpConfig {
    base_url: Some("http://127.0.0.1:9".into()),
    headers: HeaderPatch::new().set("x-base", "ok"),
    retry: Some(RetryConfig { max_retries: Some(1), delay: Some(10), max_delay: Some(100), ..RetryConfig::default() }),
    proxy: Some(ProxyConfig::http("http://127.0.0.1:8080")),
    ..HttpConfig::default()
  };
  let http = Http::register(&ctx, base_cfg.clone()).unwrap();
  let invalid_overrides: Vec<(&str, HttpConfig)> = vec![
    ("invalid base_url scheme", HttpConfig { base_url: Some("ftp://example.com".into()), ..HttpConfig::default() }),
    ("invalid header name", HttpConfig { headers: HeaderPatch::new().set("bad header", "val"), ..HttpConfig::default() }),
    ("invalid header value", HttpConfig { headers: HeaderPatch::new().set("x-ok", "bad\r\nvalue"), ..HttpConfig::default() }),
    ("invalid retry backoff_factor", HttpConfig { retry: Some(RetryConfig { backoff_factor: Some(0.5), ..RetryConfig::default() }), ..HttpConfig::default() }),
    ("invalid retry backoff_factor NaN", HttpConfig { retry: Some(RetryConfig { backoff_factor: Some(f64::NAN), ..RetryConfig::default() }), ..HttpConfig::default() }),
    ("invalid retry max_delay < delay", HttpConfig { retry: Some(RetryConfig { delay: Some(500), max_delay: Some(100), ..RetryConfig::default() }), ..HttpConfig::default() }),
    ("cross-layer retry override delay > base max_delay", HttpConfig { retry: Some(RetryConfig { delay: Some(500), ..RetryConfig::default() }), ..HttpConfig::default() }),
    ("cross-layer retry override max_delay < base delay", HttpConfig { retry: Some(RetryConfig { max_delay: Some(5), ..RetryConfig::default() }), ..HttpConfig::default() }),
    ("invalid proxy scheme", HttpConfig { proxy: Some(ProxyConfig::http("socks5://127.0.0.1:1080")), ..HttpConfig::default() }),
    ("empty tls client identity", HttpConfig { tls: Some(HttpTlsConfig::new().with_client_identity(ClientIdentity::from_pem(Vec::new(), b"key".to_vec()))), ..HttpConfig::default() }),
    ("invalid tls PEM", HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_pem(b"not-a-cert".to_vec())), ..HttpConfig::default() }),
  ];
  for (label, ov) in invalid_overrides {
    let expected = validate_http_config(&base_cfg.merge(&ov)).expect_err(&format!("full validation must reject {label}"));
    let actual = http.request("/test", RequestConfig { config: ov, ..req() }).await.expect_err(&format!("delta validation must reject {label}"));
    assert_eq!(actual.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for {label}");
    assert_eq!(actual.message(), expected.to_string(), "error message mismatch for {label}");
  }
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(inherited_headers_proxy_retry_and_intercepts_are_preserved_under_overrides, {
  let attempts = Arc::new(AtomicUsize::new(0));
  let attempts_srv = Arc::clone(&attempts);
  let origin = spawn_http_sync(move |req| {
    let attempts = Arc::clone(&attempts_srv);
    let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
    if req.path == "/flaky" && n == 1 {
      return status_resp(503, b"retry-me".to_vec());
    }
    let summary = format!(
      "path={}|base={}|override={}|omitted={}|req={}|intercept={}",
      req.path,
      req.header("x-base").unwrap_or(""),
      req.header("x-override").unwrap_or(""),
      req.header("x-omit").unwrap_or(""),
      req.header("x-req").unwrap_or(""),
      req.header("x-intercept").unwrap_or(""),
    );
    (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
  })
  .await;
  // Local HTTP forward proxy that records proxied requests and forwards to origin.
  let proxy_hits = Arc::new(AtomicUsize::new(0));
  let proxy_hits_srv = Arc::clone(&proxy_hits);
  let proxy = spawn_http_sync(move |req| {
    let hits = Arc::clone(&proxy_hits_srv);
    hits.fetch_add(1, Ordering::SeqCst);
    let summary = format!("proxied={}|base={}|req={}", req.path, req.header("x-base").unwrap_or(""), req.header("x-req").unwrap_or(""));
    (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
  })
  .await;
  let ctx = Context::new();
  let base_cfg = HttpConfig {
    base_url: Some(origin.url()),
    headers: HeaderPatch::new().set("x-base", "from-base").set("x-override", "base-val").set("x-omit", "remove-me"),
    retry: Some(RetryConfig { max_retries: Some(2), delay: Some(5), max_delay: Some(20), jitter: Some(false), ..RetryConfig::default() }),
    ..HttpConfig::default()
  };
  let root = Http::register(&ctx, base_cfg).unwrap();
  // 1. Per-request header overrides preserve inherited base headers and retry policy.
  let flaky_body = root
    .request("/flaky", req().header("x-override", "req-val").omit_header("x-omit").header("x-req", "trace-1").timeout(5_000))
    .await
    .expect("overridden request should inherit retry policy and succeed on retry")
    .text()
    .await
    .unwrap();
  assert_eq!(attempts.load(Ordering::SeqCst), 2, "inherited retry policy must retry 503 once");
  assert_eq!(flaky_body, "path=/flaky|base=from-base|override=req-val|omitted=|req=trace-1|intercept=");
  // 2. Extended client with proxy preserves inherited compiled proxy under per-request timeout/header override.
  let proxied_client = root.extend(HttpConfig { proxy: Some(ProxyConfig::http(proxy.url())), ..HttpConfig::default() });
  let proxied_body = proxied_client
    .request("http://example.invalid/via-proxy", req().header("x-req", "proxy-trace").timeout(5_000))
    .await
    .expect("overridden request should inherit compiled proxy")
    .text()
    .await
    .unwrap();
  assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "inherited proxy must be used for non-bypassed host");
  assert!(proxied_body.contains("proxied=http://example.invalid/via-proxy"), "unexpected proxy body: {proxied_body}");
  assert!(proxied_body.contains("base=from-base"), "unexpected proxy body: {proxied_body}");
  assert!(proxied_body.contains("req=proxy-trace"), "unexpected proxy body: {proxied_body}");
  // 3. Context intercept + per-request override preserves intercepted headers while applying per-request override.
  let intercepted_ctx = ctx.extend().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-intercept", "from-ctx"), ..HttpConfig::default() });
  let intercepted_http = root.for_context(&intercepted_ctx);
  let ic_body = intercepted_http.request("/ctx-check", req().header("x-req", "trace-2")).await.unwrap().text().await.unwrap();
  assert_eq!(ic_body, "path=/ctx-check|base=from-base|override=base-val|omitted=remove-me|req=trace-2|intercept=from-ctx");
  // 4. Partial RetryConfig overrides preserve inherited retry fields across extend, intercepts, and per-request calls.
  attempts.store(0, Ordering::SeqCst);
  let extended_retry = root.extend(HttpConfig { retry: Some(RetryConfig { delay: Some(1), ..RetryConfig::default() }), ..HttpConfig::default() });
  let ext_body = extended_retry.request("/flaky", req()).await.expect("extend with partial RetryConfig must preserve inherited max_retries").text().await.unwrap();
  assert_eq!(attempts.load(Ordering::SeqCst), 2, "extended client must still retry 503 using inherited max_retries");
  assert!(ext_body.starts_with("path=/flaky|"), "unexpected body: {ext_body}");
  attempts.store(0, Ordering::SeqCst);
  let retry_intercept_ctx = ctx.extend().intercept::<Http>(HttpConfig { retry: Some(RetryConfig { jitter: Some(false), ..RetryConfig::default() }), ..HttpConfig::default() });
  let retry_intercept_http = root.for_context(&retry_intercept_ctx);
  let ic_retry_body = retry_intercept_http
    .request("/flaky", req().retry(RetryConfig { delay: Some(1), ..RetryConfig::default() }))
    .await
    .expect("intercept + per-request partial RetryConfig must preserve inherited max_retries")
    .text()
    .await
    .unwrap();
  assert_eq!(attempts.load(Ordering::SeqCst), 2, "intercept + per-request partial RetryConfig must still retry 503");
  assert!(ic_retry_body.starts_with("path=/flaky|"), "unexpected body: {ic_retry_body}");
  // 5. Explicit max_retries: Some(0) disables inherited retries.
  attempts.store(0, Ordering::SeqCst);
  let no_retry_resp = root.request("/flaky", req().retry(RetryConfig { max_retries: Some(0), ..RetryConfig::default() })).await.unwrap();
  assert_eq!(no_retry_resp.status, 503, "explicit max_retries: Some(0) must disable inherited retries");
  assert_eq!(attempts.load(Ordering::SeqCst), 1, "explicit max_retries: Some(0) must execute only one attempt");
  ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(late_bound_context_intercepts, {
  let srv = spawn_http_sync(|req| {
    let early = req.header("x-early").unwrap_or_default();
    let late = req.header("x-late").unwrap_or_default();
    ok_text(format!("early={early}|late={late}").into_bytes())
  })
  .await;
  // 1. Intercept present at registration time takes effect.
  let ctx_early = Context::new().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-early", "v1"), ..HttpConfig::default() });
  let http_reg = Http::register(&ctx_early, HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() }).unwrap();
  assert_eq!(get_text(&http_reg, "/check").await, "early=v1|late=");
  ctx_early.fiber().dispose().await.unwrap();
  // 2. Intercepts added after Http registration take effect.
  let (root_ctx, root_http) = http_client(HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() });
  let late_ctx = root_ctx.extend().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-late", "from-late-intercept"), ..HttpConfig::default() });
  let late_http = root_http.for_context(&late_ctx);
  assert_eq!(get_text(&late_http, "/check").await, "early=|late=from-late-intercept");
  root_ctx.fiber().dispose().await.unwrap();
});

#[cfg(not(target_arch = "wasm32"))]
http_test!(http_config_tls_validation_merge_postcard_and_register, {
  let basic_cfg = HttpConfig { base_url: Some("https://api.example.com".into()), timeout: Some(5_000), ..Default::default() };
  assert_eq!(from_postcard_bytes::<HttpConfig>(&to_postcard_bytes(&basic_cfg).unwrap()).unwrap(), basic_cfg);
  let tls_a =
    HttpTlsConfig::new().with_require_pq_kex(false).with_webpki_roots(true).with_custom_ca_pem("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----").with_session_cache_capacity(128);
  let tls_b = HttpTlsConfig::new().with_require_pq_kex(true).with_webpki_roots(false).with_custom_ca_der(vec![0x30, 0x82]).with_session_cache_capacity(256);
  // PartialEq & merge_all
  assert_ne!(tls_a, tls_b);
  let merged = HttpConfig::merge_all(&[HttpConfig { tls: Some(tls_a.clone()), ..Default::default() }, HttpConfig { tls: Some(tls_b.clone()), ..Default::default() }]);
  assert_eq!(merged.tls, Some(tls_b.clone()));
  // postcard round-trip
  let encoded = to_postcard_bytes(&merged).unwrap();
  let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
  assert_eq!(decoded.tls, Some(tls_b));
  let valid_cfg = HttpConfig { tls: Some(HttpTlsConfig::default()), ..Default::default() };
  #[cfg(feature = "tls")]
  {
    // validate_http_config accepts valid TLS config
    assert!(validate_http_config(&valid_cfg).is_ok());
    // validate_http_config rejects invalid PEM
    let bad_pem_cfg = HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_pem("not-a-pem")), ..Default::default() };
    assert_eq!(validate_http_config(&bad_pem_cfg).unwrap_err().path, "tls");
    // validate_http_config rejects empty DER
    let bad_der_cfg = HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_der(vec![])), ..Default::default() };
    assert_eq!(validate_http_config(&bad_der_cfg).unwrap_err().path, "tls");
    // Http::register succeeds with valid HttpTlsConfig
    let ctx = Context::new();
    let http = Http::register(&ctx, valid_cfg);
    assert!(http.is_ok());
    // Http::register fails with invalid custom CA PEM
    let ctx2 = Context::new();
    assert!(matches!(Http::register(&ctx2, bad_pem_cfg), Err(cordis_core::CoreError::Custom(ref msg)) if msg.contains("tls")));
  }
  #[cfg(not(feature = "tls"))]
  {
    assert_eq!(validate_http_config(&valid_cfg).unwrap_err().path, "tls");
    let ctx = Context::new();
    assert!(matches!(Http::register(&ctx, valid_cfg), Err(cordis_core::CoreError::Custom(ref msg)) if msg.contains("tls")));
  }
});

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
struct LoginForm {
  username: String,
  count: u32,
  remember: bool,
  optional_none: Option<String>,
  optional_some: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn request_body_form_encodes_structs_maps_and_pairs() {
  let body = RequestBody::form(&LoginForm { username: "alice smith".into(), count: 42, remember: true, optional_none: None, optional_some: Some("a&b=c".into()) }).unwrap();
  assert_eq!(body.default_content_type(), Some("application/x-www-form-urlencoded"));
  let extract_form = |b: RequestBody| String::from_utf8(b.as_bytes().expect("expected buffered RequestBody").to_vec()).unwrap();
  assert_eq!(extract_form(body), "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc");
  let mut map = BTreeMap::new();
  map.insert("alpha", "1");
  map.insert("beta", "two words");
  let map_body = RequestBody::form(&map).unwrap();
  assert_eq!(extract_form(map_body), "alpha=1&beta=two+words");
  let pairs_body = RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap();
  assert_eq!(extract_form(pairs_body), "k=v1&k=v2");
  let pairs_helper = RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")]);
  assert_eq!(extract_form(pairs_helper), "x=hello+world&y=1%2B2");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
http_test!(form_preserves_explicit_content_type_header, {
  let server = spawn_http_sync(|req| {
    let ct = req.header("content-type").unwrap_or_default();
    let resp = serde_json::json!({
        "content_type": ct,
        "body_text": String::from_utf8_lossy(&req.body),
    });
    ok_json(&resp)
  })
  .await;
  let (_ctx, http) = http_client(HttpConfig { base_url: Some(server.url()), ..Default::default() });
  let resp: serde_json::Value = http.request("/form", req().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
  assert_eq!(resp["content_type"].as_str().unwrap(), "application/x-custom-form");
  assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");
});

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn config_limits_defaults_merge_and_disable() {
  let default_cfg = HttpConfig::default();
  assert_eq!(default_cfg.effective_max_body_bytes(), Some(DEFAULT_MAX_BODY_BYTES));
  let merged = HttpConfig::merge_all(&[
    HttpConfig { max_body_bytes: Some(1024), ..Default::default() },
    HttpConfig {
      max_body_bytes: Some(0), // disable body limit
      ..Default::default()
    },
  ]);
  assert_eq!(merged.max_body_bytes, Some(0));
  assert_eq!(merged.effective_max_body_bytes(), None);
}

#[cfg(not(target_arch = "wasm32"))]
http_test!(consumer_body_limit_rejects_oversized_content_length_and_chunked_without_retrying, {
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
  let ctx = Context::new();
  let http = Http::register(
    &ctx,
    HttpConfig { base_url: Some(server.url()), max_body_bytes: Some(64), retry: Some(RetryConfig { max_retries: Some(3), delay: Some(1), ..Default::default() }), ..Default::default() },
  )
  .unwrap();
  // 1. Content-Length oversized rejected via bytes(), text(), json(), json_bytes()
  expect_err_code(http.request("/cl", RequestConfig::default()).await.unwrap().bytes().await, HttpErrorCode::DecodeError);
  expect_err_code(http.request("/cl", RequestConfig::default()).await.unwrap().text().await, HttpErrorCode::DecodeError);
  #[cfg(feature = "json")]
  {
    expect_err_code(http.request("/cl", RequestConfig::default()).await.unwrap().json::<serde_json::Value>().await, HttpErrorCode::DecodeError);
    expect_err_code(http.request("/cl", RequestConfig::default()).await.unwrap().json_bytes().await, HttpErrorCode::DecodeError);
  }
  // 2. Chunked response without Content-Length rejected mid-stream
  expect_err_code(http.request("/chunked", RequestConfig::default()).await.unwrap().text().await, HttpErrorCode::DecodeError);
  // Zero retries triggered
  assert_eq!(attempts.load(Ordering::SeqCst), if cfg!(feature = "json") { 5 } else { 3 });
  // 3. Per-request override Some(0) disables the limit and succeeds
  let full = http.request("/cl", req().max_body_bytes(0)).await.unwrap().bytes().await.unwrap();
  assert_eq!(full.len(), 256);
  // 4. Http::extend overrides the limit
  let extended = http.extend(HttpConfig { max_body_bytes: Some(512), ..Default::default() });
  let full = extended.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap();
  assert_eq!(full.len(), 256);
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
    self.last_headers.lock().unwrap().take().expect("transport was called")
  }
  fn last_timeout(&self) -> Option<u64> {
    *self.last_timeout.lock().unwrap()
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
fn make_client(n_headers: usize, extra_patch: HeaderPatch, auto_decompress: Option<bool>) -> (Context, Http, Arc<CaptureTransport>) {
  let mut patch = HeaderPatch::new();
  for i in 0..n_headers {
    patch.push_set(format!("x-default-{i}"), format!("val-{i}"));
  }
  patch.extend_from(&extra_patch);
  let cfg = HttpConfig { base_url: Some("http://example.test".into()), headers: patch, timeout: Some(5_000), auto_decompress, ..HttpConfig::default() };
  let ctx = Context::new();
  let transport = Arc::new(CaptureTransport::new());
  let http = Http::register_with_transport(&ctx, cfg, Arc::clone(&transport) as Arc<dyn HttpTransport>).unwrap();
  (ctx, http, transport)
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn borrowed_config_view_and_delta_headers_cover_defaults_overrides_and_auto_decompress_edges() {
  for n in [4usize, 64] {
    let (_ctx, http, transport) = make_client(n, HeaderPatch::new(), None);
    // 1. Default GET uses pre-baked accept-encoding and preserves all N base headers.
    http.get("/a").send().await.unwrap();
    let h = transport.take_headers();
    assert_eq!(h.len(), n + 1);
    assert!(h.contains("accept-encoding"));
    assert_eq!(h.get("x-default-0"), Some("val-0"));
    assert_eq!(h.get(&format!("x-default-{}", n - 1)), Some(format!("val-{}", n - 1).as_str()));
    // 2. Typed JSON POST injects content-type into delta without clobbering base headers.
    #[cfg(feature = "json")]
    {
      http.post("/b").json(&serde_json::json!({"ok": true})).send().await.unwrap();
      let h = transport.take_headers();
      assert_eq!(h.len(), n + 2);
      assert_eq!(h.get("content-type"), Some("application/json"));
      assert!(h.contains("accept-encoding"));
    }
    // 3. Per-request timeout override reuses pre-baked headers and updates timeout.
    http.get("/c").timeout(1234).send().await.unwrap();
    let h = transport.take_headers();
    assert_eq!(transport.last_timeout(), Some(1234));
    assert_eq!(h.len(), n + 1);
    assert!(h.contains("accept-encoding"));
    // 4. Per-request Set, Append over base key, and Omit of base key.
    http.get("/d").header("x-override", "yes").append_header("x-default-0", "extra").omit_header("x-default-1").send().await.unwrap();
    let h = transport.take_headers();
    assert_eq!(h.get("x-override"), Some("yes"));
    assert_eq!(h.get_all("x-default-0"), &["val-0".to_owned(), "extra".to_owned()]);
    assert!(!h.contains("x-default-1"));
    assert!(h.contains("accept-encoding"));
    assert_eq!(h.len(), n + 1);
    // 5. Per-request Range or Accept-Encoding suppresses auto accept-encoding.
    http.get("/e").header("range", "bytes=0-10").send().await.unwrap();
    let h = transport.take_headers();
    assert_eq!(h.get("range"), Some("bytes=0-10"));
    assert!(!h.contains("accept-encoding"));
    http.get("/f").header("accept-encoding", "identity").send().await.unwrap();
    let h = transport.take_headers();
    assert_eq!(h.get("accept-encoding"), Some("identity"));
    // 6. Per-request auto_decompress(false) omits accept-encoding.
    http.get("/g").auto_decompress(false).send().await.unwrap();
    let h = transport.take_headers();
    assert!(!h.contains("accept-encoding"));
    assert_eq!(h.len(), n);
  }
  // 7. Omitting a base Range or Accept-Encoding re-enables automatic Accept-Encoding.
  let (_ctx, http, transport) = make_client(4, HeaderPatch::new().set("range", "bytes=0-1"), None);
  http.get("/with-base-range").send().await.unwrap();
  let h = transport.take_headers();
  assert!(!h.contains("accept-encoding"));
  http.get("/omit-base-range").omit_header("range").send().await.unwrap();
  let h = transport.take_headers();
  assert!(!h.contains("range"));
  assert!(h.contains("accept-encoding"));
  // 8. Per-request auto_decompress(true) over base auto_decompress(false) adds accept-encoding.
  let (_ctx, http, transport) = make_client(4, HeaderPatch::new(), Some(false));
  http.get("/base-off").send().await.unwrap();
  assert!(!transport.take_headers().contains("accept-encoding"));
  http.get("/req-on").auto_decompress(true).send().await.unwrap();
  assert!(transport.take_headers().contains("accept-encoding"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn per_request_validation_preserves_error_paths_and_fetch_hook_materializes_config() {
  let (ctx, http, _transport) = make_client(8, HeaderPatch::new(), None);
  let err_url = expect_err_code(http.request("/x", req().base_url("ftp://bad.example")).await, HttpErrorCode::ConfigError);
  assert!(err_url.message().contains("base_url"));
  let err_hdr = expect_err_code(http.get("/x").header("bad header", "v").send().await, HttpErrorCode::ConfigError);
  assert!(err_hdr.message().contains("headers.bad header"));
  let err_retry = expect_err_code(http.get("/x").retry(RetryConfig { delay: Some(1_000), max_delay: Some(100), ..Default::default() }).send().await, HttpErrorCode::ConfigError);
  assert!(err_retry.message().contains("retry.max_delay"));
  let err_proxy = expect_err_code(http.get("/x").proxy(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy("10.0.0.0/33")).send().await, HttpErrorCode::ConfigError);
  assert!(err_proxy.message().contains("proxy.no_proxy"));
  // Register an HttpFetchEvent hook and verify it sees the merged config.
  let seen_timeout = Arc::new(Mutex::new(None));
  let seen_timeout_cb = Arc::clone(&seen_timeout);
  let _disp = ctx
    .on_cascade_async::<HttpFetchEvent, _>(
      move |payload, next| {
        let seen = Arc::clone(&seen_timeout_cb);
        Box::pin(async move {
          *seen.lock().unwrap() = payload.config.timeout;
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  http.get("/hooked").timeout(4321).send().await.unwrap();
  assert_eq!(*seen_timeout.lock().unwrap(), Some(4321));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn decompress_all(enc: cordis_http::CompressionEncoding, data: &[u8]) -> Vec<u8> {
  use std::io::Read as _;
  let mut out = Vec::new();
  match enc {
    cordis_http::CompressionEncoding::Gzip => {
      flate2::read::GzDecoder::new(data).read_to_end(&mut out).unwrap();
    }
    cordis_http::CompressionEncoding::Deflate => {
      flate2::read::ZlibDecoder::new(data).read_to_end(&mut out).unwrap();
    }
    cordis_http::CompressionEncoding::Br => {
      brotli::Decompressor::new(data, 4096).read_to_end(&mut out).unwrap();
    }
    cordis_http::CompressionEncoding::Zstd => {
      zstd::stream::read::Decoder::new(data).unwrap().read_to_end(&mut out).unwrap();
    }
  }
  out
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn compress_stream_keeps_small_chunks_inline_after_threshold() {
  use cordis_http::{CompressionEncoding, codec::compress_stream};
  use futures_util::{Stream as _, StreamExt};
  use std::pin::Pin;
  use std::sync::atomic::AtomicBool;
  use std::task::Poll;
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
  rt.block_on(async {
    let threshold = 16 * 1024;
    let block_32k: Bytes = Bytes::from((0..(32 * 1024)).map(|i| ((i * 31) % 251) as u8).collect::<Vec<u8>>());
    let small_chunk: Bytes = Bytes::from_static(b"small-inline-chunk-after-threshold");
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
      let polled_pending = Arc::new(AtomicBool::new(false));
      let polled_pending_s = Arc::clone(&polled_pending);
      let inp = futures_util::stream::poll_fn(move |cx| match rx.poll_recv(cx) {
        Poll::Ready(Some(item)) => {
          polled_pending_s.store(false, Ordering::Release);
          Poll::Ready(Some(item))
        }
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => {
          polled_pending_s.store(true, Ordering::Release);
          Poll::Pending
        }
      });
      let mut s = compress_stream(enc, inp, threshold, |e| e);
      // 1. Feed 32 KiB (> threshold) so cumulative total_in >= offload_threshold.
      tx.send(Ok(block_32k.clone())).await.unwrap();
      let mut compressed = Vec::new();
      while let Some(chunk) = futures_util::future::poll_fn(|cx| match Pin::new(&mut s).poll_next(cx) {
        Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
        Poll::Ready(None) => panic!("stream ended early for {enc:?}"),
        Poll::Pending if polled_pending.load(Ordering::Acquire) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
      })
      .await
      {
        compressed.extend_from_slice(&chunk.unwrap());
      }
      // 2. Occupy the sole blocking thread.
      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
      });
      timed(entered_rx, "blocking pool occupier did not start").await.unwrap();
      // 3. Feed a small chunk (< threshold) while the blocking pool is occupied.
      // Because compress_stream checks batch_len >= offload_threshold (not total_in),
      // it must compress inline and reach input Poll::Pending without blocking.
      polled_pending.store(false, Ordering::Release);
      tx.send(Ok(small_chunk.clone())).await.unwrap();
      let drain_small = async {
        while let Some(chunk) = futures_util::future::poll_fn(|cx| match Pin::new(&mut s).poll_next(cx) {
          Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
          Poll::Ready(None) => panic!("stream ended early on small chunk for {enc:?}"),
          Poll::Pending if polled_pending.load(Ordering::Acquire) => Poll::Ready(None),
          Poll::Pending => Poll::Pending,
        })
        .await
        {
          compressed.extend_from_slice(&chunk.unwrap());
        }
      };
      tokio::time::timeout(std::time::Duration::from_millis(500), drain_small).await.unwrap_or_else(|_| panic!("small chunk after threshold must run inline without blocking pool for {enc:?}"));
      // 4. Release blocking pool, send EOF, and verify full roundtrip.
      release_tx.send(()).unwrap();
      blocker.await.unwrap();
      drop(tx);
      while let Some(chunk) = s.next().await {
        compressed.extend_from_slice(&chunk.unwrap());
      }
      let mut expected = block_32k.to_vec();
      expected.extend_from_slice(&small_chunk);
      assert_eq!(decompress_all(enc, &compressed), expected, "roundtrip mismatch for {enc:?}");
    }
  });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn compress_stream_single_chunk_and_coalescing_paths() {
  use cordis_http::{CompressionEncoding, codec::compress_stream};
  use futures_util::StreamExt;
  let threshold = 8 * 1024;
  let large_chunk = Bytes::from((0..(threshold + 1024)).map(|i| ((i * 29) % 251) as u8).collect::<Vec<u8>>());
  let small_chunk = Bytes::from_static(b"sole-small-chunk-before-eof");
  let multi_chunks = vec![Bytes::from(vec![b'a'; 3 * 1024]), Bytes::new(), Bytes::from(vec![b'b'; 3 * 1024]), Bytes::from(vec![b'c'; 4 * 1024]), Bytes::from_static(b"tail-bytes")];
  let multi_expected: Vec<u8> = multi_chunks.iter().flat_map(|c| c.iter().copied()).collect();

  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
    // 1. Single large chunk >= offload_threshold (bypasses staging Vec).
    let mut s = compress_stream(enc, stream::iter(vec![Ok::<Bytes, std::io::Error>(large_chunk.clone())]), threshold, |e| e);
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
      out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(decompress_all(enc, &out), large_chunk.as_ref(), "single large chunk mismatch for {enc:?}");

    // 2. Single small chunk before EOF (bypasses staging Vec).
    let mut s = compress_stream(enc, stream::iter(vec![Ok::<Bytes, std::io::Error>(small_chunk.clone())]), threshold, |e| e);
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
      out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(decompress_all(enc, &out), small_chunk.as_ref(), "single small chunk mismatch for {enc:?}");

    // 3. Multi-chunk coalescing across offload_threshold (with empty chunk interleaved).
    let inp = stream::iter(multi_chunks.clone().into_iter().map(Ok::<Bytes, std::io::Error>));
    let mut s = compress_stream(enc, inp, threshold, |e| e);
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
      out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(decompress_all(enc, &out), multi_expected, "multi-chunk coalescing mismatch for {enc:?}");
  }

  // 4. Stream error during coalescing propagates immediately.
  let err_stream = stream::iter(vec![Ok(Bytes::from_static(b"part1")), Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "boom"))]);
  let mut s = compress_stream(CompressionEncoding::Gzip, err_stream, threshold, |e| e);
  let err = s.next().await.expect("expected stream item").expect_err("expected stream error");
  assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn bytes_to_native_and_tls_config_digest_caching() {
  use cordis_http::bytes_to_native;
  // bytes_to_native handles empty, uniquely-owned, shared-Arc, and sliced Bytes accurately.
  assert!(bytes_to_native(Bytes::new()).is_empty());
  let owned = Bytes::from(vec![1u8, 2, 3, 4, 5]);
  assert_eq!(bytes_to_native(owned).as_ref(), &[1, 2, 3, 4, 5]);
  let arc_shared = Bytes::from(vec![10u8, 20, 30, 40, 50]);
  let arc_clone = arc_shared.clone();
  assert_eq!(bytes_to_native(arc_shared).as_ref(), &[10, 20, 30, 40, 50]);
  assert_eq!(arc_clone.as_ref(), &[10, 20, 30, 40, 50]);
  let shared_base = Bytes::from_static(b"hello-world");
  let shared_slice = shared_base.slice(6..11);
  assert_eq!(bytes_to_native(shared_slice).as_ref(), b"world");
  let base = HttpTlsConfig::new();
  let d_base = base.digest();
  assert_eq!((base.digest(), base.clone().digest()), (d_base, d_base));
  for (mutated, fresh) in [
    (base.clone().with_require_pq_kex(true), HttpTlsConfig::new().with_require_pq_kex(true)),
    (base.clone().with_webpki_roots(false), HttpTlsConfig::new().with_webpki_roots(false)),
    (base.clone().with_session_cache_capacity(128), HttpTlsConfig::new().with_session_cache_capacity(128)),
    (base.clone().with_custom_ca_pem(b"dummy-pem".to_vec()), HttpTlsConfig::new().with_custom_ca_pem(b"dummy-pem".to_vec())),
    (base.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec()), HttpTlsConfig::new().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec())),
  ] {
    assert_ne!(mutated.digest(), d_base);
    assert_eq!(mutated.digest(), fresh.digest());
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn fluent_http_config_and_retry_config_builders_parity_and_live_request() {
  let retry_fluent = RetryConfig::new().max_retries(3).delay(50).max_delay(500).backoff_factor(1.5).jitter(false).methods(["GET", "HEAD"]).status_codes([429, 503]);
  let retry_literal = RetryConfig {
    max_retries: Some(3),
    delay: Some(50),
    max_delay: Some(500),
    backoff_factor: Some(1.5),
    jitter: Some(false),
    methods: Some(vec!["GET".into(), "HEAD".into()]),
    status_codes: Some(vec![429, 503]),
    ..RetryConfig::default()
  };
  assert_eq!(retry_fluent, retry_literal);
  validate_http_config(&HttpConfig::new().retry(retry_fluent.clone())).unwrap();
  assert_eq!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().backoff_factor(0.5))).unwrap_err().path, "retry.backoff_factor");
  let proxy = ProxyConfig::http("http://127.0.0.1:8080");
  let cfg_fluent = HttpConfig::new()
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
    .retry(retry_fluent.clone())
    .redirect(RedirectMode::Manual)
    .max_redirects(4)
    .max_body_bytes(1024 * 1024)
    .block_private_ips(true)
    .allow_loopback(true)
    .auto_decompress(false)
    .max_decompression_ratio(50)
    .proxy(proxy.clone());
  assert_eq!(
    cfg_fluent,
    HttpConfig {
      base_url: Some("http://example.test/api".into()),
      headers: cfg_fluent.headers.clone(),
      timeout: Some(5_000),
      connect_timeout: Some(1_000),
      headers_timeout: Some(2_000),
      body_timeout: Some(3_000),
      keep_alive: Some(true),
      pool_idle_timeout: Some(30_000),
      pool_max_idle_per_host: Some(4),
      retry: Some(retry_fluent),
      redirect: Some(RedirectMode::Manual),
      max_redirects: Some(4),
      max_body_bytes: Some(1024 * 1024),
      block_private_ips: Some(true),
      allow_loopback: Some(true),
      auto_decompress: Some(false),
      max_decompression_ratio: Some(50),
      proxy: Some(proxy.clone()),
      tls: None,
    }
  );
  assert_eq!(HttpConfig::new().with_proxy(proxy.clone()), HttpConfig::new().proxy(proxy));
  validate_http_config(&cfg_fluent).unwrap();
  assert_eq!(validate_http_config(&HttpConfig::new().base_url("not-a-url")).unwrap_err().path, "base_url");
  // Live request exercising base_url, user_agent, bearer_auth, header, append_header, and omit_header.
  let srv = RouteServer::new()
    .fallback(|r| {
      let body: String = r.headers.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
      RouteAction::ok_close(body.as_bytes())
    })
    .spawn()
    .await;
  let base_cfg = HttpConfig::new().base_url(srv.url()).header("x-keep", "yes").header("x-drop", "removed").user_agent("cordis-fluent/2.0").bearer_auth("secret-token");
  let merged = base_cfg.merge(&HttpConfig::new().omit_header("x-drop").append_header("x-tag", "v1").append_header("x-tag", "v2"));
  let (ctx, http) = single_worker_http(merged);
  let body = http.get("/echo").send().await.unwrap().text().await.unwrap();
  assert!(body.contains("user-agent=cordis-fluent/2.0"), "body: {body}");
  assert!(body.contains("authorization=Bearer secret-token"), "body: {body}");
  assert!(body.contains("x-keep=yes"), "body: {body}");
  assert!(!body.contains("x-drop="), "omitted header must not be sent: {body}");
  assert!(body.contains("x-tag=v1") && body.contains("x-tag=v2"), "body: {body}");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn request_timeout_and_body_drop_cancel_upstream_socket_promptly() {
  let spawn_wait_close = |prefix: &'static [u8]| async move {
    let closed = Arc::new(Notify::new());
    let c = Arc::clone(&closed);
    let srv = RouteServer::new().fallback(move |_| RouteAction::wait_close(prefix, Arc::clone(&c))).spawn().await;
    (srv, closed)
  };
  let (stalled_srv, closed_tx) = spawn_wait_close(b"").await;
  let (ctx, http) = single_worker_http(HttpConfig::new().timeout(120));
  let err = http.get(stalled_srv.url_for("/hang")).send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::Timeout), "expected Timeout error, got: {err:?}");
  tokio::time::timeout(Duration::from_secs(2), closed_tx.notified()).await.expect("upstream socket must close promptly on timeout cancellation");
  let (drip_srv, body_closed) = spawn_wait_close(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").await;
  let resp = http.get(drip_srv.url_for("/drip")).timeout(5_000).send().await.unwrap();
  drop(resp);
  tokio::time::timeout(Duration::from_secs(2), body_closed.notified()).await.expect("dropping response body must fire abort guard and close upstream socket");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[tokio::test]
async fn connect_codec_rejects_malformed_proxy_responses_without_httparse() {
  let bad_responses: &[&[u8]] = &[b"HTTP/2.0 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\nX-Bare: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n", b"HTTP/1.1 99 OK\r\n\r\n"];
  for &raw_resp in bad_responses {
    let proxy = spawn_raw_once_server(raw_resp.to_vec()).await;
    let (ctx, http) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::http(proxy.url())));
    let err = http.get("https://example.invalid:443/test").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "malformed CONNECT response {:?} must fail with NetworkError, got {err:?}", String::from_utf8_lossy(raw_resp));
    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn hot_path_perf_regression_headers_noproxy_and_base_url() {
  // 1. PortMatch Single -> Multi -> Any in no_proxy.
  let p = ProxyConfig::all("http://proxy.test:8080").with_no_proxy("api.test:8080,api.test:9090,wild.test:80,wild.test");
  assert!(p.resolve_for(&Url::parse("http://api.test:8080/x").unwrap()).unwrap().is_none());
  assert!(p.resolve_for(&Url::parse("http://api.test:9090/x").unwrap()).unwrap().is_none());
  assert!(p.resolve_for(&Url::parse("http://api.test:7070/x").unwrap()).unwrap().is_some());
  assert!(p.resolve_for(&Url::parse("http://wild.test:1234/x").unwrap()).unwrap().is_none());
  // 3. HttpHeaders::write_to_ntex (empty dest fast path and non-empty append) + from_ntex.
  let mut h = HttpHeaders::new();
  h.set("x-a", "1");
  h.append("x-a", "2");
  let mut empty_dst = ntex::http::HeaderMap::new();
  h.write_to_ntex(&mut empty_dst);
  assert_eq!(HttpHeaders::from_ntex(&empty_dst).get_all("x-a"), vec!["1", "2"]);
  let mut non_empty = ntex::http::HeaderMap::new();
  non_empty.insert(ntex::http::header::HeaderName::from_static("x-b"), ntex::http::header::HeaderValue::from_static("0"));
  h.write_to_ntex(&mut non_empty);
  let merged = HttpHeaders::from_ntex(&non_empty);
  assert_eq!(merged.get("x-b"), Some("0"));
  assert_eq!(merged.get_all("x-a"), vec!["1", "2"]);
  // 4. RequestBody::from(Vec<u8>) preserves bytes and replayability.
  let body = RequestBody::from(b"zero-copy-vec".to_vec());
  assert_eq!(body.as_bytes(), Some(b"zero-copy-vec".as_slice()));
  assert_eq!(body.content_length(), Some(13));
  assert!(body.is_replayable());
}

#[test]
fn round2_perf_fast_paths_preserve_edge_cases() {
  use cordis_http::{HostPatternSet, IpRange, decode_percent_lenient, decode_percent_strict, sanitize_parsed_url};
  // 1. sanitize_url fast path vs WHATWG normalization fallback (default ports, dot-segments, uppercase host, missing slash)
  assert_eq!(sanitize_url("https://u:p@example.com:8443/a/b?c=1"), "https://example.com:8443/a/b?c=1");
  assert_eq!(sanitize_url("https://u:p@example.com:443/a/b"), "https://example.com/a/b");
  assert_eq!(sanitize_url("http://u:p@example.com:80/a/../b"), "http://example.com/b");
  assert_eq!(sanitize_url("https://u:p@EXAMPLE.COM"), "https://example.com/");
  assert_eq!(sanitize_parsed_url(&Url::parse("https://u:p@example.com:8443/x").unwrap()), "https://example.com:8443/x");
  // 2. Single-pass percent decoding (strict + lenient)
  assert_eq!(decode_percent_strict("hello%20world%2F%E2%9C%93").unwrap(), "hello world/\u{2713}");
  assert_eq!(decode_percent_strict("bad%2G"), Err("malformed percent-encoding"));
  assert_eq!(decode_percent_strict("trunc%2"), Err("malformed percent-encoding"));
  assert_eq!(decode_percent_lenient("a%20b%ZZc%2").as_ref(), "a b%ZZc%2");
  // 3. HostPatternSet merged adjacent CIDRs + >8 CIDR binary search + >8 IP/domain promotion
  let cidrs: Vec<IpRange> = (10u8..22u8).map(|o| IpRange::parse(&format!("{o}.0.0.0/8")).unwrap()).collect();
  let set = HostPatternSet::from_ip_ranges(cidrs);
  assert!(set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(15, 1, 2, 3))));
  assert!(!set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(9, 1, 2, 3))));
  assert!(!set.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(22, 0, 0, 1))));
  let many_domains = (0..12).map(|i| format!("svc{i}.internal.test")).collect::<Vec<_>>().join(",");
  let proxy = ProxyConfig::all("http://proxy.test:8080").with_no_proxy(many_domains);
  assert!(proxy.resolve_for(&Url::parse("https://sub.svc11.internal.test/x").unwrap()).unwrap().is_none());
  assert!(proxy.resolve_for(&Url::parse("https://other.external.test/x").unwrap()).unwrap().is_some());
  // 4. HeaderPatch Empty -> One -> Many CoW + mutation cache invalidation + serde round-trip
  let p1 = HeaderPatch::new().set("X-A", "1");
  let mut p2 = p1.clone();
  p2.push_set("X-B", "2");
  let mut h1 = HttpHeaders::new();
  p1.apply_to(&mut h1);
  assert_eq!(h1.get("x-a"), Some("1"));
  assert_eq!(h1.get("x-b"), None);
  let mut h2 = HttpHeaders::new();
  p2.apply_to(&mut h2);
  assert_eq!(h2.get("x-a"), Some("1"));
  assert_eq!(h2.get("x-b"), Some("2"));
  let mut p3 = p2.clone();
  p3.push_set("X-B", "3");
  let mut h3 = HttpHeaders::new();
  p3.apply_to(&mut h3);
  assert_eq!(h3.get("x-b"), Some("3"));
  #[cfg(feature = "json")]
  {
    let json = serde_json::to_string(&p3).unwrap();
    assert_eq!(serde_json::from_str::<HeaderPatch>(&json).unwrap(), p3);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn deserialized_header_patch_normalizes_case_and_guards_auto_decompress() {
  use cordis_http::HeaderPatchOp;
  #[derive(Serialize)]
  struct RawPatchWire<'a> {
    ops: &'a [(&'a str, HeaderPatchOp)],
  }
  let deser_patch = |ops: &[(&str, HeaderPatchOp)]| -> HeaderPatch {
    let raw = to_postcard_bytes(&RawPatchWire { ops }).unwrap();
    from_postcard_bytes::<HeaderPatch>(&raw).unwrap()
  };

  // 1. Single-op and multi-op deserialized HeaderPatch normalize keys to lowercase.
  let p_range_one = deser_patch(&[("RANGE", HeaderPatchOp::Set("bytes=0-10".into()))]);
  assert_eq!(p_range_one, HeaderPatch::new().set("range", "bytes=0-10"));
  assert_eq!(p_range_one.entries(), &[("range".to_owned(), HeaderPatchOp::Set("bytes=0-10".into()))]);

  let p_ae_many = deser_patch(&[("X-Custom", HeaderPatchOp::Set("1".into())), ("Accept-Encoding", HeaderPatchOp::Set("identity".into()))]);
  assert_eq!(p_ae_many, HeaderPatch::new().set("x-custom", "1").set("accept-encoding", "identity"));

  #[cfg(feature = "json")]
  {
    let p_json_range: HeaderPatch = serde_json::from_str(r#"{"ops":[["Range",{"Set":"bytes=0-3"}]]}"#).unwrap();
    assert_eq!(p_json_range, HeaderPatch::new().set("range", "bytes=0-3"));
    let p_json_ae: HeaderPatch = serde_json::from_str(r#"{"ops":[["ACCEPT-ENCODING",{"Set":"gzip"}]]}"#).unwrap();
    assert_eq!(p_json_ae, HeaderPatch::new().set("accept-encoding", "gzip"));
  }

  // 2. Per-request deserialized uppercase/mixed-case Range and Accept-Encoding suppress default Accept-Encoding.
  let (_ctx, http, transport) = make_client(2, HeaderPatch::new(), None);
  let mut req_range = RequestConfig::new();
  req_range.config.headers = p_range_one.clone();
  http.request("/range-upper", req_range).await.unwrap();
  let h = transport.take_headers();
  assert_eq!(h.get("range"), Some("bytes=0-10"));
  assert!(!h.contains("accept-encoding"), "deserialized RANGE must suppress auto accept-encoding");

  let mut req_ae = RequestConfig::new();
  req_ae.config.headers = p_ae_many.clone();
  http.request("/ae-mixed", req_ae).await.unwrap();
  let h = transport.take_headers();
  assert_eq!(h.get("accept-encoding"), Some("identity"));
  assert_eq!(h.get("x-custom"), Some("1"));

  // 3. Deserialized uppercase Omit("RANGE") over a base Range re-enables auto accept-encoding.
  let (_ctx_b, http_b, transport_b) = make_client(2, HeaderPatch::new().set("range", "bytes=0-5"), None);
  let mut req_omit = RequestConfig::new();
  req_omit.config.headers = deser_patch(&[("RANGE", HeaderPatchOp::Omit)]);
  http_b.request("/omit-upper", req_omit).await.unwrap();
  let h = transport_b.take_headers();
  assert!(!h.contains("range"));
  assert!(h.contains("accept-encoding"), "deserialized Omit(RANGE) must re-enable auto accept-encoding");

  // 4. Live HTTP server verifying automatic decompression is disabled for deserialized mixed/uppercase Range & Accept-Encoding.
  #[cfg(feature = "compression")]
  {
    use std::io::Write as _;
    let plain = b"hello-cordis-auto-decompress-guard-payload";
    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz_enc.write_all(plain).unwrap();
    let gz_bytes = gz_enc.finish().unwrap();
    let gz_for_srv = Arc::new(gz_bytes.clone());
    let seen_ae = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_ae_srv = Arc::clone(&seen_ae);
    let srv = RouteServer::new()
      .fallback(move |r| {
        seen_ae_srv.lock().unwrap().push(r.header("accept-encoding").map(str::to_owned));
        let cl = gz_for_srv.len().to_string();
        RouteAction::raw(http_raw_response(200, &[("Content-Encoding", "gzip"), ("Content-Length", &cl), ("Connection", "close")], &gz_for_srv), false)
      })
      .spawn()
      .await;
    let (ctx_live, http_live) = single_worker_http(HttpConfig::new().base_url(srv.url()));

    // Baseline: default request sends Accept-Encoding and auto-decompresses gzip body.
    let baseline = http_live.get("/base").send().await.unwrap().bytes().await.unwrap();
    assert_eq!(baseline.as_ref(), plain);

    // Deserialized mixed-case Range disables both Accept-Encoding and auto-decompression.
    let mut cfg_range = RequestConfig::new();
    cfg_range.config.headers = deser_patch(&[("Range", HeaderPatchOp::Set("bytes=0-99".into()))]);
    let raw_range = http_live.request("/range", cfg_range).await.unwrap().bytes().await.unwrap();
    assert_eq!(raw_range.as_ref(), gz_bytes.as_slice(), "deserialized Range must disable auto decompression");

    // Deserialized uppercase ACCEPT-ENCODING preserves header and disables auto-decompression.
    let mut cfg_ae = RequestConfig::new();
    cfg_ae.config.headers = deser_patch(&[("ACCEPT-ENCODING", HeaderPatchOp::Set("gzip".into()))]);
    let raw_ae = http_live.request("/ae", cfg_ae).await.unwrap().bytes().await.unwrap();
    assert_eq!(raw_ae.as_ref(), gz_bytes.as_slice(), "deserialized ACCEPT-ENCODING must disable auto decompression");

    let recorded = seen_ae.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert!(recorded[0].is_some(), "baseline should send auto accept-encoding");
    assert_eq!(recorded[1], None, "deserialized Range must not send accept-encoding");
    assert_eq!(recorded[2].as_deref(), Some("gzip"), "deserialized ACCEPT-ENCODING must be forwarded");
    ctx_live.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn unified_redirect_state_machine_first_hop_and_multi_hop() {
  use cordis_http::{RedirectAction, RedirectHop};

  // Origin B: final destination recording headers, method, and body.
  let seen_b = Arc::new(Mutex::new(Vec::<(String, String, Option<String>, Option<String>, Option<String>, Option<String>, Vec<u8>)>::new()));
  let seen_b_srv = Arc::clone(&seen_b);
  let origin_b = RouteServer::new()
    .route("/final", move |r| {
      seen_b_srv.lock().unwrap().push((
        r.method.clone(),
        r.path.clone(),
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

  // Origin A: first-hop and multi-hop redirect chains.
  let b_final = origin_b.url_for("/final");
  let b_big = origin_b.url_for("/stream-big");
  let b_small = origin_b.url_for("/stream-small");
  let seen_a_hop1 = Arc::new(Mutex::new(Vec::<(String, Option<String>, Option<String>, Vec<u8>)>::new()));
  let seen_a_hop1_srv = Arc::clone(&seen_a_hop1);
  let seen_a_hop1_308 = Arc::clone(&seen_a_hop1);
  let b_final_1 = b_final.clone();
  let b_final_2 = b_final.clone();
  let b_final_3 = b_final.clone();
  let b_final_4 = b_final.clone();
  let b_big_1 = b_big.clone();
  let b_small_1 = b_small.clone();
  let origin_a = RouteServer::new()
    .route("/cred-start", |_| RouteAction::redirect(302, "/cred-mid"))
    .route("/cred-mid", move |r| {
      seen_a_hop1_srv.lock().unwrap().push((r.method.clone(), r.header("authorization").map(str::to_owned), r.header("cookie").map(str::to_owned), r.body.clone()));
      RouteAction::redirect(302, &b_final_1)
    })
    .route("/cred-direct", move |_| RouteAction::redirect(302, &b_final_2))
    .route("/bad-scheme-first", |_| RouteAction::redirect(302, "ftp://example.test/disallowed"))
    .route("/bad-scheme-multi", |_| RouteAction::redirect(302, "/bad-scheme-hop2"))
    .route("/bad-scheme-hop2", |_| RouteAction::redirect(302, "file:///etc/passwd"))
    .route("/downgrade-301", |_| RouteAction::redirect(301, "/downgrade-302"))
    .route("/downgrade-302", move |_| RouteAction::redirect(302, &b_final_3))
    .route("/downgrade-303", move |_| RouteAction::redirect(303, &b_final_4))
    .route("/preserve-307", |_| RouteAction::redirect(307, "/preserve-308"))
    .route("/preserve-308", move |r| {
      seen_a_hop1_308.lock().unwrap().push((r.method.clone(), r.header("authorization").map(str::to_owned), r.header("cookie").map(str::to_owned), r.body.clone()));
      RouteAction::redirect(308, &b_final)
    })
    .route("/limit-first", move |_| RouteAction::redirect(302, &b_big_1))
    .route("/limit-multi", |_| RouteAction::redirect(302, "/limit-hop2"))
    .route("/limit-hop2", move |_| RouteAction::redirect(302, &b_big))
    .route("/limit-ok-multi", |_| RouteAction::redirect(302, "/limit-ok-hop2"))
    .route("/limit-ok-hop2", move |_| RouteAction::redirect(302, &b_small_1))
    .spawn()
    .await;

  // Test both owned path (max_retries = 0) and borrowed first-hop path (max_retries = 1).
  for retries in [0u32, 1] {
    let cfg = if retries > 0 { HttpConfig::new().retry(RetryConfig::new().max_retries(retries).delay(1).jitter(false)) } else { HttpConfig::new() };
    let (ctx, http) = single_worker_http(cfg);

    // 1. Multi-hop credential preservation (same-origin hop 1) then stripping (cross-origin hop 2).
    seen_a_hop1.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    let res = http
      .get(origin_a.url_for("/cred-start"))
      .header("authorization", "Bearer secret")
      .header("proxy-authorization", "Basic cHJveHk=")
      .header("cookie", "sid=abc")
      .header("x-trace", "keep-me")
      .send()
      .await
      .unwrap();
    assert_eq!(res.text().await.unwrap(), "reached-b");
    let a_hop1 = seen_a_hop1.lock().unwrap().pop().unwrap();
    assert_eq!((a_hop1.0.as_str(), a_hop1.1.as_deref(), a_hop1.2.as_deref()), ("GET", Some("Bearer secret"), Some("sid=abc")));
    let b_rec = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((b_rec.0.as_str(), b_rec.2.as_deref(), b_rec.3.as_deref(), b_rec.4.as_deref(), b_rec.5.as_deref()), ("GET", None, None, None, Some("keep-me")));

    // Direct first-hop cross-origin credential stripping.
    let res_direct = http.get(origin_a.url_for("/cred-direct")).header("authorization", "Bearer secret").header("cookie", "sid=abc").header("x-trace", "direct").send().await.unwrap();
    assert_eq!(res_direct.text().await.unwrap(), "reached-b");
    let b_direct = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((b_direct.2.as_deref(), b_direct.4.as_deref(), b_direct.5.as_deref()), (None, None, Some("direct")));

    // 2. Scheme validation on first-hop and multi-hop redirects.
    expect_err_code(http.get(origin_a.url_for("/bad-scheme-first")).send().await, HttpErrorCode::RedirectError);
    expect_err_code(http.get(origin_a.url_for("/bad-scheme-multi")).send().await, HttpErrorCode::RedirectError);

    // 3. Method downgrades: 301/302/303 vs 307/308 + non-replayable streaming body rejection.
    http.post(origin_a.url_for("/downgrade-301")).body("post-payload").send().await.unwrap().text().await.unwrap();
    let r301 = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((r301.0.as_str(), r301.6.as_slice()), ("GET", b"".as_slice()));

    http.post(origin_a.url_for("/downgrade-303")).body("post-payload").send().await.unwrap().text().await.unwrap();
    let r303 = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((r303.0.as_str(), r303.6.as_slice()), ("GET", b"".as_slice()));

    let r303_head = http.head(origin_a.url_for("/downgrade-303")).send().await.unwrap();
    assert_eq!(r303_head.status, 200);
    assert_eq!(seen_b.lock().unwrap().pop().unwrap().0, "HEAD");

    seen_a_hop1.lock().unwrap().clear();
    http.post(origin_a.url_for("/preserve-307")).body("keep-body").send().await.unwrap().text().await.unwrap();
    let a_308 = seen_a_hop1.lock().unwrap().pop().unwrap();
    assert_eq!((a_308.0.as_str(), a_308.3.as_slice()), ("POST", b"keep-body".as_slice()));
    let r307 = seen_b.lock().unwrap().pop().unwrap();
    assert_eq!((r307.0.as_str(), r307.6.as_slice()), ("POST", b"keep-body".as_slice()));

    let stream_body = RequestBody::stream(Box::pin(stream::iter(vec![Ok(Bytes::from_static(b"non-replayable"))])), None);
    expect_err_code(http.post(origin_a.url_for("/preserve-307")).body(stream_body).send().await, HttpErrorCode::RedirectError);

    // 4. Redirect hooks: observe multi-hop chain, stop on hop 1, and propagate hook error.
    let hops_seen = Arc::new(Mutex::new(Vec::<(usize, u16, usize)>::new()));
    let hops_cb = Arc::clone(&hops_seen);
    let hook_follow = Arc::new(move |hop: RedirectHop| {
      hops_cb.lock().unwrap().push((hop.hop, hop.status, hop.previous.len()));
      Box::pin(async { Ok(RedirectAction::follow()) }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<RedirectAction, HttpError>> + Send>>
    });
    let r_hook = http.get(origin_a.url_for("/cred-start")).on_redirect(hook_follow).send().await.unwrap();
    assert_eq!(r_hook.text().await.unwrap(), "reached-b");
    assert_eq!(*hops_seen.lock().unwrap(), vec![(1, 302, 1), (2, 302, 2)]);

    let hook_stop = Arc::new(|_hop: RedirectHop| Box::pin(async { Ok(RedirectAction::stop()) }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<RedirectAction, HttpError>> + Send>>);
    let stopped = http.get(origin_a.url_for("/cred-start")).on_redirect(hook_stop).send().await.unwrap();
    assert_eq!(stopped.status, 302);
    assert_eq!(stopped.headers.get("location"), Some("/cred-mid"));

    let hook_err =
      Arc::new(|_hop: RedirectHop| Box::pin(async { Err(HttpError::config_error("hook-rejected")) }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<RedirectAction, HttpError>> + Send>>);
    assert_err_code_msg(&http.get(origin_a.url_for("/cred-start")).on_redirect(hook_err).send().await.unwrap_err(), HttpErrorCode::ConfigError, "hook-rejected");

    // 5. Streaming body limits enforced after first-hop and multi-hop redirects.
    let err_first = http.get(origin_a.url_for("/limit-first")).max_body_bytes(10).send().await.unwrap().bytes().await.unwrap_err();
    assert_err_code(&err_first, HttpErrorCode::DecodeError);
    let err_multi = http.get(origin_a.url_for("/limit-multi")).max_body_bytes(10).send().await.unwrap().bytes().await.unwrap_err();
    assert_err_code(&err_multi, HttpErrorCode::DecodeError);
    let ok_multi = http.get(origin_a.url_for("/limit-ok-multi")).max_body_bytes(10).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(ok_multi.as_ref(), b"01234");

    ctx.fiber().dispose().await.unwrap();
  }
}

#[test]
fn config_schema_roundtrip_default_populated_and_rejects_phantoms() {
  use cordis_spec::{ConfigObject, ConfigValue};

  let schema = cordis_http::config_schema();

  // Empty object validates cleanly.
  let empty = ConfigValue::Object(ConfigObject::new());
  assert!(schema.validate(&empty).is_ok(), "empty config must validate: {:?}", schema.validate(&empty));

  // Populated proxy + headers.ops + max_decompression_ratio: 0 validate cleanly.
  let mut proxy = ConfigObject::new();
  proxy.insert("http_proxy", ConfigValue::String("http://127.0.0.1:8080".into()));
  proxy.insert("https_proxy", ConfigValue::String("http://127.0.0.1:8443".into()));
  proxy.insert("all_proxy", ConfigValue::Null);
  proxy.insert("no_proxy", ConfigValue::String("localhost,.internal".into()));

  let mut set_variant = ConfigObject::new();
  set_variant.insert("Set", ConfigValue::String("ok".into()));
  let set_op = ConfigValue::Array(vec![ConfigValue::String("x-custom".into()), ConfigValue::Object(set_variant)]);
  let omit_op = ConfigValue::Array(vec![ConfigValue::String("authorization".into()), ConfigValue::String("Omit".into())]);
  let mut headers = ConfigObject::new();
  headers.insert("ops", ConfigValue::Array(vec![set_op, omit_op]));

  let mut populated = ConfigObject::new();
  populated.insert("proxy", ConfigValue::Object(proxy));
  populated.insert("headers", ConfigValue::Object(headers));
  populated.insert("max_decompression_ratio", ConfigValue::Int(0));
  assert!(schema.validate(&ConfigValue::Object(populated)).is_ok());

  // Phantom / removed / unknown keys must be rejected by strict root schema.
  for (bad_key, bad_val) in [
    ("proxy_agent", ConfigValue::String("http://127.0.0.1:8080".into())),
    ("max_sse_event_bytes", ConfigValue::Int(1024)),
    ("no_proxy", ConfigValue::String("localhost".into())),
    ("unknown_bogus_field", ConfigValue::Bool(true)),
  ] {
    let mut bad = ConfigObject::new();
    bad.insert(bad_key, bad_val);
    let err = schema.validate(&ConfigValue::Object(bad)).expect_err(&format!("schema must reject phantom/unknown key `{bad_key}`"));
    assert!(err.path.contains(bad_key) || err.message.contains(bad_key), "unexpected schema error for `{bad_key}`: {err:?}");
  }

  #[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
  {
    // HttpConfig::default() round-trips through serde and validates against config_schema().
    let default_cfg = HttpConfig::default();
    let default_json = serde_json::to_value(&default_cfg).unwrap();
    let default_cv = crate::common::json_to_cv(&default_json);
    assert!(schema.validate(&default_cv).is_ok(), "HttpConfig::default() must validate: {:?}", schema.validate(&default_cv));
    let _rt_default: HttpConfig = serde_json::from_value(default_json).unwrap();

    // Populated HttpConfig with proxy, headers, pool tuning, and max_decompression_ratio: Some(0) round-trips & validates.
    let full = HttpConfig {
      proxy: Some(ProxyConfig { http_proxy: Some("http://127.0.0.1:8080".into()), no_proxy: Some("localhost,127.0.0.1".into()), ..ProxyConfig::default() }),
      headers: HeaderPatch::new().set("x-app", "cordis").omit("x-drop"),
      pool_idle_timeout: Some(45_000),
      pool_max_idle_per_host: Some(6),
      max_decompression_ratio: Some(0),
      ..HttpConfig::default()
    };
    let full_json = serde_json::to_value(&full).unwrap();
    let full_cv = crate::common::json_to_cv(&full_json);
    assert!(schema.validate(&full_cv).is_ok(), "populated HttpConfig must validate: {:?}", schema.validate(&full_cv));
    let rt_full: HttpConfig = serde_json::from_value(full_json).unwrap();
    let rt_proxy = rt_full.proxy.expect("proxy must survive round-trip");
    assert_eq!(rt_proxy.http_proxy.as_deref(), Some("http://127.0.0.1:8080"));
    assert_eq!(rt_proxy.no_proxy.as_deref(), Some("localhost,127.0.0.1"));
    assert_eq!(rt_full.pool_idle_timeout, Some(45_000));
    assert_eq!(rt_full.pool_max_idle_per_host, Some(6));
    assert_eq!(rt_full.max_decompression_ratio, Some(0));
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
http_test!(codec_multiframe_limits_tls_error_reset_and_stacked_budget, {
  use cordis_http::{CompressionEncoding, codec};

  // Helper: build an unsized streaming zstd frame (no frame content size header).
  let zstd_unsized = |data: &[u8]| -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    std::io::Write::write_all(&mut enc, data).unwrap();
    enc.finish().unwrap()
  };

  // 1. Multi-frame zstd (unsized) and multi-frame gzip decode cleanly.
  let mut multi_zstd = Vec::new();
  let mut multi_gzip = Vec::new();
  let mut expected = Vec::new();
  for i in 0..5u8 {
    let part = format!("frame-{i}:payload;").into_bytes();
    multi_zstd.extend_from_slice(&zstd_unsized(&part));
    multi_gzip.extend_from_slice(&codec::compress_bytes(CompressionEncoding::Gzip, &part).unwrap());
    expected.extend_from_slice(&part);
  }
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &multi_zstd, None, None).unwrap(), expected);
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &multi_gzip, None, None).unwrap(), expected);

  // 2. Empty-frame flood (> 8 empty frames) rejected in both decompress_bytes and streaming HTTP.
  let empty_zstd_frame = zstd_unsized(b"");
  let empty_gzip_frame = codec::compress_bytes(CompressionEncoding::Gzip, b"").unwrap();
  let mut flood_empty_zstd = Vec::new();
  let mut flood_empty_gzip = Vec::new();
  for _ in 0..9 {
    flood_empty_zstd.extend_from_slice(&empty_zstd_frame);
    flood_empty_gzip.extend_from_slice(&empty_gzip_frame);
  }
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &flood_empty_zstd, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &flood_empty_gzip, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));

  // 3. Total frame count flood (> 64 frames) rejected in both decompress_bytes and streaming HTTP.
  let one_zstd = zstd_unsized(b"a");
  let one_gzip = codec::compress_bytes(CompressionEncoding::Gzip, b"a").unwrap();
  let mut flood_frames_zstd = Vec::new();
  let mut flood_frames_gzip = Vec::new();
  for _ in 0..65 {
    flood_frames_zstd.extend_from_slice(&one_zstd);
    flood_frames_gzip.extend_from_slice(&one_gzip);
  }
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &flood_frames_zstd, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &flood_frames_gzip, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));

  // 4. Truncated zstd frame errors cleanly and thread-local decoder resets without state/data leak.
  let valid_a = zstd_unsized(b"first-valid-secret-payload");
  let truncated = &valid_a[..valid_a.len() / 2];
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, truncated, None, None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  let valid_b = zstd_unsized(b"clean-after-reset");
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &valid_b, None, None).unwrap(), b"clean-after-reset");

  // 5. Streaming HTTP checks: empty-frame flood, >64 frame flood, stacked intermediate budget, and reactor responsiveness.
  let flood_empty_zstd_srv = flood_empty_zstd.clone();
  let flood_frames_zstd_srv = flood_frames_zstd.clone();
  let multi_zstd_srv = multi_zstd.clone();
  let inner_zeros = vec![0u8; 64 * 1024];
  let inner_zstd = codec::compress_bytes(CompressionEncoding::Zstd, &inner_zeros).unwrap();
  let stacked_wire = codec::compress_bytes(CompressionEncoding::Gzip, &inner_zstd).unwrap();

  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/empty-flood" => (200, vec![("Content-Encoding".into(), "zstd".into())], flood_empty_zstd_srv.clone()),
    "/frame-flood" => (200, vec![("Content-Encoding".into(), "zstd".into())], flood_frames_zstd_srv.clone()),
    "/stacked-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], stacked_wire.clone()),
    "/multi-ok" => (200, vec![("Content-Encoding".into(), "zstd".into())], multi_zstd_srv.clone()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (ctx, http) = http_with_base(server.url());

  assert_eq!(http.get("/empty-flood").send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(http.get("/frame-flood").send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::DecodeError));
  assert_eq!(http.get("/stacked-bomb").max_body_bytes(8 * 1024).send().await.unwrap().bytes().await.unwrap_err().code(), Some(HttpErrorCode::DecodeError));

  // Verify reactor responsiveness during multi-frame streaming decompression on current_thread.
  let ticked = Arc::new(AtomicUsize::new(0));
  let ticked_bg = Arc::clone(&ticked);
  let bg = tokio::spawn(async move {
    tokio::task::yield_now().await;
    ticked_bg.fetch_add(1, Ordering::SeqCst);
  });
  let got = http.get("/multi-ok").send().await.unwrap().bytes().await.unwrap();
  bg.await.unwrap();
  assert_eq!(got.as_ref(), expected.as_slice());
  assert_eq!(ticked.load(Ordering::SeqCst), 1);

  ctx.fiber().dispose().await.unwrap();
});

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn zstd_forged_frame_content_size_rejected_without_abort_and_large_valid_frames_decode() {
  use cordis_http::{CompressionEncoding, codec};
  // Build a forged single-segment Zstd frame with an 8-byte Frame_Content_Size (FHD = 0xE0):
  // 4-byte magic + 1-byte FHD + 8-byte FCS + 3-byte empty last raw block = 16 bytes (plus 14-byte truncated variant).
  let make_forged_frame = |claimed_size: u64, truncated: bool| -> Vec<u8> {
    let mut frame = Vec::with_capacity(16);
    frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xE0]);
    frame.extend_from_slice(&claimed_size.to_le_bytes());
    if truncated {
      frame.push(0x01);
    } else {
      frame.extend_from_slice(&[0x01, 0x00, 0x00]);
    }
    frame
  };

  for claimed in [u64::MAX, usize::MAX as u64, isize::MAX as u64, 1u64 << 30] {
    for truncated in [false, true] {
      let frame = make_forged_frame(claimed, truncated);
      assert_eq!(frame.len(), if truncated { 14 } else { 16 });
      // Unbounded configuration must fall back safely and return DecodeError without panicking/aborting.
      let err_unbounded = codec::decompress_bytes(CompressionEncoding::Zstd, &frame, None, None).unwrap_err();
      assert_eq!(err_unbounded.code(), Some(HttpErrorCode::DecodeError));
      // Bounded by max_body or max_ratio must also reject with DecodeError.
      let err_body = codec::decompress_bytes(CompressionEncoding::Zstd, &frame, Some(1024), None).unwrap_err();
      assert_eq!(err_body.code(), Some(HttpErrorCode::DecodeError));
      let err_ratio = codec::decompress_bytes(CompressionEncoding::Zstd, &frame, None, Some(10)).unwrap_err();
      assert_eq!(err_ratio.code(), Some(HttpErrorCode::DecodeError));
    }
  }

  // Valid single-frame Zstd payloads both <= 256 KiB (fast path) and > 256 KiB (streaming fallback) decode accurately.
  for size in [16 * 1024usize, 256 * 1024usize, 300 * 1024usize] {
    let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let compressed = codec::compress_bytes(CompressionEncoding::Zstd, &payload).unwrap();
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &compressed, None, None).unwrap(), payload);
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Zstd, &compressed, Some(size), None).unwrap(), payload);
    let over = codec::decompress_bytes(CompressionEncoding::Zstd, &compressed, Some(size - 1), None).unwrap_err();
    assert_eq!(over.code(), Some(HttpErrorCode::DecodeError));
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn deflate_exact_limit_with_trailing_empty_blocks_succeeds_and_rejects_overflow_or_truncation() {
  use cordis_http::{CompressionEncoding, codec};
  let deflate_with_trailing_empty_blocks = |payload: &[u8], zlib_header: bool, empty_blocks: usize, finish: bool| -> Vec<u8> {
    let mut comp = flate2::Compress::new(flate2::Compression::default(), zlib_header);
    let mut out = Vec::new();
    let mut step = |inp: &[u8], flush: flate2::FlushCompress| {
      let mut in_pos = 0usize;
      loop {
        if out.len() == out.capacity() {
          out.reserve(out.capacity().max(256));
        }
        let before_in = comp.total_in();
        let st = comp.compress_vec(&inp[in_pos..], &mut out, flush).unwrap();
        in_pos += (comp.total_in() - before_in) as usize;
        if flush == flate2::FlushCompress::Finish {
          if st == flate2::Status::StreamEnd {
            break;
          }
        } else if in_pos >= inp.len() && out.len() < out.capacity() {
          break;
        }
      }
    };
    step(payload, flate2::FlushCompress::Sync);
    for _ in 0..empty_blocks {
      step(&[], flate2::FlushCompress::Sync);
    }
    if finish {
      step(&[], flate2::FlushCompress::Finish);
    }
    out
  };

  const LIMIT: usize = 4096;
  let payload: Vec<u8> = (0..LIMIT).map(|i| ((i * 17 + 3) % 251) as u8).collect();
  let mut payload_plus_one = payload.clone();
  payload_plus_one.push(b'X');

  for zlib_header in [false, true] {
    // 1. Valid exact-limit stream with multiple trailing empty blocks succeeds.
    let exact = deflate_with_trailing_empty_blocks(&payload, zlib_header, 4, true);
    assert_eq!(codec::decompress_bytes(CompressionEncoding::Deflate, &exact, Some(LIMIT), None).unwrap(), payload);

    // 2. Limit + 1 stream with trailing empty blocks fails with budget DecodeError.
    let over = deflate_with_trailing_empty_blocks(&payload_plus_one, zlib_header, 4, true);
    let over_err = codec::decompress_bytes(CompressionEncoding::Deflate, &over, Some(LIMIT), None).unwrap_err();
    assert_eq!(over_err.code(), Some(HttpErrorCode::DecodeError));
    assert!(over_err.message().contains("max_body_bytes"), "unexpected error: {over_err}");

    // 3. Truncated exact-limit stream (missing final block / Adler-32) fails cleanly without hanging.
    let truncated = deflate_with_trailing_empty_blocks(&payload, zlib_header, 4, false);
    let trunc_err = codec::decompress_bytes(CompressionEncoding::Deflate, &truncated, Some(LIMIT), None).unwrap_err();
    assert_eq!(trunc_err.code(), Some(HttpErrorCode::DecodeError));
  }

  // 4. Gzip exact-limit stream with trailing empty deflate blocks also succeeds and rejects truncation.
  let raw_body = deflate_with_trailing_empty_blocks(&payload, false, 4, true);
  let mut crc = flate2::Crc::new();
  crc.update(&payload);
  let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
  gz.extend_from_slice(&raw_body);
  gz.extend_from_slice(&crc.sum().to_le_bytes());
  gz.extend_from_slice(&crc.amount().to_le_bytes());
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, &gz, Some(LIMIT), None).unwrap(), payload);
  let gz_trunc = &gz[..gz.len() - 9];
  assert_eq!(codec::decompress_bytes(CompressionEncoding::Gzip, gz_trunc, Some(LIMIT), None).unwrap_err().code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
http_test!(stacked_decompression_per_layer_budget_and_bombs, {
  use cordis_http::{CompressionEncoding, codec};

  // Deterministic incompressible 96 KiB payload (> 64 KiB ratio floor) so each stacked layer emits ~96 KiB.
  let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
  let payload: Vec<u8> = (0..(96 * 1024))
    .map(|_| {
      state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
      (state >> 56) as u8
    })
    .collect();

  // 2-layer stacked response: Content-Encoding: deflate, gzip
  let l1_2 = codec::compress_bytes(CompressionEncoding::Deflate, &payload).unwrap();
  let wire_2 = codec::compress_bytes(CompressionEncoding::Gzip, &l1_2).unwrap();
  assert!(wire_2.len() >= l1_2.len() && wire_2.len() >= payload.len());
  let tight_body_2 = wire_2.len() + 64;

  // 4-layer stacked response: Content-Encoding: gzip, deflate, zstd, gzip
  let l1_4 = codec::compress_bytes(CompressionEncoding::Gzip, &payload).unwrap();
  let l2_4 = codec::compress_bytes(CompressionEncoding::Deflate, &l1_4).unwrap();
  let l3_4 = codec::compress_bytes(CompressionEncoding::Zstd, &l2_4).unwrap();
  let wire_4 = codec::compress_bytes(CompressionEncoding::Gzip, &l3_4).unwrap();
  let tight_body_4 = [payload.len(), l1_4.len(), l2_4.len(), l3_4.len(), wire_4.len()].into_iter().max().unwrap() + 64;

  // Outer-layer bomb: gzip expands ~200B wire into 128 KiB (a valid zstd skippable frame + tiny zstd frame "ok").
  let mut outer_inner = Vec::with_capacity(128 * 1024 + 32);
  outer_inner.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
  outer_inner.extend_from_slice(&(128 * 1024u32).to_le_bytes());
  outer_inner.resize(8 + 128 * 1024, 0u8);
  outer_inner.extend_from_slice(&codec::compress_bytes(CompressionEncoding::Zstd, b"ok").unwrap());
  let outer_bomb_wire = codec::compress_bytes(CompressionEncoding::Gzip, &outer_inner).unwrap();
  assert!(outer_bomb_wire.len() < 4 * 1024);

  // Inner-layer bomb: outer gzip output is tiny (~30B), inner zstd expands to 128 KiB.
  let inner_bomb_zstd = codec::compress_bytes(CompressionEncoding::Zstd, &vec![0u8; 128 * 1024]).unwrap();
  let inner_bomb_wire = codec::compress_bytes(CompressionEncoding::Gzip, &inner_bomb_zstd).unwrap();
  assert!(inner_bomb_wire.len() < 4 * 1024);

  let wire_2_srv = wire_2.clone();
  let wire_4_srv = wire_4.clone();
  let outer_bomb_srv = outer_bomb_wire.clone();
  let inner_bomb_srv = inner_bomb_wire.clone();
  let server = spawn_http_sync(move |req| match req.path.as_str() {
    "/stacked-2" => (200, vec![("Content-Encoding".into(), "deflate, gzip".into())], wire_2_srv.clone()),
    "/stacked-4" => (200, vec![("Content-Encoding".into(), "gzip, deflate, zstd, gzip".into())], wire_4_srv.clone()),
    "/outer-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], outer_bomb_srv.clone()),
    "/inner-bomb" => (200, vec![("Content-Encoding".into(), "zstd, gzip".into())], inner_bomb_srv.clone()),
    _ => status_resp(404, Vec::new()),
  })
  .await;
  let (ctx, http) = http_with_base(server.url());

  // Valid 2-layer stacked response succeeds under tight max_body_bytes and max_decompression_ratio = 1.
  let got_2 = http.get("/stacked-2").max_body_bytes(tight_body_2).max_decompression_ratio(1).send().await.unwrap().bytes().await.unwrap();
  assert_eq!(got_2.as_ref(), payload.as_slice());

  // Valid 4-layer stacked response succeeds under tight max_body_bytes and max_decompression_ratio = 2.
  let got_4 = http.get("/stacked-4").max_body_bytes(tight_body_4).max_decompression_ratio(2).send().await.unwrap().bytes().await.unwrap();
  assert_eq!(got_4.as_ref(), payload.as_slice());

  // Outer-layer stacked bomb fails on both max_body_bytes and max_decompression_ratio.
  let err_outer_body = http.get("/outer-bomb").max_body_bytes(16 * 1024).max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err_outer_body.code(), Some(HttpErrorCode::DecodeError));
  let err_outer_ratio = http.get("/outer-bomb").max_body_bytes(512 * 1024).max_decompression_ratio(10).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err_outer_ratio.code(), Some(HttpErrorCode::DecodeError));

  // Inner-layer stacked bomb fails on both max_body_bytes and max_decompression_ratio.
  let err_inner_body = http.get("/inner-bomb").max_body_bytes(16 * 1024).max_decompression_ratio(0).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err_inner_body.code(), Some(HttpErrorCode::DecodeError));
  let err_inner_ratio = http.get("/inner-bomb").max_body_bytes(512 * 1024).max_decompression_ratio(10).send().await.unwrap().bytes().await.unwrap_err();
  assert_eq!(err_inner_ratio.code(), Some(HttpErrorCode::DecodeError));

  ctx.fiber().dispose().await.unwrap();
});

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn codec_decompression_buffer_growth_capped_and_hostile_payloads_rejected() {
  use cordis_http::{CompressionEncoding, codec};

  // Use a non-power-of-two limit so exponential Vec::reserve doubling would overshoot.
  let limit = 16 * 1024 + 137;
  let exact_payload = vec![b'A'; limit];
  let over_by_one = vec![b'A'; limit + 1];
  let bomb_payload = vec![0u8; 256 * 1024];

  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let compressed_exact = codec::compress_bytes(enc, &exact_payload).unwrap();
    let out = codec::decompress_bytes(enc, &compressed_exact, Some(limit), Some(0)).unwrap();
    assert_eq!(out, exact_payload, "exact-limit payload must round-trip for {enc:?}");
    assert!(out.capacity() <= limit, "{enc:?} output capacity {} exceeded max_body_bytes {limit}", out.capacity());

    for (label, oversized) in [("limit+1", &over_by_one), ("256KiB bomb", &bomb_payload)] {
      let compressed_over = codec::compress_bytes(enc, oversized).unwrap();
      let err = codec::decompress_bytes(enc, &compressed_over, Some(limit), Some(0)).unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError), "{enc:?} {label} must fail with DecodeError");
      assert!(err.message().contains("decompressed body exceeded max_body_bytes"), "{enc:?} {label} unexpected error: {err:?}");
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
fn decompression_offload_uses_output_expansion_not_only_input_size() {
  use cordis_http::{CompressionEncoding, FetchFuture, HttpHeaders, HttpResponse, HttpTransport, codec};
  use std::sync::mpsc as std_mpsc;

  let small_payload = vec![b's'; 1024];
  let large_payload = vec![0u8; 128 * 1024];
  let small_gz = codec::compress_bytes(CompressionEncoding::Gzip, &small_payload).unwrap();
  let large_gz = codec::compress_bytes(CompressionEncoding::Gzip, &large_payload).unwrap();
  assert!(small_gz.len() < 8 * 1024);
  assert!(large_gz.len() < 8 * 1024, "high-ratio payload must stay below 8 KiB compressed (got {})", large_gz.len());

  struct MockCompressedTransport {
    small_gz: Vec<u8>,
    large_gz: Vec<u8>,
  }
  impl HttpTransport for MockCompressedTransport {
    fn fetch(&self, url: Url, _init: FetchInit) -> FetchFuture {
      let body = match url.path() {
        "/small-buf" => (self.small_gz.clone(), false),
        "/large-buf" => (self.large_gz.clone(), false),
        "/large-stream" => (self.large_gz.clone(), true),
        _ => (Vec::new(), false),
      };
      Box::pin(async move {
        let mut headers = HttpHeaders::new();
        headers.set("content-encoding", "gzip");
        if body.1 {
          let bytes = cordis_http::Bytes::from(body.0);
          let stream = futures_util::stream::once(async move { Ok(bytes) });
          Ok(HttpResponse::streaming(200, "OK", stream).with_url(url.to_string()).with_headers(headers))
        } else {
          Ok(HttpResponse::new(200, "OK", body.0).with_url(url.to_string()).with_headers(headers))
        }
      })
    }
  }

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
  rt.block_on(async move {
    let transport = Arc::new(MockCompressedTransport { small_gz, large_gz });
    let (ctx, http) = http_with_transport(HttpConfig::new().max_decompression_ratio(0), transport);

    // Hold the sole blocking worker thread.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std_mpsc::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || {
      let _ = entered_tx.send(());
      let _ = release_rx.recv();
    });
    timed(entered_rx, "blocking worker must start").await.unwrap();

    // 1. Small compressed + small expanded payload stays on the inline fast path even while the blocking pool is saturated.
    let small_got = timed(async { http.get("http://codec.test/small-buf").send().await.unwrap().bytes().await.unwrap() }, "small expanded payload must decompress inline").await;
    assert_eq!(small_got.as_ref(), small_payload.as_slice());

    // 2. Small compressed (< 8 KiB) + large expanded (128 KiB) payloads must offload to the blocking pool
    //    for both buffered and streaming responses, so they remain pending until the blocking worker is released.
    let large_buf_fut = async { http.get("http://codec.test/large-buf").send().await.unwrap().bytes().await.unwrap() };
    let large_stream_fut = async { http.get("http://codec.test/large-stream").send().await.unwrap().bytes().await.unwrap() };
    tokio::pin!(large_buf_fut);
    tokio::pin!(large_stream_fut);

    let mut both_pending = true;
    for _ in 0..8 {
      tokio::select! {
        biased;
        _ = &mut large_buf_fut => { both_pending = false; break; }
        _ = &mut large_stream_fut => { both_pending = false; break; }
        _ = tokio::task::yield_now() => {}
      }
    }
    assert!(both_pending, "high-ratio payloads expanding past inline cap must offload to blocking pool");

    // Release the blocking thread and verify both offloaded responses complete with the full 128 KiB payload.
    release_tx.send(()).unwrap();
    blocker.await.unwrap();
    let got_buf = timed(large_buf_fut, "offloaded buffered response must complete").await;
    let got_stream = timed(large_stream_fut, "offloaded streaming response must complete").await;
    assert_eq!(got_buf.as_ref(), large_payload.as_slice());
    assert_eq!(got_stream.as_ref(), large_payload.as_slice());

    ctx.fiber().dispose().await.unwrap();
  });
}
