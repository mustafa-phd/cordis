mod error {
  use std::sync::Arc;

  use cordis_http::config::{from_postcard_bytes, to_postcard_bytes};
  use cordis_http::{HttpError, HttpErrorCode, HttpErrorMeta};

  #[test]
  fn error_code_as_str_and_retryability() {
    assert_eq!(HttpErrorCode::Timeout.as_str(), "TIMEOUT");
    assert_eq!(HttpErrorCode::StatusError.as_str(), "STATUS_ERROR");
    assert_eq!(HttpErrorCode::NetworkError.as_str(), "NETWORK_ERROR");
    assert_eq!(HttpErrorCode::ConfigError.as_str(), "CONFIG_ERROR");
    assert_eq!(HttpErrorCode::DecodeError.as_str(), "DECODE_ERROR");
    assert_eq!(HttpErrorCode::RedirectError.as_str(), "REDIRECT_ERROR");
    assert_eq!(HttpErrorCode::Aborted.as_str(), "ABORTED");

    assert!(HttpErrorCode::Timeout.is_retryable());
    assert!(HttpErrorCode::NetworkError.is_retryable());
    assert!(!HttpErrorCode::StatusError.is_retryable());
    assert!(!HttpErrorCode::ConfigError.is_retryable());
    assert!(!HttpErrorCode::DecodeError.is_retryable());
    assert!(!HttpErrorCode::RedirectError.is_retryable());
    assert!(!HttpErrorCode::Aborted.is_retryable());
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
}

mod retry {
  use std::collections::BTreeSet;
  use std::time::Duration;

  use cordis_http::config::RetryConfig;
  use cordis_http::{ResolvedRetryPolicy, compute_backoff_delay, compute_backoff_delay_with_random, resolve_retry_policy};

  fn test_policy(delay: u64, max_delay: u64, backoff_factor: f64, jitter: bool) -> ResolvedRetryPolicy {
    resolve_retry_policy(&RetryConfig {
      max_retries: Some(5),
      delay: Some(delay),
      max_delay: Some(max_delay),
      backoff_factor: Some(backoff_factor),
      jitter: Some(jitter),
      methods: None,
      status_codes: None,
    })
  }

  #[test]
  fn jitter_defaults_to_true_and_can_be_disabled() {
    let default_policy =
      resolve_retry_policy(&RetryConfig { max_retries: Some(2), delay: Some(100), max_delay: Some(1000), backoff_factor: Some(2.0), jitter: None, methods: None, status_codes: None });
    assert!(default_policy.jitter);

    let no_jitter = test_policy(100, 500, 2.0, false);
    assert!(!no_jitter.jitter);
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, 0, 0.0), Duration::from_millis(100));
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, 0, 1.0), Duration::from_millis(100));
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, 1, 0.0), Duration::from_millis(200));
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, 2, 0.0), Duration::from_millis(400));
    assert_eq!(compute_backoff_delay_with_random(&no_jitter, 3, 0.0), Duration::from_millis(500));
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
}

#[cfg(not(target_arch = "wasm32"))]
mod lru {
  use cordis_http::LruCache;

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
}

mod ssrf {
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  use cordis_http::ssrf::*;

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
      "64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::93.184.216.34", "64:ff9b:1::1", "64:ff9b:1:abcd::127.0.0.1", "2002:7f00:0001::1", "2002:a9fe:a9fe::1", "2002:5db8:d822::1",
      "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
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
  fn is_loopback_and_is_blocked_ip_only_exempt_native_loopback() {
    for raw in ["127.0.0.1", "127.0.1.1", "127.255.255.254", "::1"] {
      let ip: IpAddr = raw.parse().unwrap();
      assert!(is_loopback_ip(ip), "expected native loopback: {ip}");
      assert!(is_blocked_ip(ip, false), "loopback must be blocked when allow_loopback=false: {ip}");
      assert!(!is_blocked_ip(ip, true), "native loopback must be allowed when allow_loopback=true: {ip}");
    }

    for raw in [
      "::ffff:127.0.0.1", "::127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001::1", "0.0.0.0", "10.0.0.1", "100.64.0.1", "169.254.169.254", "172.16.0.1",
      "192.168.1.1", "::", "fc00::1", "fe80::1", "fec0::1",
    ] {
      let ip: IpAddr = raw.parse().unwrap();
      assert!(!is_loopback_ip(ip), "must not be native loopback: {ip}");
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

  #[cfg(not(target_arch = "wasm32"))]
  mod cache_tests {
    use std::time::Duration;

    use super::*;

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
  }
}

mod headers_delta {
  use std::collections::BTreeMap;

  use cordis_http::HttpHeaders;
  use cordis_http::config::{from_postcard_bytes, to_postcard_bytes};

  #[test]
  fn shared_arc_delta_overlay_set_append_remove_eq_and_serde() {
    let mut base = HttpHeaders::new();
    base.set("X-Base", "v1");
    base.append("X-Multi", "a");
    base.set("X-Remove", "gone");
    base.set("X-Keep", "stay");

    let shared_ref = base.clone();
    let mut overlay = base.clone();

    // Mutating overlay while shared must not affect base or shared_ref.
    overlay.set("X-Base", "v2");
    overlay.append("X-Multi", "b");
    assert_eq!(overlay.remove("X-Remove"), Some(vec!["gone".to_owned()]));
    assert_eq!(overlay.remove("X-Remove"), None);
    assert_eq!(overlay.remove("X-Nonexistent"), None);
    overlay.set("X-Added", "new");
    overlay.append("X-New-Multi", "m1");
    overlay.append("X-New-Multi", "m2");
    assert_eq!(overlay.remove("X-New-Multi"), Some(vec!["m1".to_owned(), "m2".to_owned()]));
    assert_eq!(overlay.remove("X-New-Multi"), None);

    // Base remains completely unchanged.
    assert_eq!(base, shared_ref);
    assert_eq!(base.len(), 4);
    assert_eq!(base.get("x-base"), Some("v1"));
    assert_eq!(base.get_all("x-multi"), &["a".to_owned()]);
    assert!(base.contains("x-remove"));
    assert!(!base.contains("x-added"));

    // Overlay reflects all delta mutations and tombstones.
    assert_eq!(overlay.len(), 4);
    assert!(!overlay.is_empty());
    assert_eq!(overlay.get("X-Base"), Some("v2"));
    assert_eq!(overlay.get_all("X-Multi"), &["a".to_owned(), "b".to_owned()]);
    assert!(!overlay.contains("x-remove"));
    assert_eq!(overlay.get("x-remove"), None);
    assert!(overlay.get_all("x-remove").is_empty());
    assert_eq!(overlay.get("x-added"), Some("new"));
    assert_eq!(overlay.get("x-keep"), Some("stay"));

    // Re-appending a tombstoned key starts fresh without base value.
    overlay.append("X-Remove", "reborn");
    assert_eq!(overlay.get_all("x-remove"), &["reborn".to_owned()]);
    assert_eq!(overlay.len(), 5);
    assert_eq!(overlay.remove("x-remove"), Some(vec!["reborn".to_owned()]));
    assert_eq!(overlay.len(), 4);

    // Equivalence with a freshly constructed flat HttpHeaders.
    let mut flat = HttpHeaders::new();
    flat.set("x-base", "v2");
    flat.append("x-multi", "a");
    flat.append("x-multi", "b");
    flat.set("x-keep", "stay");
    flat.set("x-added", "new");
    assert_eq!(overlay, flat);
    assert_eq!(flat, overlay);

    let mut overlay_items: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in overlay.iter() {
      overlay_items.entry(k.to_owned()).or_default().push(v.to_owned());
    }
    let mut flat_items: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in flat.iter() {
      flat_items.entry(k.to_owned()).or_default().push(v.to_owned());
    }
    assert_eq!(overlay_items, flat_items);

    // JSON & postcard round-trips materialize the exact live entries without tombstones.
    let json = serde_json::to_string(&overlay).unwrap();
    assert!(!json.contains("x-remove"), "tombstoned key leaked into JSON: {json}");
    let from_json: HttpHeaders = serde_json::from_str(&json).unwrap();
    assert_eq!(from_json, overlay);
    assert_eq!(from_json, flat);

    let pc = to_postcard_bytes(&overlay).unwrap();
    let from_pc: HttpHeaders = from_postcard_bytes(&pc).unwrap();
    assert_eq!(from_pc, overlay);

    // Removing all keys leaves overlay empty.
    for k in ["x-base", "x-multi", "x-keep", "x-added"] {
      assert!(overlay.remove(k).is_some());
    }
    assert!(overlay.is_empty());
    assert_eq!(overlay.len(), 0);
    assert_eq!(overlay, HttpHeaders::new());
    assert_eq!(overlay.iter().count(), 0);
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
      for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
        let compressed = codec::compress_bytes(enc, &payload).unwrap();
        assert_eq!(codec::decompress_bytes(enc, &compressed, None, None).unwrap(), payload);
        assert!(codec::decompress_bytes(enc, &compressed, Some(1024), None).is_err());
        assert!(codec::decompress_bytes(enc, &compressed, None, Some(2)).is_err());
      }
    }
  }
}

mod response_helpers {
  use bytes::Bytes;
  use cordis_http::{HttpError, HttpErrorCode, HttpRequestMeta, HttpResponse, ResponseBody};
  use futures_util::stream;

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
    let check = |status: u16, expected: [bool; 5]| {
      let r = HttpResponse::empty(status, "");
      assert_eq!([r.is_informational(), r.is_success(), r.is_redirection(), r.is_client_error(), r.is_server_error()], expected, "status predicate mismatch for {status}");
    };

    for s in [100, 101, 199] {
      check(s, [true, false, false, false, false]);
    }
    for s in [200, 204, 299] {
      check(s, [false, true, false, false, false]);
    }
    for s in [300, 302, 399] {
      check(s, [false, false, true, false, false]);
    }
    for s in [400, 404, 499] {
      check(s, [false, false, false, true, false]);
    }
    for s in [500, 503, 599] {
      check(s, [false, false, false, false, true]);
    }
    for s in [99, 600] {
      check(s, [false, false, false, false, false]);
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
}

mod http_helpers {
  use cordis_http::{is_valid_http_field_value, mime_type_for_path};

  #[test]
  fn is_valid_http_field_value_boundaries() {
    for valid in ["", "text/plain; charset=utf-8", " ", "~", "a\tb", "\t", "café", "日本語", "obs-\u{0080}-text"] {
      assert!(is_valid_http_field_value(valid), "expected valid HTTP field value: {valid:?}");
    }
    for invalid in ["\x00", "bad\x00val", "\x08", "\x0B", "\x0C", "\x1F", "\x7F", "ok\r\nX-Injected: 1", "line1\rline2", "line1\nline2"] {
      assert!(!is_valid_http_field_value(invalid), "expected invalid HTTP field value: {invalid:?}");
    }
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
      ("", "application/octet-stream"),
    ];
    for (path, mime) in expected {
      assert_eq!(mime_type_for_path(path), mime, "unexpected MIME type for {path:?}");
    }
  }
}
