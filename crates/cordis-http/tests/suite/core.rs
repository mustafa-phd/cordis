mod unit {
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
      assert!(custom.allows_method("POST"));
      assert!(custom.allows_method("post"));
      assert!(custom.allows_method("Post"));
      assert!(custom.allows_method("VERY_LONG_CUSTOM_RETRY_METHOD"));
      assert!(custom.allows_method("very_long_custom_retry_method"));
      assert!(custom.allows_method("Very_Long_Custom_Retry_Method"));
      assert!(!custom.allows_method("GET"));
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
      let json = serde_json::to_string(&overlay).unwrap();
      assert!(!json.contains("x-remove"), "tombstoned key leaked into JSON: {json}");
      let from_json: HttpHeaders = serde_json::from_str(&json).unwrap();
      let from_pc: HttpHeaders = from_postcard_bytes(&to_postcard_bytes(&overlay).unwrap()).unwrap();
      assert_eq!((&from_json, &from_json, &from_pc), (&overlay, &flat, &overlay));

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

    #[tokio::test]
    async fn response_body_into_stream_enforces_declared_len_and_drops_upstream_on_error() {
      use std::pin::Pin;
      use std::sync::Arc;
      use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
      use std::task::{Context as TaskContext, Poll};

      use futures_util::{Stream, StreamExt};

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
      let mut body = ResponseBody::from_stream(DropTrackedStream { items: vec![Ok(Bytes::from_static(b"never-polled"))].into(), polls: Arc::clone(&polls), dropped: Arc::clone(&dropped) })
        .with_max_body_bytes(Some(5));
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

      // 4. HttpResponse::sse_stream() inherits declared Content-Length rejection.
      let mut sse_body = ResponseBody::from_stream(stream::iter(vec![Ok(Bytes::from_static(b"data: hello\n\n"))])).with_max_body_bytes(Some(4));
      sse_body.set_declared_content_length(Some(13));
      let mut sse_resp = HttpResponse::empty(200, "OK");
      sse_resp.body = sse_body;
      let mut sse = sse_resp.sse_stream();
      let sse_err = sse.next().await.expect("expected SSE error").unwrap_err();
      assert_eq!(sse_err.code(), Some(HttpErrorCode::DecodeError));
      assert!(sse.next().await.is_none(), "SSE stream must terminate after declared_len error");
    }
  }

  mod http_helpers {
    use std::borrow::Cow;

    use cordis_http::{
      HeaderPatch, HttpConfig, HttpHeaders, RetryConfig, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, mime_type_for_path, resolve_retry_policy, sanitize_header_value,
      validate_http_config, validate_http_headers,
    };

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
      for bad_val in ["ok\r\nX-Evil: 1", "ok\nX-Evil: 1", "ok\rX-Evil: 1", "nul\0byte", "del\x7fchar", "ctl\x01char", "vt\x0bchar", "ff\x0cchar"] {
        assert_eq!(validate_http_headers(&[("X-Test".into(), bad_val.into())]), Err("invalid HTTP header value"), "expected value rejection for {bad_val:?}");
      }

      // sanitize_header_value borrows valid values and strips C0/CRLF/NUL/DEL from invalid values.
      assert!(matches!(sanitize_header_value("clean\tvalue"), Cow::Borrowed("clean\tvalue")));
      assert_eq!(sanitize_header_value("a\r\nb\0c\x7fd\x01e\tf").as_ref(), "abcde\tf");

      // HttpHeaders::set_sanitized / append_sanitized drop invalid names and strip control bytes.
      let mut hdrs = HttpHeaders::new();
      hdrs.set_sanitized("Bad Name", "val");
      hdrs.append_sanitized("Bad\r\nName", "val");
      hdrs.set_sanitized("X-Safe", "v1\r\nInjected: 1\0");
      hdrs.append_sanitized("X-Safe", "v2\x7f");
      assert_eq!(hdrs.len(), 1);
      assert_eq!(hdrs.get_all("x-safe"), &["v1Injected: 1".to_owned(), "v2".to_owned()]);

      // validate_http_config rejects invalid header names/values in HttpConfig::headers.
      for bad_patch in
        [HeaderPatch::new().set("Bad:Name", "ok"), HeaderPatch::new().set("X-Test", "val\r\nX-Injected: 1"), HeaderPatch::new().append("X-Test", "val\0null"), HeaderPatch::new().omit("Bad Name")]
      {
        let cfg = HttpConfig { headers: bad_patch, ..HttpConfig::default() };
        assert!(validate_http_config(&cfg).is_err(), "validate_http_config must reject invalid header patch");
      }
    }

    #[test]
    fn retry_policy_allows_method_case_insensitive_and_long_methods() {
      let policy = resolve_retry_policy(&RetryConfig { methods: Some(vec!["get".into(), "VERY-LONG-CUSTOM-HTTP-METHOD".into()]), ..RetryConfig::default() });
      assert!(policy.allows_method("GET"));
      assert!(policy.allows_method("get"));
      assert!(policy.allows_method("GeT"));
      assert!(policy.allows_method("VERY-LONG-CUSTOM-HTTP-METHOD"));
      assert!(policy.allows_method("very-long-custom-http-method"));
      assert!(policy.allows_method("Very-Long-Custom-Http-Method"));
      assert!(!policy.allows_method("POST"));
      assert!(!policy.allows_method("very-long-other-custom-method"));
      assert!(!policy.allows_method("géT"));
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
}

#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"), not(feature = "file-url"))))]
mod feature_disabled {
  #[cfg(not(feature = "tls"))]
  mod tls_disabled {
    use std::sync::Arc;

    use cordis_core::Context;
    use cordis_http::{FetchInit, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, HttpTransport, NtexHttpTransport, NtexTransportConfig, RequestConfig, validate_http_config};
    use url::Url;

    use crate::common::spawn_http_server;

    #[test]
    fn with_tls_config_returns_config_error() {
      let err = match NtexHttpTransport::with_config(NtexTransportConfig::new().tls(HttpTlsConfig::default())) {
        Ok(_) => panic!("expected config error when tls feature is disabled"),
        Err(e) => e,
      };
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
      assert!(err.message().contains("tls"));
    }

    #[test]
    fn validate_http_config_rejects_tls_when_disabled() {
      let cfg = HttpConfig::default().with_tls(HttpTlsConfig::default());
      let err = validate_http_config(&cfg).expect_err("expected validation error");
      assert_eq!(err.path, "tls");
      assert!(err.message.contains("tls"));
    }

    #[tokio::test]
    async fn https_request_and_custom_tls_return_config_error() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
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
        .request("http://127.0.0.1:9/", RequestConfig { config: HttpConfig::default().with_tls(HttpTlsConfig::default()), ..RequestConfig::new() })
        .await
        .expect_err("Http::request with custom tls must fail when tls feature is disabled");
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    }

    #[tokio::test]
    async fn plain_http_still_succeeds_without_tls_feature() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let server = spawn_http_server(|_req| async { (200, Vec::new(), b"plain-ok".to_vec()) }).await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default()).unwrap();
      let resp = http.get(server.url_for("/hello")).send().await.expect("plain HTTP must succeed without tls");
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "plain-ok");
    }
  }

  #[cfg(not(feature = "compression"))]
  mod compression_disabled {
    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpErrorCode};

    use crate::common::spawn_http_server;

    #[tokio::test]
    async fn compressed_response_returns_decode_error_when_compression_disabled() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      for encoding in ["gzip", "deflate", "br"] {
        let server = spawn_http_server(move |_req| async move { (200, vec![("Content-Encoding".into(), encoding.into())], b"fake-compressed-bytes".to_vec()) }).await;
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
    }

    #[tokio::test]
    async fn identity_and_uncompressed_and_opt_out_pass_through_without_compression_feature() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        match req.path.as_str() {
          "/identity" => (200, vec![("Content-Encoding".into(), "identity".into())], b"plain-identity".to_vec()),
          "/raw" => (200, vec![("Content-Encoding".into(), "gzip".into())], b"raw-gzip-payload".to_vec()),
          _ => (404, Vec::new(), Vec::new()),
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default()).unwrap();
      let resp = http.get(server.url_for("/identity")).send().await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "plain-identity");

      let resp2 = http.get(server.url_for("/raw")).auto_decompress(false).send().await.unwrap();
      assert_eq!(resp2.bytes().await.unwrap().as_ref(), b"raw-gzip-payload");
    }
  }

  #[cfg(not(feature = "file-url"))]
  mod file_url_disabled {
    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpErrorCode};

    use crate::common::assert_ssrf_blocked;

    #[tokio::test]
    async fn file_url_returns_config_error_when_feature_disabled() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default()).unwrap();

      let err = http.get("file:///etc/hosts").send().await.expect_err("file:// must fail when file-url feature is disabled");
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
      assert!(err.message().contains("file-url"), "expected file-url hint, got: {}", err.message());

      let ssrf_err = http.get("file:///etc/hosts").block_private_ips(true).send().await.expect_err("file:// with block_private_ips must still fail closed with SSRF");
      assert_ssrf_blocked(&ssrf_err);
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod client_and_requests {
  mod core_parity {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use cordis_core::Service;
    use cordis_http::{
      AbortController, HeaderPatch, HttpConfig, HttpErrorCode, RedirectMode, RequestBody, RequestConfig, RetryConfig, compute_backoff_delay, merge_headers, parse_retry_after, parse_retry_after_at,
      resolve_retry_policy, resolve_url, sanitize_url,
    };
    use tokio::sync::Notify;

    use crate::common::{http_client, http_default, http_with_base, spawn_http_server, tls_cache_read_guard};

    #[tokio::test]
    async fn basic_get_post_put_patch_delete_head_and_auto_json() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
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
      let text = http.get("/text").send_decoded().await.unwrap().into_text().unwrap();
      assert_eq!(text, "hello world");

      // GET auto JSON with charset
      let json: serde_json::Value = http.get("/echo").header("X-Test", "abc").send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(json["method"], "GET");
      assert_eq!(json["path"], "/echo");
      assert_eq!(json["customHeader"], "abc");

      // GET +json suffix
      let vnd: serde_json::Value = http.get("/vnd-json").send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(vnd["ok"], true);

      // POST JSON
      let posted: serde_json::Value = http.post("/items").json(&serde_json::json!({"a": 1})).send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(posted["method"], "POST");
      assert_eq!(posted["contentType"], "application/json");
      assert_eq!(posted["body"], r#"{"a":1}"#);

      // POST form-urlencoded
      let form: serde_json::Value = http
        .post("/form")
        .body(RequestBody::Bytes { data: Bytes::from_static(b"foo=bar+baz&n=42"), content_type: Some("application/x-www-form-urlencoded".into()) })
        .send_decoded()
        .await
        .unwrap()
        .into_json()
        .unwrap();
      assert_eq!(form["contentType"], "application/x-www-form-urlencoded");
      assert_eq!(form["body"], "foo=bar+baz&n=42");

      // PUT / PATCH / DELETE
      let put: serde_json::Value = http.put("/r").body(RequestBody::text("up")).send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(put["method"], "PUT");
      assert_eq!(put["body"], "up");

      let patch: serde_json::Value = http.patch("/r").body(RequestBody::bytes(b"bin".as_slice())).send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(patch["method"], "PATCH");
      assert_eq!(patch["body"], "bin");

      let del: serde_json::Value = http.delete("/r").send_decoded().await.unwrap().into_json().unwrap();
      assert_eq!(del["method"], "DELETE");

      // HEAD returns headers
      let head_headers = http.head("/h").send_decoded().await.unwrap().into_headers().unwrap();
      assert_eq!(head_headers.get("x-head-marker"), Some("present"));
    }

    #[tokio::test]
    async fn config_merging_headers_omission_extend_and_intercept() {
      let _tls_guard = tls_cache_read_guard().await;
      // Case-insensitive header merging with nullable removal
      let base_headers = HeaderPatch::new().set("Authorization", "Bearer a").set("X-Keep", "1");

      let override_headers = HeaderPatch::new().omit("authorization").set("x-keep", "2").set("X-New", "3");

      let merged = merge_headers([&base_headers, &override_headers]);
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
    }

    #[tokio::test]
    async fn status_error_validate_status_and_sanitize_url() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        if req.path == "/404" {
          return (404, vec![("Content-Type".into(), "text/plain".into())], b"not found".to_vec());
        }
        (500, vec![], b"boom".to_vec())
      })
      .await;

      let (_ctx, http) = http_default();

      // Non-2xx returns HttpError::StatusError with sanitized URL (credentials stripped)
      let url_with_creds = server.url().replace("http://", "http://alice:supersecret@") + "/500";
      let err = http.get(&url_with_creds).send_decoded().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
      assert_eq!(err.status(), Some(500));
      let meta = err.meta();
      let meta_url = meta.url.as_deref().unwrap_or("");
      assert!(!meta_url.contains("alice"));
      assert!(!meta_url.contains("supersecret"));
      assert!(!err.to_string().contains("supersecret"));

      // Custom validate_status allows 404
      let resp = http.get(server.url_for("/404")).validate_status(|s| s == 404).send_decoded().await.unwrap().into_text().unwrap();
      assert_eq!(resp, "not found");

      // sanitize_url standalone
      assert_eq!(sanitize_url("https://user:pass@example.com:8443/a?b=1"), "https://example.com:8443/a?b=1");
    }

    #[tokio::test]
    async fn timeout_and_abort_signal() {
      let _tls_guard = tls_cache_read_guard().await;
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
      let err = http.get(&url_with_creds).timeout(100).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
      assert!(!err.meta().url.as_deref().unwrap_or("").contains("u:p"));

      // Pre-aborted signal
      let controller = AbortController::new();
      controller.abort_with_reason("cancelled early");
      let err = http.get(server.url_for("/slow")).signal(controller.signal()).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::Aborted));

      // Mid-flight abort
      let controller2 = AbortController::new();
      let signal2 = controller2.signal();
      let mid_flight_url = server.url_for("/abort-mid-flight");
      let aborter = tokio::spawn(async move {
        mid_flight_received.notified().await;
        controller2.abort_with_reason("mid-flight");
      });
      let err2 = http.get(&mid_flight_url).signal(signal2).send().await.unwrap_err();
      aborter.await.unwrap();
      assert_eq!(err2.code(), Some(HttpErrorCode::Aborted));
    }

    #[tokio::test]
    async fn redirect_follow_manual_and_error() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        if req.path == "/start" {
          return (302, vec![("Location".into(), "/dest".into())], Vec::new());
        }
        (200, vec![("Content-Type".into(), "text/plain".into())], b"arrived".to_vec())
      })
      .await;

      let (_ctx, http) = http_default();
      let start_url = server.url_for("/start");

      // Follow (default)
      let text = http.get(&start_url).send().await.unwrap().text().await.unwrap();
      assert_eq!(text, "arrived");

      // Manual
      let mut manual_cfg = RequestConfig::default().validate_status(|s| s == 302);
      manual_cfg.redirect = RedirectMode::Manual;
      let resp = http.request(&start_url, manual_cfg).await.unwrap();
      assert_eq!(resp.status, 302);
      assert_eq!(resp.headers.get("location"), Some("/dest"));

      // Error
      let err = http.get(&start_url).redirect(RedirectMode::Error).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    }

    #[tokio::test]
    async fn retry_policy_backoff_retry_after_and_live_retries() {
      let _tls_guard = tls_cache_read_guard().await;
      // Unit checks on retry helpers
      let policy =
        resolve_retry_policy(&RetryConfig { max_retries: Some(3), delay: Some(100), backoff_factor: Some(2.0), max_delay: Some(500), jitter: Some(false), status_codes: None, methods: None });
      assert_eq!(policy.max_retries, 3);
      assert_eq!(compute_backoff_delay(&policy, 0), Duration::from_millis(100));
      assert_eq!(compute_backoff_delay(&policy, 1), Duration::from_millis(200));
      assert_eq!(compute_backoff_delay(&policy, 2), Duration::from_millis(400));
      assert_eq!(compute_backoff_delay(&policy, 3), Duration::from_millis(500));

      // parse_retry_after delta-seconds and HTTP-date
      assert_eq!(parse_retry_after("12"), Some(Duration::from_secs(12)));
      assert_eq!(parse_retry_after("0"), Some(Duration::from_secs(0)));
      assert_eq!(parse_retry_after("-5"), None);
      let now = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000); // Tue, 14 Nov 2023 22:13:20 GMT
      let target = "Tue, 14 Nov 2023 22:13:25 GMT";
      assert_eq!(parse_retry_after_at(target, now), Some(Duration::from_secs(5)));

      // Live server: fails twice with 503 + Retry-After: 0, succeeds on 3rd attempt
      let attempts = Arc::new(AtomicUsize::new(0));
      let attempts_srv = Arc::clone(&attempts);
      let server = spawn_http_server(move |req| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
          let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
          if req.path == "/flaky" && n < 3 {
            return (503, vec![("Retry-After".into(), "0".into())], format!("fail {n}").into_bytes());
          }
          if req.path == "/post-fail" {
            return (503, vec![], b"unavailable".to_vec());
          }
          (200, vec![("Content-Type".into(), "text/plain".into())], format!("ok:{}:{n}", req.method).into_bytes())
        }
      })
      .await;

      let (_ctx, http) = http_client(HttpConfig {
        retry: Some(RetryConfig { max_retries: Some(3), delay: Some(10), backoff_factor: Some(1.0), max_delay: Some(50), jitter: None, status_codes: None, methods: None }),
        ..HttpConfig::default()
      });

      // GET retries and succeeds on 3rd try
      let body = http.get(server.url_for("/flaky")).send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok:GET:3");
      assert_eq!(attempts.load(Ordering::SeqCst), 3);

      // POST does not retry by default
      attempts.store(0, Ordering::SeqCst);
      let post_err = http.post(server.url_for("/post-fail")).body(RequestBody::text("x")).send_decoded().await.unwrap_err();
      assert_eq!(post_err.status(), Some(503));
      assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
  }

  mod headers_and_redirects {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_http::{HeaderPatch, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpHeaders, RedirectMode, RequestConfig, from_postcard_bytes, merge_headers, to_postcard_bytes};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    use crate::common::{TestServer, http_client, http_default, http_with_base, read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};

    fn extract_host_header(raw_head: &str) -> Option<String> {
      raw_head.split("\r\n").skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") { Some(value.trim().to_owned()) } else { None }
      })
    }

    async fn spawn_host_capture_server(resp_fn: impl Fn(&str) -> String + Send + Sync + 'static) -> (TestServer, mpsc::UnboundedReceiver<Option<String>>) {
      let (tx, rx) = mpsc::unbounded_channel();
      let resp_fn = Arc::new(resp_fn);
      let srv = spawn_raw_server(move |mut sock| {
        let (tx, resp_fn) = (tx.clone(), Arc::clone(&resp_fn));
        async move {
          let Some(head) = read_http_request_head(&mut sock).await else { return };
          let _ = tx.send(extract_host_header(&head));
          let _ = sock.write_all(resp_fn(&head).as_bytes()).await;
        }
      })
      .await;
      (srv, rx)
    }

    #[tokio::test]
    async fn multi_value_headers_patch_merge_postcard_and_transport() {
      let _tls_guard = tls_cache_read_guard().await;

      // 1. HeaderPatch::append / set / omit & HttpHeaders multi-value operations + postcard round-trip
      let patch1 = HeaderPatch::new().set("X-Trace", "first").append("Cookie", "a=1").append("Cookie", "b=2").append("Accept", "text/html").append("Accept", "application/json");
      let patch2 = HeaderPatch::new().append("cookie", "c=3").set("x-trace", "replaced").omit("x-removed");

      let encoded_patch = to_postcard_bytes(&patch1).expect("encode HeaderPatch");
      let decoded_patch: HeaderPatch = from_postcard_bytes(&encoded_patch).expect("decode HeaderPatch");
      assert_eq!(decoded_patch, patch1);

      let merged = merge_headers([&patch1, &patch2]);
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
      let roundtrip = merge_headers([&rt_patch]);
      assert_eq!(roundtrip.get_all("cookie"), &["a=1", "b=2", "c=3"]);
      assert_eq!(roundtrip.get_all("accept"), &["text/html", "application/json"]);

      // 2. End-to-end transport test: repeated request headers & repeated Set-Cookie response headers
      let server = spawn_raw_server(|mut sock| async move {
        let Some(raw_req) = read_http_request_head(&mut sock).await else {
          return;
        };
        let resp = format!(
          "HTTP/1.1 200 OK\r\n\
           Set-Cookie: s1=alpha; Path=/\r\n\
           Set-Cookie: s2=beta; HttpOnly\r\n\
           Content-Length: {}\r\n\
           Connection: close\r\n\r\n{}",
          raw_req.len(),
          raw_req
        );
        let _ = sock.write_all(resp.as_bytes()).await;
      })
      .await;

      let (ctx, http) = http_default();
      let cfg = RequestConfig::new().append_header("cookie", "k1=v1").append_header("cookie", "k2=v2").append_header("x-multi", "one").append_header("x-multi", "two");
      let resp = http.request(&server.url_for("/multi"), cfg).await.unwrap();

      assert_eq!(resp.status, 200);
      assert_eq!(resp.headers.get_all("set-cookie"), &["s1=alpha; Path=/", "s2=beta; HttpOnly"]);
      assert_eq!(resp.headers.get("set-cookie"), Some("s1=alpha; Path=/"));

      let echoed = resp.text().await.unwrap();
      let lower_echoed = echoed.to_ascii_lowercase();
      assert!(lower_echoed.contains("k1=v1") && lower_echoed.contains("k2=v2"), "expected both cookie values in request: {echoed}");
      assert!(lower_echoed.contains("x-multi: one") && lower_echoed.contains("x-multi: two"), "expected both x-multi headers in request: {echoed}");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn direct_fetch_rejects_invalid_headers_with_config_error() {
      let _tls_guard = tls_cache_read_guard().await;
      let (ctx, http) = http_default();

      // Direct fetch: invalid header name
      let bad_name_err = http.request("http://127.0.0.1:1/test", RequestConfig::new().header("X-Bad Name", "ok")).await.unwrap_err();
      assert_eq!(bad_name_err.code(), Some(HttpErrorCode::ConfigError));

      // Direct fetch: invalid header value (CRLF injection)
      let bad_val_err = http.request("http://127.0.0.1:1/test", RequestConfig::new().header("X-Test", "ok\r\nX-Injected: 1")).await.unwrap_err();
      assert_eq!(bad_val_err.code(), Some(HttpErrorCode::ConfigError));

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn direct_fetch_honors_keep_alive_false_with_connection_close() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_raw_server(|mut sock| async move {
        let Some(head) = read_http_request_head(&mut sock).await else {
          return;
        };
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", head.len(), head);
        let _ = sock.write_all(resp.as_bytes()).await;
      })
      .await;

      let (ctx, http) = http_client(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });

      let echoed1 = http.get(server.url_for("/close-default")).send().await.unwrap().text().await.unwrap();
      assert!(echoed1.to_ascii_lowercase().contains("connection: close"), "expected Connection: close when keep_alive=Some(false), got:\n{echoed1}");

      // Explicit Connection: keep-alive header is not overridden with Connection: close.
      let echoed2 = http.get(server.url_for("/explicit-conn")).header("Connection", "keep-alive").send().await.unwrap().text().await.unwrap();
      assert!(!echoed2.to_ascii_lowercase().contains("connection: close"), "expected explicit Connection header not to be overridden with close, got:\n{echoed2}");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn head_validates_status_by_default_and_respects_custom_validator() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        assert_eq!(req.method, "HEAD");
        match req.path.as_str() {
          "/ok" => (200, vec![("X-Head-Status".into(), "ok".into())], Vec::new()),
          "/missing" => (404, vec![("X-Head-Status".into(), "missing".into())], Vec::new()),
          "/boom" => (500, vec![("X-Head-Status".into(), "boom".into())], Vec::new()),
          _ => (204, vec![], Vec::new()),
        }
      })
      .await;

      let (_ctx, http) = http_with_base(server.url());

      // 2xx succeeds and returns headers.
      let ok_headers = http.head("/ok").send_decoded().await.unwrap().into_headers().unwrap();
      assert_eq!(ok_headers.get("x-head-status"), Some("ok"));

      // 4xx fails with StatusError by default.
      let err_404 = http.head("/missing").send_decoded().await.unwrap_err();
      assert_eq!(err_404.code(), Some(HttpErrorCode::StatusError));
      assert_eq!(err_404.status(), Some(404));

      // 5xx fails with StatusError by default.
      let err_500 = http.head("/boom").send_decoded().await.unwrap_err();
      assert_eq!(err_500.code(), Some(HttpErrorCode::StatusError));
      assert_eq!(err_500.status(), Some(500));

      // Custom validate_status override allows 4xx and 5xx and returns headers.
      let headers_404 = http.head("/missing").validate_status(|s| s == 404).send_decoded().await.unwrap().into_headers().unwrap();
      assert_eq!(headers_404.get("x-head-status"), Some("missing"));

      let headers_500 = http.head("/boom").validate_status(|s| s == 500).send_decoded().await.unwrap().into_headers().unwrap();
      assert_eq!(headers_500.get("x-head-status"), Some("boom"));
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_caller_host_on_direct_path() {
      let _tls_guard = tls_cache_read_guard().await;
      let (target_server, mut target_rx) =
        spawn_host_capture_server(|head| format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len())).await;
      let target_port = target_server.port();
      let target_host = format!("127.0.0.1:{target_port}");
      let (origin_server, mut origin_rx) =
        spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;

      let (ctx, http) = http_default();
      let resp = http.request(&origin_server.url_for("/start"), RequestConfig::new().header("HoSt", "spoofed.direct.test")).await.unwrap();
      assert_eq!(resp.status, 200);
      let _ = resp.text().await.unwrap();

      assert_eq!(origin_rx.recv().await.unwrap().as_deref(), Some("spoofed.direct.test"));
      assert_eq!(target_rx.recv().await.unwrap().as_deref(), Some(target_host.as_str()));
      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_caller_host_on_cascade_path() {
      let _tls_guard = tls_cache_read_guard().await;
      let (target_server, mut target_rx) =
        spawn_host_capture_server(|head| format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len())).await;
      let target_port = target_server.port();
      let target_host = format!("127.0.0.1:{target_port}");
      let (origin_server, mut origin_rx) =
        spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/cascade-final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;

      let (ctx, http) = http_default();
      let cascade_hits = Arc::new(AtomicUsize::new(0));
      let cascade_hits_clone = Arc::clone(&cascade_hits);
      let _hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
          move |_payload, next| {
            let hits = Arc::clone(&cascade_hits_clone);
            Box::pin(async move {
              hits.fetch_add(1, Ordering::SeqCst);
              next().await
            })
          },
          cordis_core::EventOptions::default(),
        )
        .unwrap();

      let resp = http.request(&origin_server.url_for("/cascade-start"), RequestConfig::new().header("Host", "spoofed.cascade.test")).await.unwrap();
      assert_eq!(resp.status, 200);
      let _ = resp.text().await.unwrap();

      assert_eq!(cascade_hits.load(Ordering::SeqCst), 1);
      assert_eq!(origin_rx.recv().await.unwrap().as_deref(), Some("spoofed.cascade.test"));
      assert_eq!(target_rx.recv().await.unwrap().as_deref(), Some(target_host.as_str()));
      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn multi_hop_cross_origin_redirect_chain_does_not_reintroduce_original_host() {
      let _tls_guard = tls_cache_read_guard().await;
      let (hop3_server, mut hop3_rx) = spawn_host_capture_server(|_| "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()).await;
      let hop3_port = hop3_server.port();
      let (hop2_server, mut hop2_rx) =
        spawn_host_capture_server(move |_| format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{hop3_port}/hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
      let hop2_port = hop2_server.port();
      let (hop1_server, mut hop1_rx) =
        spawn_host_capture_server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop2_port}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;

      let (ctx, http) = http_default();
      let resp = http.request(&hop1_server.url_for("/hop1"), RequestConfig::new().header("hOsT", "initial.multihop.test")).await.unwrap();
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "ok");

      assert_eq!(hop1_rx.recv().await.unwrap().as_deref(), Some("initial.multihop.test"));
      assert_eq!(hop2_rx.recv().await.unwrap().as_deref(), Some(format!("127.0.0.1:{hop2_port}").as_str()));
      assert_eq!(hop3_rx.recv().await.unwrap().as_deref(), Some(format!("127.0.0.1:{hop3_port}").as_str()));
      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn same_origin_redirect_and_manual_mode_preserve_caller_host() {
      let _tls_guard = tls_cache_read_guard().await;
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

      let resp = http.request(&server.url_for("/start"), RequestConfig::new().header("Host", "vhost.same-origin.test")).await.unwrap();
      assert_eq!(resp.status, 200);
      assert_eq!(resp.text().await.unwrap(), "done");

      let manual_resp = http.request(&server.url_for("/manual"), RequestConfig::new().header("Host", "vhost.manual.test").redirect(RedirectMode::Manual)).await.unwrap();
      assert_eq!(manual_resp.status, 302);
      manual_resp.cancel();

      assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.same-origin.test"));
      assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.same-origin.test"));
      assert_eq!(host_rx.recv().await.unwrap().as_deref(), Some("vhost.manual.test"));
      ctx.fiber().dispose().await.unwrap();
    }
  }

  mod request_builder {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use cordis_core::Context;
    use cordis_http::{AbortController, DecodedValue, HeaderPatch, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestBody, RequestConfig, ResponseType, RetryConfig};
    use serde::{Deserialize, Serialize};

    use crate::common::{closed_ephemeral_port, spawn_http_server, tls_cache_read_guard};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ItemPayload {
      name: String,
      count: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct QueryFilter {
      page: u32,
      tag: String,
    }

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

    struct FailingSerialize;

    impl Serialize for FailingSerialize {
      fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
      where
        S: serde::Serializer,
      {
        Err(serde::ser::Error::custom("intentional serialize failure"))
      }
    }

    #[tokio::test]
    async fn fluent_chaining_verbs_headers_auth_query_and_json_roundtrip() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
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
        (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&reply).unwrap())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), headers: HeaderPatch::new().set("X-Default-Drop", "should-omit"), ..HttpConfig::default() }).unwrap();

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
    }

    #[tokio::test]
    async fn postcard_request_and_response_roundtrip_and_decode_errors() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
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

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      // Direct RequestBody::postcard sets application/x-postcard
      let req_payload = ItemPayload { name: "sensor".into(), count: 41 };
      let rb = RequestBody::postcard(&req_payload).unwrap();
      assert_eq!(rb.default_content_type(), Some("application/x-postcard"));

      // End-to-end binary postcard round-trip via RequestBuilder::postcard + HttpResponse::postcard
      let reply: ItemPayload = http.post("/rpc").postcard(&req_payload).send().await.unwrap().error_for_status().unwrap().postcard().await.unwrap();
      assert_eq!(reply, ItemPayload { name: "ack:sensor".into(), count: 42 });

      // Trailing unconsumed bytes are rejected with DecodeError
      let trailing_err = http.get("/trailing").send().await.unwrap().postcard::<ItemPayload>().await.unwrap_err();
      assert_eq!(trailing_err.code(), Some(HttpErrorCode::DecodeError));

      // Corrupt postcard bytes are rejected with DecodeError
      let corrupt_err = http.get("/corrupt").send().await.unwrap().postcard::<ItemPayload>().await.unwrap_err();
      assert_eq!(corrupt_err.code(), Some(HttpErrorCode::DecodeError));
    }

    #[tokio::test]
    async fn forms_form_pairs_multipart_and_response_extraction() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        if req.path == "/err" {
          return (404, vec![("Content-Type".into(), "text/plain".into())], b"not here".to_vec());
        }
        let ct = req.header("content-type").unwrap_or_default();
        let text = format!("{}|{ct}|{}", req.method, String::from_utf8_lossy(&req.body));
        (200, vec![("Content-Type".into(), "text/plain".into())], text.into_bytes())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      // .form(&struct)
      let form_out = http.post("/form").form(&QueryFilter { page: 3, tag: "hello world".into() }).send().await.unwrap().text().await.unwrap();
      assert_eq!(form_out, "POST|application/x-www-form-urlencoded|page=3&tag=hello+world");

      // .form_pairs(...)
      let pairs_out = http.post("/pairs").form_pairs([("a", "1"), ("b", "two words")]).send().await.unwrap().text().await.unwrap();
      assert_eq!(pairs_out, "POST|application/x-www-form-urlencoded|a=1&b=two+words");

      // error_for_status() on 404
      let status_err = http.get("/err").send().await.unwrap().error_for_status().unwrap_err();
      assert_eq!(status_err.code(), Some(HttpErrorCode::StatusError));
      assert_eq!(status_err.status(), Some(404));
    }

    #[tokio::test]
    async fn deferred_builder_errors_surface_without_sending_network_request() {
      let _tls_guard = tls_cache_read_guard().await;
      let hits = Arc::new(AtomicUsize::new(0));
      let hits_srv = Arc::clone(&hits);
      let server = spawn_http_server(move |_| {
        let hits = Arc::clone(&hits_srv);
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
          (200, vec![], b"ok".to_vec())
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      // 1. bearer_auth error
      let err = http.get("/never").bearer_auth("bad\r\ntoken").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 2. basic_auth error
      let err = http.get("/never").basic_auth("user:colon", Some("pw")).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 3. query error
      let err = http.get("/never").query(&"bare-string").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 4. json error
      let err = http.post("/never").json(&FailingSerialize).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 5. postcard error
      let err = http.post("/never").postcard(&FailingSerialize).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 6. form error
      let err = http.post("/never").form(&"bare-string").send_decoded().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

      // 7. First error wins when multiple fallible builder steps fail
      let first_err = http.post("/never").bearer_auth("bad\r\ntoken").json(&FailingSerialize).postcard(&FailingSerialize).send().await.unwrap_err();
      assert_eq!(first_err.code(), Some(HttpErrorCode::ConfigError));
      assert!(first_err.to_string().to_ascii_lowercase().contains("bearer"), "expected first error (bearer_auth) to win, got: {first_err}");

      // Zero network requests should have reached the server
      assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn send_decoded_custom_decoder_head_and_validate_status() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        if req.method == "HEAD" {
          return (200, vec![("X-Head-Val".into(), "42".into())], Vec::new());
        }
        if req.path == "/teapot" {
          return (418, vec![("Content-Type".into(), "text/plain".into())], b"short and stout".to_vec());
        }
        (200, vec![("Content-Type".into(), "text/plain".into())], b"cordis".to_vec())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      let _guard = http
        .decoder("reverse", |resp| {
          Box::pin(async move {
            let text = resp.text().await?;
            Ok(DecodedValue::Text(text.chars().rev().collect()))
          })
        })
        .unwrap();

      let reversed = http.get("/word").response_type(ResponseType::Custom("reverse".into())).send_decoded().await.unwrap().into_text().unwrap();
      assert_eq!(reversed, "sidroc");

      // HEAD defaults to ResponseType::Headers in send_decoded
      let head_headers = http.head("/head").send_decoded().await.unwrap().into_headers().unwrap();
      assert_eq!(head_headers.get("x-head-val"), Some("42"));

      // Default status validator rejects 418; custom validate_status accepts it
      let err = http.get("/teapot").send_decoded().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
      assert_eq!(err.status(), Some(418));

      let teapot = http.get("/teapot").validate_status(|s| s == 418).send_decoded().await.unwrap().into_text().unwrap();
      assert_eq!(teapot, "short and stout");
    }

    #[tokio::test]
    async fn builder_options_cookies_redirects_limits_retry_abort_and_ssrf() {
      let _tls_guard = tls_cache_read_guard().await;
      let attempts = Arc::new(AtomicUsize::new(0));
      let attempts_srv = Arc::clone(&attempts);
      let server = spawn_http_server(move |req| {
        let attempts = Arc::clone(&attempts_srv);
        async move {
          match req.path.as_str() {
            "/set-cookie" => (200, vec![("Set-Cookie".into(), "sid=abc; Path=/".into()), ("Content-Type".into(), "text/plain".into())], b"cookie-set".to_vec()),
            "/check-cookie" => {
              let cookie = req.header("cookie").unwrap_or_default().to_owned();
              (200, vec![("Content-Type".into(), "text/plain".into())], cookie.into_bytes())
            }
            "/redir" => (302, vec![("Location".into(), "/final".into())], Vec::new()),
            "/final" => (200, vec![("Content-Type".into(), "text/plain".into())], b"final-ok".to_vec()),
            "/flaky" => {
              let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
              if n == 1 { (503, vec![("Retry-After".into(), "0".into())], b"retry".to_vec()) } else { (200, vec![("Content-Type".into(), "text/plain".into())], format!("ok:{n}").into_bytes()) }
            }
            "/big" => (200, vec![("Content-Type".into(), "text/plain".into())], vec![b'x'; 256]),
            _ => (200, vec![], b"ok".to_vec()),
          }
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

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

      let redir_zero = http.get("/redir").redirect(RedirectMode::Follow).max_redirects(0).send().await.unwrap_err();
      assert_eq!(redir_zero.code(), Some(HttpErrorCode::RedirectError));

      // max_body_bytes
      let body_limit_err = http.get("/big").max_body_bytes(32).send().await.unwrap().bytes().await.unwrap_err();
      assert_eq!(body_limit_err.code(), Some(HttpErrorCode::DecodeError));

      // retry
      let retry_text = http
        .get("/flaky")
        .retry(RetryConfig { max_retries: Some(2), delay: Some(5), backoff_factor: Some(1.0), max_delay: Some(20), jitter: Some(false), status_codes: None, methods: None })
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
      let abort_err = http.get("/final").signal(ctrl.signal()).timeout(Duration::from_secs(2).as_millis() as u64).send().await.unwrap_err();
      assert_eq!(abort_err.code(), Some(HttpErrorCode::Aborted));
    }

    #[tokio::test]
    async fn try_clone_replayable_executes_independently_and_rejects_streams() {
      let _tls_guard = tls_cache_read_guard().await;
      let hits = Arc::new(AtomicUsize::new(0));
      let hits_srv = Arc::clone(&hits);
      let server = spawn_http_server(move |req| {
        let hits = Arc::clone(&hits_srv);
        async move {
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
          (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&reply).unwrap())
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      // Direct RequestConfig::try_clone: replayable succeeds, streaming returns None
      let replayable_cfg = RequestConfig::new().method("POST").header("X-Test", "1").param("k", "v").body("hello");
      let cloned_cfg = replayable_cfg.try_clone().expect("replayable RequestConfig should clone");
      assert_eq!(cloned_cfg.method.as_deref(), Some("POST"));
      assert_eq!(cloned_cfg.params, vec![("k".into(), "v".into())]);
      assert!(cloned_cfg.body.is_replayable());

      let streaming_cfg = RequestConfig::new().body(RequestBody::stream(futures_util::stream::iter(vec![Ok(Bytes::from_static(b"chunk"))]), Some("application/octet-stream".into())));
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
    }

    #[tokio::test]
    async fn try_clone_preserves_deferred_build_err_for_replayable_builder() {
      let _tls_guard = tls_cache_read_guard().await;
      let hits = Arc::new(AtomicUsize::new(0));
      let hits_srv = Arc::clone(&hits);
      let server = spawn_http_server(move |_| {
        let hits = Arc::clone(&hits_srv);
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
          (200, vec![], b"ok".to_vec())
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

      let original = http.post("/never").body("replayable").bearer_auth("invalid\r\ntoken");
      let cloned = original.try_clone().expect("replayable builder with deferred build_err should still clone");

      let err_orig = original.send().await.unwrap_err();
      let err_clone = cloned.send().await.unwrap_err();

      assert!(err_orig.is_config());
      assert!(err_clone.is_config());
      assert_eq!(err_orig.message(), err_clone.message());
      assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn live_http_error_predicates_match_server_failures() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        match req.path.as_str() {
          "/status" => (404, vec![("Content-Type".into(), "text/plain".into())], b"missing".to_vec()),
          "/redir" => (302, vec![("Location".into(), "/status".into())], Vec::new()),
          "/bad-json" => (200, vec![("Content-Type".into(), "application/json".into())], b"{not-valid-json".to_vec()),
          "/slow" => std::future::pending().await,
          _ => (200, vec![], b"ok".to_vec()),
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..HttpConfig::default() }).unwrap();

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
      let decode_err = http.get("/bad-json").send().await.unwrap().json::<ItemPayload>().await.unwrap_err();
      assert!(decode_err.is_decode());
      assert!(!decode_err.is_retryable());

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
    }
  }

  mod delta_config_compile {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_core::Context;
    use cordis_http::{ClientIdentity, HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, ProxyConfig, RequestConfig, RetryConfig, validate_http_config};

    use crate::common::{spawn_http_server, tls_cache_read_guard};

    #[cfg(feature = "tls")]
    mod tls_delta_tests {
      use std::sync::Arc;

      use cordis_core::{Context, EventOptions};
      use cordis_http::{HeaderPatch, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpTlsConfig, RequestConfig, cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits};

      use crate::common::{single_worker_http, tls_cache_write_guard};
      use crate::transport::tls_and_h2::propagation_server::{ServerKexMode, mtls_config_a, mtls_config_b, spawn_tls_server};

      fn attach_tls_swap_hook(ctx: &Context, tls: HttpTlsConfig) -> cordis_core::Disposable {
        let replacement = Arc::new(tls);
        ctx
          .events()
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

      #[tokio::test]
      async fn overridden_requests_inheriting_custom_tls_trigger_zero_tls_cache_hits() {
        let _tls_guard = tls_cache_write_guard().await;
        let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
        let url = format!("https://localhost:{}/delta-tls", server.port());

        let unique_tls = mtls_config_a().with_session_cache_capacity(811);
        let (ctx, http) = single_worker_http(HttpConfig { headers: HeaderPatch::new().set("x-base", "base-val"), tls: Some(unique_tls.clone()), ..HttpConfig::default() });
        let builds_before = validated_tls_cache_builds();

        for cfg in [
          RequestConfig::new(),
          RequestConfig::new().header("x-request-id", "req-1"),
          RequestConfig::new().timeout(5_000),
          RequestConfig { config: HttpConfig::default().with_tls(unique_tls), ..RequestConfig::new() },
        ] {
          let resp = http.request(&url, cfg).await.expect("custom-TLS request must succeed");
          assert_eq!(resp.status, 200);
          assert!(resp.text().await.unwrap().contains("client=client-a"));
          assert_eq!(validated_tls_cache_builds(), builds_before, "request must not rebuild TLS config");
        }
        ctx.fiber().dispose().await.unwrap();
      }

      #[tokio::test]
      async fn http_fetch_interceptor_replacing_init_tls_falls_back_to_cache_instead_of_stale_handle() {
        let _tls_guard = tls_cache_write_guard().await;
        let (server, _conns) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
        let url = format!("https://localhost:{}/intercept-tls", server.port());

        let tls_a = mtls_config_a().with_session_cache_capacity(812);
        let tls_b = mtls_config_b().with_session_cache_capacity(813);
        let _ = cached_http_rustls_client_config(&tls_b).unwrap();

        let (ctx, http) = single_worker_http(HttpConfig::default().with_tls(tls_a));
        let before = http.request(&url, RequestConfig::new().header("x-phase", "before")).await.unwrap().text().await.unwrap();
        assert!(before.contains("client=client-a"), "expected client-a before interceptor, got: {before}");

        let hook = attach_tls_swap_hook(&ctx, tls_b);
        let hits_before_swap = validated_tls_cache_hits();
        let after = http.request(&url, RequestConfig::new().header("x-phase", "after")).await.unwrap().text().await.unwrap();
        assert!(after.contains("client=client-b"), "interceptor-swapped init.tls must present client-b, got: {after}");
        assert!(validated_tls_cache_hits() > hits_before_swap, "replacing init.tls with a different digest must fall back to cached_http_rustls_client_config");

        hook.dispose().await.unwrap();
        let _bad_hook = attach_tls_swap_hook(&ctx, HttpTlsConfig::new().with_custom_ca_pem(b"not-valid-pem".to_vec()));
        let err = http.request(&url, RequestConfig::new()).await.expect_err("invalid interceptor-swapped init.tls must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        ctx.fiber().dispose().await.unwrap();
      }
    }

    #[tokio::test]
    async fn invalid_per_request_overrides_match_full_validation_errors_exactly() {
      let _tls_guard = tls_cache_read_guard().await;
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
        let actual = http.request("/test", RequestConfig { config: ov, ..RequestConfig::new() }).await.expect_err(&format!("delta validation must reject {label}"));
        assert_eq!(actual.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for {label}");
        assert_eq!(actual.message(), expected.to_string(), "error message mismatch for {label}");
      }

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn inherited_headers_proxy_retry_and_intercepts_are_preserved_under_overrides() {
      let _tls_guard = tls_cache_read_guard().await;
      let attempts = Arc::new(AtomicUsize::new(0));
      let attempts_srv = Arc::clone(&attempts);
      let origin = spawn_http_server(move |req| {
        let attempts = Arc::clone(&attempts_srv);
        async move {
          let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
          if req.path == "/flaky" && n == 1 {
            return (503, vec![], b"retry-me".to_vec());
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
        }
      })
      .await;

      // Local HTTP forward proxy that records proxied requests and forwards to origin.
      let proxy_hits = Arc::new(AtomicUsize::new(0));
      let proxy_hits_srv = Arc::clone(&proxy_hits);
      let proxy = spawn_http_server(move |req| {
        let hits = Arc::clone(&proxy_hits_srv);
        async move {
          hits.fetch_add(1, Ordering::SeqCst);
          let summary = format!("proxied={}|base={}|req={}", req.path, req.header("x-base").unwrap_or(""), req.header("x-req").unwrap_or(""));
          (200, vec![("content-type".into(), "text/plain".into())], summary.into_bytes())
        }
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
        .request("/flaky", RequestConfig::new().header("x-override", "req-val").omit_header("x-omit").header("x-req", "trace-1").timeout(5_000))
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
        .request("http://example.invalid/via-proxy", RequestConfig::new().header("x-req", "proxy-trace").timeout(5_000))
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
      let ic_body = intercepted_http.request("/ctx-check", RequestConfig::new().header("x-req", "trace-2")).await.unwrap().text().await.unwrap();
      assert_eq!(ic_body, "path=/ctx-check|base=from-base|override=base-val|omitted=remove-me|req=trace-2|intercept=from-ctx");

      // 4. Partial RetryConfig overrides preserve inherited retry fields across extend, intercepts, and per-request calls.
      attempts.store(0, Ordering::SeqCst);
      let extended_retry = root.extend(HttpConfig { retry: Some(RetryConfig { delay: Some(1), ..RetryConfig::default() }), ..HttpConfig::default() });
      let ext_body = extended_retry.request("/flaky", RequestConfig::new()).await.expect("extend with partial RetryConfig must preserve inherited max_retries").text().await.unwrap();
      assert_eq!(attempts.load(Ordering::SeqCst), 2, "extended client must still retry 503 using inherited max_retries");
      assert!(ext_body.starts_with("path=/flaky|"), "unexpected body: {ext_body}");

      attempts.store(0, Ordering::SeqCst);
      let retry_intercept_ctx = ctx.extend().intercept::<Http>(HttpConfig { retry: Some(RetryConfig { jitter: Some(false), ..RetryConfig::default() }), ..HttpConfig::default() });
      let retry_intercept_http = root.for_context(&retry_intercept_ctx);
      let ic_retry_body = retry_intercept_http
        .request("/flaky", RequestConfig::new().retry(RetryConfig { delay: Some(1), ..RetryConfig::default() }))
        .await
        .expect("intercept + per-request partial RetryConfig must preserve inherited max_retries")
        .text()
        .await
        .unwrap();
      assert_eq!(attempts.load(Ordering::SeqCst), 2, "intercept + per-request partial RetryConfig must still retry 503");
      assert!(ic_retry_body.starts_with("path=/flaky|"), "unexpected body: {ic_retry_body}");

      // 5. Explicit max_retries: Some(0) disables inherited retries.
      attempts.store(0, Ordering::SeqCst);
      let no_retry_resp = root.request("/flaky", RequestConfig::new().retry(RetryConfig { max_retries: Some(0), ..RetryConfig::default() })).await.unwrap();
      assert_eq!(no_retry_resp.status, 503, "explicit max_retries: Some(0) must disable inherited retries");
      assert_eq!(attempts.load(Ordering::SeqCst), 1, "explicit max_retries: Some(0) must execute only one attempt");

      ctx.fiber().dispose().await.unwrap();
    }

    #[tokio::test]
    async fn late_bound_context_intercepts() {
      let _tls_guard = tls_cache_read_guard().await;
      let srv = spawn_http_server(|req| async move {
        let early = req.header("x-early").unwrap_or_default();
        let late = req.header("x-late").unwrap_or_default();
        (200, vec![("Content-Type".into(), "text/plain".into())], format!("early={early}|late={late}").into_bytes())
      })
      .await;

      // 1. Intercept present at registration time takes effect.
      let ctx_early = Context::new().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-early", "v1"), ..HttpConfig::default() });
      let http_reg = Http::register(&ctx_early, HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() }).unwrap();
      let body_reg = http_reg.get("/check").send().await.unwrap().text().await.unwrap();
      assert_eq!(body_reg, "early=v1|late=");
      ctx_early.fiber().dispose().await.unwrap();

      // 2. Intercepts added after Http registration take effect.
      let root_ctx = Context::new();
      let root_http = Http::register(&root_ctx, HttpConfig { base_url: Some(srv.url()), ..HttpConfig::default() }).unwrap();
      let late_ctx = root_ctx.extend().intercept::<Http>(HttpConfig { headers: HeaderPatch::new().set("x-late", "from-late-intercept"), ..HttpConfig::default() });
      let late_http = root_http.for_context(&late_ctx);
      let body_late = late_http.get("/check").send().await.unwrap().text().await.unwrap();
      assert_eq!(body_late, "early=|late=from-late-intercept");

      root_ctx.fiber().dispose().await.unwrap();
    }
  }

  mod enhancements {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::common::{read_http_request_head, spawn_http_server, spawn_raw_server, tls_cache_read_guard};
    use cordis_core::Context;
    use cordis_http::{DEFAULT_MAX_BODY_BYTES, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, RequestBody, RequestConfig, RetryConfig, from_postcard_bytes, to_postcard_bytes, validate_http_config};
    use serde::Serialize;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn http_config_postcard_roundtrip() {
      let cfg = HttpConfig { base_url: Some("https://api.example.com".into()), timeout: Some(5_000), ..Default::default() };
      let encoded = to_postcard_bytes(&cfg).unwrap();
      let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
      assert_eq!(decoded, cfg);
    }

    #[tokio::test]
    async fn http_config_tls_validation_merge_postcard_and_register() {
      let _tls_guard = tls_cache_read_guard().await;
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
        assert!(validate_http_config(&bad_pem_cfg).is_err());

        // validate_http_config rejects empty DER
        let bad_der_cfg = HttpConfig { tls: Some(HttpTlsConfig::new().with_custom_ca_der(vec![])), ..Default::default() };
        assert!(validate_http_config(&bad_der_cfg).is_err());

        // Http::register succeeds with valid HttpTlsConfig
        let ctx = Context::new();
        let http = Http::register(&ctx, valid_cfg);
        assert!(http.is_ok());

        // Http::register fails with invalid custom CA PEM
        let ctx2 = Context::new();
        assert!(Http::register(&ctx2, bad_pem_cfg).is_err());
      }

      #[cfg(not(feature = "tls"))]
      {
        assert!(validate_http_config(&valid_cfg).is_err());
        let ctx = Context::new();
        assert!(Http::register(&ctx, valid_cfg).is_err());
      }
    }

    #[derive(Serialize)]
    struct LoginForm {
      username: String,
      count: u32,
      remember: bool,
      optional_none: Option<String>,
      optional_some: Option<String>,
    }

    #[test]
    fn request_body_form_encodes_structs_maps_and_pairs() {
      let body = RequestBody::form(&LoginForm { username: "alice smith".into(), count: 42, remember: true, optional_none: None, optional_some: Some("a&b=c".into()) }).unwrap();
      assert_eq!(body.default_content_type(), Some("application/x-www-form-urlencoded"));
      let extract_form = |b: RequestBody| match b {
        RequestBody::Bytes { data, .. } => String::from_utf8(data.to_vec()).unwrap(),
        other => panic!("expected RequestBody::Bytes, got {other:?}"),
      };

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

    #[tokio::test]
    async fn form_preserves_explicit_content_type_header() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        let ct = req.header("content-type").unwrap_or_default();
        let resp = serde_json::json!({
            "content_type": ct,
            "body_text": String::from_utf8_lossy(&req.body),
        });
        (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..Default::default() }).unwrap();

      let resp: serde_json::Value =
        http.request("/form", RequestConfig::new().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
      assert_eq!(resp["content_type"].as_str().unwrap(), "application/x-custom-form");
      assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");
    }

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

    #[tokio::test]
    async fn consumer_body_limit_rejects_oversized_content_length_and_chunked_without_retrying() {
      let _tls_guard = tls_cache_read_guard().await;
      let attempts = Arc::new(AtomicUsize::new(0));
      let attempts_srv = Arc::clone(&attempts);

      let server = spawn_raw_server(move |mut socket| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
          let Some(head) = read_http_request_head(&mut socket).await else {
            return;
          };
          attempts_srv.fetch_add(1, Ordering::SeqCst);
          if head.starts_with("GET /cl ") {
            let payload = vec![b'a'; 256];
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&payload).await;
          } else {
            // Chunked response with no Content-Length, streaming chunks exceeding 64 bytes
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(resp.as_bytes()).await;
            for _ in 0..10 {
              let _ = socket.write_all(b"20\r\n0123456789abcdef0123456789abcdef\r\n").await;
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
          }
          let _ = socket.shutdown().await;
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(
        &ctx,
        HttpConfig { base_url: Some(server.url()), max_body_bytes: Some(64), retry: Some(RetryConfig { max_retries: Some(3), delay: Some(1), ..Default::default() }), ..Default::default() },
      )
      .unwrap();

      // 1. Content-Length oversized rejected via bytes(), text(), json(), json_bytes()
      let err = http.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      let err = http.request("/cl", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      let err = http.request("/cl", RequestConfig::default()).await.unwrap().json::<serde_json::Value>().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      let err = http.request("/cl", RequestConfig::default()).await.unwrap().json_bytes().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      // 2. Chunked response without Content-Length rejected mid-stream
      let err = http.request("/chunked", RequestConfig::default()).await.unwrap().text().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

      // Exactly 5 requests total (zero retries triggered)
      assert_eq!(attempts.load(Ordering::SeqCst), 5);

      // 3. Per-request override Some(0) disables the limit and succeeds
      let full = http.request("/cl", RequestConfig::new().max_body_bytes(0)).await.unwrap().bytes().await.unwrap();
      assert_eq!(full.len(), 256);

      // 4. Http::extend overrides the limit
      let extended = http.extend(HttpConfig { max_body_bytes: Some(512), ..Default::default() });
      let full = extended.request("/cl", RequestConfig::default()).await.unwrap().bytes().await.unwrap();
      assert_eq!(full.len(), 256);
    }
  }

  mod multipart {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpErrorCode, MultipartForm, MultipartPart, RedirectMode, RequestBody, RetryConfig};

    use crate::common::{spawn_http_server, tls_cache_read_guard};

    #[tokio::test]
    async fn multipart_http_upload_text_and_binary_with_headers() {
      let _tls_guard = tls_cache_read_guard().await;
      let server = spawn_http_server(|req| async move {
        let ct = req.header("content-type").unwrap_or_default();
        let cl = req.header("content-length").unwrap_or_default();
        let resp = serde_json::json!({
          "content_type": ct,
          "content_length": cl,
          "body": req.body,
        });
        (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..Default::default() }).unwrap();

      let binary = vec![0x00, 0x89, b'P', b'N', b'G', b'\r', b'\n', 0xff];
      let form = MultipartForm::with_boundary("cordis-test-boundary_1.0")
        .text("caption", "hello multipart")
        .part("avatar", MultipartPart::bytes(binary.clone()).file_name("pic.png").mime_str("image/png").header("X-Part-Id", "p-42"));

      let resp: serde_json::Value = http.post("/upload").multipart(form).send().await.unwrap().json().await.unwrap();
      assert_eq!(resp["content_type"], "multipart/form-data; boundary=cordis-test-boundary_1.0");

      let mut expected = Vec::new();
      expected.extend_from_slice(b"--cordis-test-boundary_1.0\r\n");
      expected.extend_from_slice(b"Content-Disposition: form-data; name=\"caption\"\r\n\r\n");
      expected.extend_from_slice(b"hello multipart\r\n");
      expected.extend_from_slice(b"--cordis-test-boundary_1.0\r\n");
      expected.extend_from_slice(b"Content-Disposition: form-data; name=\"avatar\"; filename=\"pic.png\"\r\n");
      expected.extend_from_slice(b"Content-Type: image/png\r\n");
      expected.extend_from_slice(b"X-Part-Id: p-42\r\n\r\n");
      expected.extend_from_slice(&binary);
      expected.extend_from_slice(b"\r\n--cordis-test-boundary_1.0--\r\n");

      let got_body: Vec<u8> = serde_json::from_value(resp["body"].clone()).unwrap();
      assert_eq!(got_body, expected);
      assert_eq!(resp["content_length"], expected.len().to_string());
    }

    #[test]
    fn multipart_escapes_quotes_and_backslashes_and_encodes_empty_form() {
      let form = MultipartForm::with_boundary("esc-bound").part(r#"field"a\b"#, MultipartPart::text("val").file_name(r#"dir\sub"file".txt"#));
      let body = RequestBody::multipart(form).unwrap();
      assert_eq!(body.default_content_type(), Some("multipart/form-data; boundary=esc-bound"));
      let RequestBody::Bytes { data, .. } = body else {
        panic!("expected RequestBody::Bytes");
      };
      let expected = concat!("--esc-bound\r\n", "Content-Disposition: form-data; name=\"field\\\"a\\\\b\"; filename=\"dir\\\\sub\\\"file\\\".txt\"\r\n\r\n", "val\r\n", "--esc-bound--\r\n",);
      assert_eq!(data.as_ref(), expected.as_bytes());

      let empty = MultipartForm::with_boundary("empty-bound");
      let empty_body = RequestBody::multipart(empty).unwrap();
      assert_eq!(empty_body.default_content_type(), Some("multipart/form-data; boundary=empty-bound"));
      let RequestBody::Bytes { data: empty_data, .. } = empty_body else {
        panic!("expected RequestBody::Bytes");
      };
      assert_eq!(empty_data.as_ref(), b"--empty-bound--\r\n");
    }

    #[tokio::test]
    async fn multipart_rejects_header_injection_and_invalid_boundaries() {
      let _tls_guard = tls_cache_read_guard().await;
      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default()).unwrap();

      // Valid edge-case boundaries (1 byte and 70 bytes)
      assert!(RequestBody::multipart(MultipartForm::with_boundary("a")).is_ok());
      assert!(RequestBody::multipart(MultipartForm::with_boundary("a".repeat(70))).is_ok());

      // Invalid boundaries: empty, >70 chars, space, semicolon, quote, CR/LF, non-ASCII
      for bad in ["", &"a".repeat(71), "bad boundary", "bad;boundary", "bad\"boundary", "bad\r\nboundary", "bad\nboundary", "b\u{00e9}"] {
        let err = RequestBody::multipart(MultipartForm::with_boundary(bad)).unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for boundary {bad:?}");
        let builder_err = http.post("http://127.0.0.1:1/unused").multipart(MultipartForm::with_boundary(bad)).send().await.unwrap_err();
        assert_eq!(builder_err.code(), Some(HttpErrorCode::ConfigError), "expected RequestBuilder ConfigError for boundary {bad:?}");
      }

      // Header injection in part name, filename, MIME type, custom header name, custom header value
      let bad_forms = [
        MultipartForm::with_boundary("ok").text("bad\r\nX-Injected: 1", "v"),
        MultipartForm::with_boundary("ok").text("bad\nname", "v"),
        MultipartForm::with_boundary("ok").text("bad\0name", "v"),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").file_name("a.txt\r\nX-Evil: 1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").file_name("a\nb.txt")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").file_name("a\0b.txt")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").mime_str("")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").mime_str("text/plain\r\nX-Evil: 1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").mime_str("text/plain\n")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("Bad Header", "1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("X-Bad\r\nName", "1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("", "1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("X-Ok", "val\r\nX-Evil: 1")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("X-Ok", "val\nnext")),
        MultipartForm::with_boundary("ok").part("f", MultipartPart::text("v").header("X-Ok", "val\0nul")),
      ];

      for form in bad_forms {
        let err = RequestBody::multipart(form.clone()).unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        let builder_err = http.post("http://127.0.0.1:1/unused").multipart(form).send().await.unwrap_err();
        assert_eq!(builder_err.code(), Some(HttpErrorCode::ConfigError));
      }
    }

    #[test]
    fn multipart_default_boundaries_are_unique_32_hex_chars() {
      let mut seen = HashSet::new();
      for _ in 0..64 {
        let form = MultipartForm::new();
        let b = form.boundary();
        assert_eq!(b.len(), 32);
        assert!(b.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')), "boundary not lowercase hex: {b}");
        assert!(seen.insert(b.to_owned()), "duplicate boundary generated: {b}");
      }
    }

    #[tokio::test]
    async fn multipart_body_is_replayable_across_307_redirect_and_503_retry() {
      let _tls_guard = tls_cache_read_guard().await;
      let form = MultipartForm::with_boundary("replay-bound")
        .text("note", "keep-me")
        .part("blob", MultipartPart::bytes(Bytes::from_static(b"\x01\x02\x03")).file_name("blob.bin").mime_str("application/octet-stream"));
      let body = RequestBody::multipart(form.clone()).unwrap();
      assert!(body.is_replayable());
      assert!(body.try_clone_replayable().is_some());

      let retry_hits = Arc::new(AtomicUsize::new(0));
      let retry_hits_srv = Arc::clone(&retry_hits);
      let server = spawn_http_server(move |req| {
        let retry_hits_srv = Arc::clone(&retry_hits_srv);
        async move {
          if req.path == "/redirect" {
            return (307, vec![("Location".into(), "/final".into())], Vec::new());
          }
          if req.path == "/flaky" {
            let n = retry_hits_srv.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
              return (503, vec![], b"try again".to_vec());
            }
          }
          let resp = serde_json::json!({
            "method": req.method,
            "path": req.path,
            "content_type": req.header("content-type"),
            "body": req.body,
          });
          (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
        }
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..Default::default() }).unwrap();

      let RequestBody::Bytes { data: expected_bytes, .. } = body else {
        panic!("expected RequestBody::Bytes");
      };

      // 1. 307 redirect preserves method, Content-Type, and full multipart body
      let redirected: serde_json::Value = http.post("/redirect").redirect(RedirectMode::Follow).multipart(form.clone()).send().await.unwrap().json().await.unwrap();
      assert_eq!(redirected["method"], "POST");
      assert_eq!(redirected["path"], "/final");
      assert_eq!(redirected["content_type"], "multipart/form-data; boundary=replay-bound");
      let got_redirect_body: Vec<u8> = serde_json::from_value(redirected["body"].clone()).unwrap();
      assert_eq!(got_redirect_body, expected_bytes.as_ref());

      // 2. 503 retry replays the exact multipart body and Content-Type
      let retry_cfg =
        RetryConfig { max_retries: Some(2), delay: Some(1), max_delay: Some(10), jitter: Some(false), methods: Some(vec!["POST".into()]), status_codes: Some(vec![503]), ..Default::default() };
      let retried: serde_json::Value = http.post("/flaky").retry(retry_cfg).multipart(form).send().await.unwrap().json().await.unwrap();
      assert_eq!(retry_hits.load(Ordering::SeqCst), 2);
      assert_eq!(retried["method"], "POST");
      assert_eq!(retried["content_type"], "multipart/form-data; boundary=replay-bound");
      let got_retry_body: Vec<u8> = serde_json::from_value(retried["body"].clone()).unwrap();
      assert_eq!(got_retry_body, expected_bytes.as_ref());
    }

    #[tokio::test]
    async fn multipart_streaming_uploads_mix_text_bytes_stream_and_file_parts() {
      use crate::common::TempDirGuard;
      use futures_util::stream;

      let _tls_guard = tls_cache_read_guard().await;
      let tmp = TempDirGuard::new("cordis-http-multipart-file");
      let file_path = tmp.path().join("report.txt");
      // 96 KiB payload spans multiple 64 KiB file stream chunks.
      let file_data: Vec<u8> = (0..(96 * 1024)).map(|i| b'a' + (i % 26) as u8).collect();
      std::fs::write(&file_path, &file_data).unwrap();

      let server = spawn_http_server(|req| async move {
        let resp = serde_json::json!({
          "content_type": req.header("content-type"),
          "content_length": req.header("content-length"),
          "transfer_encoding": req.header("transfer-encoding"),
          "body_len": req.body.len(),
          "body_hash": cordis_integrity::blake3_hash(&req.body).to_hex(),
        });
        (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
      })
      .await;

      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig { base_url: Some(server.url()), ..Default::default() }).unwrap();

      let stream_chunks = vec![Ok(Bytes::from_static(b"chunk-one-")), Ok(Bytes::from_static(b"chunk-two"))];
      let stream_bytes = b"chunk-one-chunk-two";

      // Build expected wire body shared by both known-length and unknown-length uploads.
      let mut expected = Vec::new();
      expected.extend_from_slice(b"--stream-bound\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello streaming\r\n");
      expected.extend_from_slice(b"--stream-bound\r\nContent-Disposition: form-data; name=\"raw\"\r\n\r\n\x00\x01\x02\r\n");
      expected.extend_from_slice(b"--stream-bound\r\nContent-Disposition: form-data; name=\"async_data\"; filename=\"data.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n");
      expected.extend_from_slice(stream_bytes);
      expected.extend_from_slice(b"\r\n--stream-bound\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"report.txt\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");
      expected.extend_from_slice(&file_data);
      expected.extend_from_slice(b"\r\n--stream-bound--\r\n");
      let expected_hash = cordis_integrity::blake3_hash(&expected).to_hex();

      // 1. All parts have known length (text + bytes + stream_with_length + file) -> exact Content-Length, no chunked.
      let known_form = MultipartForm::with_boundary("stream-bound")
        .text("title", "hello streaming")
        .bytes("raw", Bytes::from_static(b"\x00\x01\x02"))
        .part("async_data", MultipartPart::stream_with_length(stream::iter(stream_chunks.clone()), stream_bytes.len() as u64).file_name("data.bin").mime_str("application/octet-stream"))
        .file("attachment", &file_path)
        .await
        .unwrap();
      assert!(known_form.has_streaming_parts());
      assert_eq!(known_form.encode().unwrap_err().code(), Some(HttpErrorCode::ConfigError));

      let known_resp: serde_json::Value = http.post("/upload-known").multipart(known_form).send().await.unwrap().json().await.unwrap();
      assert_eq!(known_resp["content_type"], "multipart/form-data; boundary=stream-bound");
      assert_eq!(known_resp["content_length"], expected.len().to_string());
      assert!(known_resp["transfer_encoding"].is_null());
      assert_eq!(known_resp["body_len"], expected.len());
      assert_eq!(known_resp["body_hash"], expected_hash);

      // 2. Unknown-length stream part -> chunked transfer encoding, no Content-Length, identical wire body.
      let unknown_form = MultipartForm::with_boundary("stream-bound")
        .text("title", "hello streaming")
        .bytes("raw", Bytes::from_static(b"\x00\x01\x02"))
        .part("async_data", MultipartPart::stream(stream::iter(stream_chunks)).file_name("data.bin").mime_str("application/octet-stream"))
        .file("attachment", &file_path)
        .await
        .unwrap();

      let unknown_resp: serde_json::Value = http.post("/upload-chunked").multipart(unknown_form).send().await.unwrap().json().await.unwrap();
      assert_eq!(unknown_resp["content_type"], "multipart/form-data; boundary=stream-bound");
      assert!(unknown_resp["content_length"].is_null());
      assert_eq!(unknown_resp["transfer_encoding"], "chunked");
      assert_eq!(unknown_resp["body_len"], expected.len());
      assert_eq!(unknown_resp["body_hash"], expected_hash);

      // 3. Explicit RequestBody::multipart_stream on in-memory form preserves exact Content-Length.
      let mem_form = MultipartForm::with_boundary("mem-stream").text("k", "v");
      let mem_expected = mem_form.encode().unwrap().1;
      let mem_stream_body = RequestBody::multipart_stream(mem_form).unwrap();
      assert_eq!(mem_stream_body.content_length(), Some(mem_expected.len() as u64));
      assert!(!mem_stream_body.is_replayable());
      let mem_resp: serde_json::Value = http.post("/upload-mem-stream").body(mem_stream_body).send().await.unwrap().json().await.unwrap();
      assert_eq!(mem_resp["content_length"], mem_expected.len().to_string());
      assert_eq!(mem_resp["body_hash"], cordis_integrity::blake3_hash(&mem_expected).to_hex());

      // 4. Error handling: missing file and invalid streaming form boundary fail eagerly with ConfigError.
      let missing_err = MultipartPart::file(tmp.path().join("does-not-exist.bin")).await.unwrap_err();
      assert_eq!(missing_err.code(), Some(HttpErrorCode::ConfigError));
      let bad_stream_form = MultipartForm::with_boundary("bad boundary").stream("s", stream::iter(Vec::<Result<Bytes, cordis_http::HttpError>>::new()));
      assert_eq!(RequestBody::multipart(bad_stream_form).unwrap_err().code(), Some(HttpErrorCode::ConfigError));
    }
  }

  mod headers_delta_and_config_view {
    use std::sync::{Arc, Mutex};

    use cordis_core::{Context, EventOptions};
    use cordis_http::{FetchFuture, FetchInit, HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpHeaders, HttpResponse, HttpTransport, ProxyConfig, RequestConfig, RetryConfig};
    use url::Url;

    struct CaptureTransport {
      last_headers: Mutex<Option<HttpHeaders>>,
      last_timeout: Mutex<Option<u64>>,
    }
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
    impl HttpTransport for CaptureTransport {
      fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
        *self.last_headers.lock().unwrap() = Some(init.headers);
        *self.last_timeout.lock().unwrap() = init.headers_timeout;
        Box::pin(async move { Ok(HttpResponse::new(200, "OK", "ok").with_url(url.as_str())) })
      }
    }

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
        http.post("/b").json(&serde_json::json!({"ok": true})).send().await.unwrap();
        let h = transport.take_headers();
        assert_eq!(h.len(), n + 2);
        assert_eq!(h.get("content-type"), Some("application/json"));
        assert!(h.contains("accept-encoding"));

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

    #[tokio::test]
    async fn per_request_validation_preserves_error_paths_and_fetch_hook_materializes_config() {
      let (ctx, http, _transport) = make_client(8, HeaderPatch::new(), None);

      let err_url = http.request("/x", RequestConfig::new().base_url("ftp://bad.example")).await.unwrap_err();
      assert_eq!(err_url.code(), Some(HttpErrorCode::ConfigError));
      assert!(err_url.message().contains("base_url"));

      let err_hdr = http.get("/x").header("bad header", "v").send().await.unwrap_err();
      assert_eq!(err_hdr.code(), Some(HttpErrorCode::ConfigError));
      assert!(err_hdr.message().contains("headers.bad header"));

      let err_retry = http.get("/x").retry(RetryConfig { delay: Some(1_000), max_delay: Some(100), ..Default::default() }).send().await.unwrap_err();
      assert_eq!(err_retry.code(), Some(HttpErrorCode::ConfigError));
      assert!(err_retry.message().contains("retry.max_delay"));

      let err_proxy = http.get("/x").proxy(ProxyConfig::http("http://127.0.0.1:8080").with_no_proxy("10.0.0.0/33")).send().await.unwrap_err();
      assert_eq!(err_proxy.code(), Some(HttpErrorCode::ConfigError));
      assert!(err_proxy.message().contains("proxy.no_proxy"));

      // Register an HttpFetchEvent hook and verify it sees the merged config.
      let seen_timeout = Arc::new(Mutex::new(None));
      let seen_timeout_cb = Arc::clone(&seen_timeout);
      let _disp = ctx
        .events()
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
  }
}

mod header_validator_security_tests {
  use cordis_http::{HttpHeaders, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, sanitize_header_value, validate_http_headers};

  #[test]
  fn header_validators_reject_crlf_invalid_names_values_and_controls() {
    // Valid RFC 9110 header names (tchar) and values (HTAB, SP, VCHAR, obs-text).
    for ok_name in ["X-Custom-Header", "content-type", "X_Token.1!#$%&'*+^`|~", "a"] {
      assert!(is_valid_http_token(ok_name), "expected valid token: {ok_name:?}");
    }
    for ok_val in ["", "application/json; charset=utf-8", "tab\tallowed", "obs-\u{0080}-text"] {
      assert!(is_valid_http_field_value(ok_val), "expected valid field value: {ok_val:?}");
      assert!(is_valid_http_header_value(ok_val), "expected valid header value: {ok_val:?}");
    }
    assert!(validate_http_headers(&[("X-Ok".into(), "value".into()), ("Accept".into(), "*/*".into())]).is_ok());

    // Invalid header names: empty, whitespace, separators, CRLF, NUL, DEL, non-ASCII.
    for bad_name in ["", "Bad Name", "X:Injected", "X-Bad\r\n", "X-Bad\n", "X-Bad\0", "X(paren)", "X/slash", "X=eq", "X\x7f", "X-Ü"] {
      assert!(!is_valid_http_token(bad_name), "expected invalid token: {bad_name:?}");
      let err = validate_http_headers(&[(bad_name.into(), "ok".into())]).unwrap_err();
      assert_eq!(err, "invalid HTTP header name");
    }

    // Invalid header values: CRLF injection, bare CR/LF, NUL, C0 controls, DEL.
    for bad_val in ["ok\r\nX-Injected: evil", "ok\nX-Injected: evil", "ok\rX-Injected: evil", "null\0byte", "bel\x07char", "bs\x08char", "vt\x0bchar", "ff\x0cchar", "esc\x1bchar", "del\x7fchar"] {
      assert!(!is_valid_http_field_value(bad_val), "expected invalid field value: {bad_val:?}");
      assert!(!is_valid_http_header_value(bad_val), "expected invalid header value: {bad_val:?}");
      let err = validate_http_headers(&[("X-Test".into(), bad_val.into())]).unwrap_err();
      assert_eq!(err, "invalid HTTP header value");
      let sanitized = sanitize_header_value(bad_val);
      assert!(is_valid_http_field_value(&sanitized), "sanitized value must be valid: {sanitized:?}");
      assert!(!sanitized.contains('\r') && !sanitized.contains('\n') && !sanitized.contains('\0'));
    }

    // HttpHeaders::set_sanitized and append_sanitized drop invalid names and strip controls from values.
    let mut h = HttpHeaders::new();
    h.set_sanitized("Bad Header", "value");
    h.append_sanitized("X:Injected", "value");
    assert!(h.is_empty());
    h.set_sanitized("X-Safe", "ok\r\nEvil: 1");
    assert_eq!(h.get("x-safe"), Some("okEvil: 1"));

    // Copy-on-write clone isolation: mutating a clone must not mutate the original.
    let mut cloned = h.clone();
    cloned.set("x-safe", "mutated");
    cloned.set("x-extra", "added");
    assert_eq!(h.get("x-safe"), Some("okEvil: 1"));
    assert!(!h.contains("x-extra"));
    assert_eq!(cloned.get("x-safe"), Some("mutated"));
    assert_eq!(cloned.get("x-extra"), Some("added"));
  }

  #[cfg(feature = "compression")]
  #[test]
  fn compress_stream_keeps_small_chunks_inline_after_threshold() {
    use std::io::Read as _;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;

    use cordis_http::{Bytes, CompressionEncoding, codec::compress_stream};
    use futures_util::{Stream as _, StreamExt};
    use tokio::sync::mpsc;

    fn decompress_all(enc: CompressionEncoding, data: &[u8]) -> Vec<u8> {
      let mut out = Vec::new();
      match enc {
        CompressionEncoding::Gzip => {
          flate2::read::GzDecoder::new(data).read_to_end(&mut out).unwrap();
        }
        CompressionEncoding::Deflate => {
          flate2::read::ZlibDecoder::new(data).read_to_end(&mut out).unwrap();
        }
        CompressionEncoding::Br => {
          brotli::Decompressor::new(data, 4096).read_to_end(&mut out).unwrap();
        }
      }
      out
    }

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
        entered_rx.await.unwrap();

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

  #[tokio::test]
  async fn multipart_part_file_streams_multi_chunk_and_empty_files() {
    use cordis_http::{HttpConfig, MultipartForm, MultipartPart, RequestBody};

    let tmp = crate::common::TempDirGuard::new("cordis-http-mp-file-stream");
    let big_path = tmp.path().join("payload.bin");
    let big_data: Vec<u8> = (0..(192 * 1024 + 37)).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    std::fs::write(&big_path, &big_data).unwrap();

    let empty_path = tmp.path().join("empty.txt");
    std::fs::write(&empty_path, b"").unwrap();

    let srv = crate::common::spawn_http_server(|req| async move {
      let hash = cordis_integrity::blake3_hash(&req.body).to_hex();
      let cl = req.headers.get("content-length").and_then(|v| v.first()).cloned();
      let payload = serde_json::json!({ "body_len": req.body.len(), "body_hash": hash, "content_length": cl });
      (200, vec![("content-type".into(), "application/json".into())], serde_json::to_vec(&payload).unwrap())
    })
    .await;

    let (ctx, http) = crate::common::single_worker_http(HttpConfig { base_url: Some(srv.url_for("")), ..HttpConfig::default() });

    let expected_form = MultipartForm::with_boundary("multi-chunk-b")
      .part("big", MultipartPart::bytes(big_data.clone()).file_name("payload.bin").mime_str("application/octet-stream"))
      .part("empty", MultipartPart::bytes(Vec::new()).file_name("empty.txt").mime_str(cordis_http::mime_type_for_path("empty.txt")));
    let expected_bytes = expected_form.encode().unwrap().1;
    let expected_hash = cordis_integrity::blake3_hash(&expected_bytes).to_hex();

    let file_form = MultipartForm::with_boundary("multi-chunk-b").file("big", &big_path).await.unwrap().file("empty", &empty_path).await.unwrap();
    let body = RequestBody::multipart(file_form).unwrap();
    assert_eq!(body.content_length(), Some(expected_bytes.len() as u64));

    let resp: serde_json::Value = http.post("/upload-files").body(body).send().await.unwrap().json().await.unwrap();
    assert_eq!(resp["content_length"], expected_bytes.len().to_string());
    assert_eq!(resp["body_len"], expected_bytes.len());
    assert_eq!(resp["body_hash"], expected_hash);

    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn bytes_to_native_and_tls_config_digest_caching() {
    use cordis_http::{Bytes, HttpTlsConfig, bytes_to_native};

    // bytes_to_native handles empty, uniquely-owned, and shared/sliced Bytes accurately.
    assert!(bytes_to_native(Bytes::new()).is_empty());
    let owned = Bytes::from(vec![1u8, 2, 3, 4, 5]);
    assert_eq!(bytes_to_native(owned).as_ref(), &[1, 2, 3, 4, 5]);
    let shared_base = Bytes::from_static(b"hello-world");
    let shared_slice = shared_base.slice(6..11);
    assert_eq!(bytes_to_native(shared_slice).as_ref(), b"world");

    // HttpTlsConfig::digest caches across repeated calls and clones, and invalidates on mutation.
    let base = HttpTlsConfig::new();
    let d_base = base.digest();
    assert_eq!(base.digest(), d_base);
    assert_eq!(base.clone().digest(), d_base);

    let m_pq = base.clone().with_require_pq_kex(true);
    assert_ne!(m_pq.digest(), d_base);
    assert_eq!(m_pq.digest(), HttpTlsConfig::new().with_require_pq_kex(true).digest());

    let m_roots = base.clone().with_webpki_roots(false);
    assert_ne!(m_roots.digest(), d_base);
    assert_eq!(m_roots.digest(), HttpTlsConfig::new().with_webpki_roots(false).digest());

    let m_cap = base.clone().with_session_cache_capacity(128);
    assert_ne!(m_cap.digest(), d_base);
    assert_eq!(m_cap.digest(), HttpTlsConfig::new().with_session_cache_capacity(128).digest());

    let m_ca = base.clone().with_custom_ca_pem(b"dummy-pem".to_vec());
    assert_ne!(m_ca.digest(), d_base);
    assert_eq!(m_ca.digest(), HttpTlsConfig::new().with_custom_ca_pem(b"dummy-pem".to_vec()).digest());

    let m_id = base.clone().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec());
    assert_ne!(m_id.digest(), d_base);
    assert_eq!(m_id.digest(), HttpTlsConfig::new().with_client_identity_pem(b"cert".to_vec(), b"key".to_vec()).digest());
  }

  #[tokio::test]
  async fn send_decoded_content_type_handles_multibyte_utf8_short_and_standard_values() {
    use std::sync::Arc;

    use cordis_core::Context;
    use cordis_http::{DecodedValue, FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport};
    use url::Url;

    struct StaticContentTypeTransport {
      content_type: Option<String>,
      body: &'static [u8],
    }
    impl HttpTransport for StaticContentTypeTransport {
      fn fetch(&self, url: Url, _init: FetchInit) -> FetchFuture {
        let ct = self.content_type.clone();
        let body = self.body;
        Box::pin(async move {
          let mut resp = HttpResponse::new(200, "OK", body).with_url(url.as_str());
          if let Some(ct) = ct {
            resp = resp.with_header("content-type", ct);
          }
          Ok(resp)
        })
      }
    }

    async fn decode_with_ct(content_type: Option<&str>, body: &'static [u8]) -> DecodedValue {
      let ctx = Context::new();
      let transport = Arc::new(StaticContentTypeTransport { content_type: content_type.map(ToOwned::to_owned), body });
      let cfg = HttpConfig { base_url: Some("http://example.test".into()), ..HttpConfig::default() };
      let http = Http::register_with_transport(&ctx, cfg, transport).unwrap();
      let decoded = http.get("/probe").send_decoded().await.unwrap();
      ctx.fiber().dispose().await.unwrap();
      decoded
    }

    // Multi-byte UTF-8 headers where byte offsets 5 and/or len - 5 land mid-codepoint,
    // plus empty and short (< 5 bytes) headers must never panic and must fall back to ArrayBuffer.
    let fallback_cases = [
      "abcdé",                // offset 5 lands inside 2-byte 'é' (bytes 4..6)
      "éabcd",                // len - 5 == 1 lands inside 2-byte 'é' (bytes 0..2)
      "ab🎉cd",               // offset 5 and len - 5 == 3 both land inside 4-byte '🎉' (bytes 2..6)
      "🎉🎉",                 // both boundaries land inside 4-byte codepoints
      "abcdé; charset=utf-8", // mid-codepoint before ';' parameter
      "éabcd; param=🎉",      // mid-codepoint with UTF-8 parameter
      "",                     // empty Content-Type
      "a",                    // 1 byte
      "é",                    // 2 bytes
      "text",                 // 4 bytes (< 5)
      "json",                 // 4 bytes (< 5)
      "application/octet-stream",
    ];
    for ct in fallback_cases {
      let val = decode_with_ct(Some(ct), b"raw-bytes").await;
      assert_eq!(val.into_bytes().unwrap().as_ref(), b"raw-bytes", "expected ArrayBuffer fallback for Content-Type: {ct:?}");
    }

    // JSON detection: application/json, +json suffix (ASCII case-insensitive), and absent header.
    for ct in [Some("application/json"), Some("APPLICATION/JSON; charset=utf-8"), Some("application/problem+json"), Some("application/vnd.api+JSON; charset=utf-8"), Some("application/é+json"), None]
    {
      let val: serde_json::Value = decode_with_ct(ct, br#"{"ok":true}"#).await.into_json().unwrap();
      assert_eq!(val, serde_json::json!({ "ok": true }), "expected Json for Content-Type: {ct:?}");
    }

    // Text detection: text/ prefix (ASCII case-insensitive).
    for ct in ["text/plain", "TEXT/HTML; charset=utf-8", "Text/csv"] {
      let val = decode_with_ct(Some(ct), b"hello text").await.into_text().unwrap();
      assert_eq!(val, "hello text", "expected Text for Content-Type: {ct:?}");
    }
  }

  #[tokio::test]
  async fn fluent_http_config_and_retry_config_builders_parity_and_live_request() {
    use crate::common::{read_http_request, spawn_raw_server, write_http_ok};
    use cordis_http::{HttpConfig, ProxyConfig, RedirectMode, RetryConfig, validate_http_config};

    let retry_fluent = RetryConfig::new().max_retries(3).delay(50).max_delay(500).backoff_factor(1.5).jitter(false).methods(["GET", "HEAD"]).status_codes([429, 503]);
    let retry_literal = RetryConfig {
      max_retries: Some(3),
      delay: Some(50),
      max_delay: Some(500),
      backoff_factor: Some(1.5),
      jitter: Some(false),
      methods: Some(vec!["GET".into(), "HEAD".into()]),
      status_codes: Some(vec![429, 503]),
    };
    assert_eq!(retry_fluent, retry_literal);
    validate_http_config(&HttpConfig::new().retry(retry_fluent.clone())).unwrap();
    assert!(validate_http_config(&HttpConfig::new().retry(RetryConfig::new().backoff_factor(0.5))).is_err());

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
      .retry(retry_fluent.clone())
      .redirect(RedirectMode::Manual)
      .max_redirects(4)
      .max_body_bytes(1024 * 1024)
      .block_private_ips(true)
      .allow_loopback(true)
      .auto_decompress(false)
      .max_decompression_ratio(50)
      .proxy(proxy.clone());
    assert_eq!(cfg_fluent.base_url.as_deref(), Some("http://example.test/api"));
    assert_eq!(cfg_fluent.timeout, Some(5_000));
    assert_eq!(cfg_fluent.connect_timeout, Some(1_000));
    assert_eq!(cfg_fluent.headers_timeout, Some(2_000));
    assert_eq!(cfg_fluent.body_timeout, Some(3_000));
    assert_eq!(cfg_fluent.keep_alive, Some(true));
    assert_eq!(cfg_fluent.retry, Some(retry_fluent));
    assert_eq!(cfg_fluent.redirect, Some(RedirectMode::Manual));
    assert_eq!(cfg_fluent.max_redirects, Some(4));
    assert_eq!(cfg_fluent.max_body_bytes, Some(1024 * 1024));
    assert_eq!(cfg_fluent.block_private_ips, Some(true));
    assert_eq!(cfg_fluent.allow_loopback, Some(true));
    assert_eq!(cfg_fluent.auto_decompress, Some(false));
    assert_eq!(cfg_fluent.max_decompression_ratio, Some(50));
    assert_eq!(cfg_fluent.proxy, Some(proxy.clone()));
    assert_eq!(HttpConfig::new().with_proxy(proxy.clone()), HttpConfig::new().proxy(proxy));
    validate_http_config(&cfg_fluent).unwrap();
    assert!(validate_http_config(&HttpConfig::new().base_url("not-a-url")).is_err());

    // Live request exercising base_url, user_agent, bearer_auth, header, append_header, and omit_header.
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        let mut resp = String::new();
        for (k, v) in headers {
          resp.push_str(&format!("{k}={v}\n"));
        }
        let _ = write_http_ok(&mut sock, resp.as_bytes(), false).await;
      }
    })
    .await;

    let base_cfg = HttpConfig::new().base_url(srv.url()).header("x-keep", "yes").header("x-drop", "removed").user_agent("cordis-fluent/2.0").bearer_auth("secret-token");
    let merged = base_cfg.merge(&HttpConfig::new().omit_header("x-drop").append_header("x-tag", "v1").append_header("x-tag", "v2"));
    let (ctx, http) = crate::common::single_worker_http(merged);
    let body = http.get("/echo").send().await.unwrap().text().await.unwrap();
    assert!(body.contains("user-agent=cordis-fluent/2.0"), "body: {body}");
    assert!(body.contains("authorization=Bearer secret-token"), "body: {body}");
    assert!(body.contains("x-keep=yes"), "body: {body}");
    assert!(!body.contains("x-drop="), "omitted header must not be sent: {body}");
    assert!(body.contains("x-tag=v1") && body.contains("x-tag=v2"), "body: {body}");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_timeout_and_body_drop_cancel_upstream_socket_promptly() {
    use crate::common::{read_http_request, spawn_raw_server};
    use cordis_http::{HttpConfig, HttpErrorCode};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Total request timeout against a stalled server must cancel the upstream socket
    //    and map DEADLINE_TIMEOUT_PREFIX to HttpErrorCode::Timeout.
    let closed_tx = Arc::new(tokio::sync::Notify::new());
    let closed_srv = Arc::clone(&closed_tx);
    let stalled_srv = spawn_raw_server(move |mut sock| {
      let notify = Arc::clone(&closed_srv);
      async move {
        let mut leftover = Vec::new();
        let _ = read_http_request(&mut sock, &mut leftover).await;
        // Wait for client to close the socket upon cancellation/timeout.
        let mut buf = [0u8; 64];
        loop {
          match tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
              notify.notify_one();
              break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
          }
        }
      }
    })
    .await;

    let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().timeout(120));
    let err = http.get(stalled_srv.url_for("/hang")).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout), "expected Timeout error, got: {err:?}");
    tokio::time::timeout(Duration::from_secs(2), closed_tx.notified()).await.expect("upstream socket must close promptly on timeout cancellation");

    // 2. Dropping a streaming response mid-body triggers the abort guard and closes upstream.
    let body_closed = Arc::new(tokio::sync::Notify::new());
    let body_closed_srv = Arc::clone(&body_closed);
    let drip_srv = spawn_raw_server(move |mut sock| {
      let notify = Arc::clone(&body_closed_srv);
      async move {
        let mut leftover = Vec::new();
        let _ = read_http_request(&mut sock, &mut leftover).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").await;
        let mut buf = [0u8; 64];
        loop {
          match tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
              notify.notify_one();
              break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
          }
        }
      }
    })
    .await;

    let resp = http.get(drip_srv.url_for("/drip")).timeout(5_000).send().await.unwrap();
    drop(resp);
    tokio::time::timeout(Duration::from_secs(2), body_closed.notified()).await.expect("dropping response body must fire abort guard and close upstream socket");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn connect_codec_rejects_malformed_proxy_responses_without_httparse() {
    use crate::common::{read_http_request, spawn_raw_server};
    use cordis_http::{HttpConfig, HttpErrorCode, ProxyConfig};
    use tokio::io::AsyncWriteExt;

    let bad_responses: &[&[u8]] = &[b"HTTP/2.0 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\nX-Bare: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n", b"HTTP/1.1 99 OK\r\n\r\n"];
    for &raw_resp in bad_responses {
      let proxy = spawn_raw_server(move |mut sock| async move {
        let mut leftover = Vec::new();
        let _ = read_http_request(&mut sock, &mut leftover).await;
        let _ = sock.write_all(raw_resp).await;
      })
      .await;
      let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().proxy(ProxyConfig::http(proxy.url())));
      let err = http.get("https://example.invalid:443/test").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "malformed CONNECT response {:?} must fail with NetworkError, got {err:?}", String::from_utf8_lossy(raw_resp));
      ctx.fiber().dispose().await.unwrap();
    }
  }
}
