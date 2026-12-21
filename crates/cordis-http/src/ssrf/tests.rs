use super::*;

#[test]
fn ipv4_blocklist_covers_all_private_and_reserved_ranges() {
    let blocked = [
        // 0.0.0.0/8
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 255, 255, 255),
        // 10.0.0.0/8
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 255, 255, 254),
        // 100.64.0.0/10
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 127, 255, 254),
        // 127.0.0.0/8
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 255, 255, 254),
        // 169.254.0.0/16
        Ipv4Addr::new(169, 254, 169, 254),
        // 172.16.0.0/12
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        // 192.0.0.0/24 (IETF protocol assignments)
        Ipv4Addr::new(192, 0, 0, 0),
        Ipv4Addr::new(192, 0, 0, 1),
        Ipv4Addr::new(192, 0, 0, 255),
        // 192.168.0.0/16
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 255, 254),
        // 198.18.0.0/15 (benchmarking)
        Ipv4Addr::new(198, 18, 0, 0),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 19, 255, 255),
        // 224.0.0.0/4 (multicast)
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(239, 255, 255, 255),
        // 240.0.0.0/4 (reserved + broadcast)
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
        "::",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "febf::1",
        // Deprecated site-local (fec0::/10, RFC 3879)
        "fec0::1",
        "feff::ffff",
        "ff02::1",
        // IPv4-compatible IPv6 (::a.b.c.d)
        "::127.0.0.1",
        "::169.254.169.254",
        "::10.0.0.1",
        "::192.168.1.1",
        // IPv4-mapped IPv6 (including new reserved IPv4 blocks)
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.0.0.1",
        "::ffff:198.18.0.1",
        "::ffff:240.0.0.1",
        // IPv4-translated (::ffff:0:0:0/96)
        "::ffff:0:127.0.0.1",
        "::ffff:0:93.184.216.34",
        // Discard-only (100::/64)
        "100::",
        "100::1",
        "100::ffff:ffff:ffff:ffff",
        // NAT64 well-known (64:ff9b::/96)
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::93.184.216.34",
        // NAT64 local-use (64:ff9b:1::/48)
        "64:ff9b:1::1",
        "64:ff9b:1:abcd::127.0.0.1",
        // 6to4 (2002::/16)
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2002:5db8:d822::1",
        // Teredo (2001::/32)
        "2001::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ];
    for raw in blocked {
        let ip: Ipv6Addr = raw.parse().unwrap();
        assert!(is_private_ipv6(ip), "expected blocked IPv6: {ip}");
        assert!(is_private_ip(IpAddr::V6(ip)));
    }

    let public = [
        "2001:4860:4860::8888",
        "2606:2800:220:1:248:1893:25c8:1946",
        "::93.184.216.34",
        "::ffff:93.184.216.34",
        "100:0:0:1::1",
        "64:ff9b:2::1",
        "2001:1::1",
        "2003::1",
    ];
    for raw in public {
        let ip: Ipv6Addr = raw.parse().unwrap();
        assert!(!is_private_ipv6(ip), "expected public IPv6: {ip}");
        assert!(!is_private_ip(IpAddr::V6(ip)));
    }
}

#[test]
fn blocked_hostname_and_normalization() {
    for blocked in [
        "localhost",
        "LOCALHOST",
        "localhost.",
        "LOCALHOST...",
        "sub.localhost",
        "a.b.LOCALHOST.",
    ] {
        assert!(
            is_blocked_hostname(blocked),
            "expected blocked hostname: {blocked}"
        );
    }
    for allowed in [
        "example.com",
        "localhost.example.com",
        "notlocalhost",
        ".localhost",
    ] {
        assert!(
            !is_blocked_hostname(allowed),
            "expected allowed hostname: {allowed}"
        );
    }
    assert_eq!(normalize_hostname("Example.COM."), "example.com");
    assert_eq!(normalize_hostname("[2001:DB8::1]"), "2001:db8::1");
}

#[cfg(not(target_arch = "wasm32"))]
mod cache_tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cache_hit_avoids_second_lookup_and_expires_after_ttl() {
        let cache = SsrfDnsCache::with_config(DnsCacheConfig {
            capacity: 16,
            allowed_ttl: Duration::from_millis(60),
            blocked_ttl: Duration::from_millis(40),
            lookup_timeout: Duration::from_secs(1),
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

        let lookup = {
            let calls = Arc::clone(&calls);
            move |_h: String, _p: u16| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![pub_addr])
                }
            }
        };

        let r1 = cache
            .resolve_host_port_with("Example.COM.", 443, lookup.clone())
            .await
            .unwrap();
        let r2 = cache
            .resolve_host_port_with("example.com", 443, lookup.clone())
            .await
            .unwrap();
        assert_eq!(r1.as_ref(), &[pub_addr]);
        assert_eq!(r2.as_ref(), &[pub_addr]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(80)).await;
        let _r3 = cache
            .resolve_host_port_with("example.com", 443, lookup)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_misses() {
        let cache = SsrfDnsCache::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let pub_addr: SocketAddr = "93.184.216.34:80".parse().unwrap();

        let mut handles = Vec::new();
        for _ in 0..16 {
            let cache = cache.clone();
            let calls = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                cache
                    .resolve_host_port_with("coalesce.example", 80, move |_h, _p| {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            Ok(vec![pub_addr])
                        }
                    })
                    .await
            }));
        }

        for h in handles {
            let addrs = h.await.unwrap().unwrap();
            assert_eq!(addrs.as_ref(), &[pub_addr]);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "concurrent misses must coalesce into a single lookup"
        );
    }

    #[tokio::test]
    async fn bounded_capacity_evicts_lru_in_o1() {
        let cache = SsrfDnsCache::with_config(DnsCacheConfig {
            capacity: 3,
            allowed_ttl: Duration::from_secs(60),
            blocked_ttl: Duration::from_secs(60),
            lookup_timeout: Duration::from_secs(1),
        });
        let pub_addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));

        for host in ["a.test", "b.test", "c.test"] {
            let calls = Arc::clone(&calls);
            cache
                .resolve_host_port_with(host, 80, move |_, _| {
                    let calls = Arc::clone(&calls);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(vec![pub_addr])
                    }
                })
                .await
                .unwrap();
        }
        assert_eq!(cache.len(), 3);

        // Touch a.test so b.test becomes the LRU entry.
        let _ = cache
            .resolve_host_port_with("a.test", 80, |_, _| async { panic!("should hit cache") })
            .await
            .unwrap();

        // Insert d.test -> should evict b.test, keeping len == 3.
        let _ = cache
            .resolve_host_port_with("d.test", 80, move |_, _| async move { Ok(vec![pub_addr]) })
            .await
            .unwrap();
        assert_eq!(cache.len(), 3);

        // a.test is still cached; b.test was evicted and triggers a fresh lookup.
        let _ = cache
            .resolve_host_port_with("a.test", 80, |_, _| async { panic!("a.test must hit") })
            .await
            .unwrap();
        let b_calls = Arc::new(AtomicUsize::new(0));
        let b_calls_c = Arc::clone(&b_calls);
        let _ = cache
            .resolve_host_port_with("b.test", 80, move |_, _| {
                let b_calls_c = Arc::clone(&b_calls_c);
                async move {
                    b_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![pub_addr])
                }
            })
            .await
            .unwrap();
        assert_eq!(b_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.len(), 3);
    }

    #[tokio::test]
    async fn fails_closed_on_error_timeout_empty_and_mixed_private_ips() {
        let cache = SsrfDnsCache::with_config(DnsCacheConfig {
            capacity: 16,
            allowed_ttl: Duration::from_secs(10),
            blocked_ttl: Duration::from_secs(10),
            lookup_timeout: Duration::from_millis(30),
        });

        // Blocked hostname never calls lookup.
        let err = cache
            .resolve_host_port_with("sub.localhost.", 80, |_, _| async {
                panic!("localhost must not invoke DNS")
            })
            .await
            .unwrap_err();
        assert_eq!(err, SsrfError::BlockedHostname);

        // Lookup error fails closed.
        let err = cache
            .resolve_host_port_with("err.invalid", 80, |_, _| async {
                Err(io::Error::other("nxdomain"))
            })
            .await
            .unwrap_err();
        assert_eq!(err, SsrfError::LookupFailed);

        // Empty result fails closed.
        let err = cache
            .resolve_host_port_with("empty.invalid", 80, |_, _| async { Ok(Vec::new()) })
            .await
            .unwrap_err();
        assert_eq!(err, SsrfError::EmptyAddresses);

        // Timeout fails closed.
        let err = cache
            .resolve_host_port_with("slow.invalid", 80, |_, _| async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(vec!["93.184.216.34:80".parse().unwrap()])
            })
            .await
            .unwrap_err();
        assert_eq!(err, SsrfError::LookupTimeout);

        // Mixed public + private IP list fails closed.
        let err = cache
            .resolve_host_port_with("rebind.invalid", 80, |_, _| async {
                Ok(vec![
                    "93.184.216.34:80".parse().unwrap(),
                    "169.254.169.254:80".parse().unwrap(),
                ])
            })
            .await
            .unwrap_err();
        assert_eq!(
            err,
            SsrfError::BlockedIp(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );
    }
}
