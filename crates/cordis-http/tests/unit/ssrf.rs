use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cordis_http::ssrf::*;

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

#[test]
fn is_loopback_and_is_blocked_ip_only_exempt_native_loopback() {
    for raw in ["127.0.0.1", "127.0.1.1", "127.255.255.254", "::1"] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_loopback_ip(ip), "expected native loopback: {ip}");
        assert!(
            is_blocked_ip(ip, false),
            "loopback must be blocked when allow_loopback=false: {ip}"
        );
        assert!(
            !is_blocked_ip(ip, true),
            "native loopback must be allowed when allow_loopback=true: {ip}"
        );
    }

    // IPv6 transition/embedded loopback and all other private/reserved/metadata IPs stay blocked.
    for raw in [
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "::ffff:0:127.0.0.1",
        "64:ff9b::127.0.0.1",
        "2002:7f00:0001::1",
        "2001::1",
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "::",
        "fc00::1",
        "fe80::1",
        "fec0::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_loopback_ip(ip), "must not be native loopback: {ip}");
        assert!(is_blocked_ip(ip, false), "must be blocked (strict): {ip}");
        assert!(
            is_blocked_ip(ip, true),
            "must remain blocked when allow_loopback=true: {ip}"
        );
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
        let cache = SsrfDnsCache::with_config(DnsCacheConfig {
            capacity: 16,
            ttl: Duration::from_secs(60),
        });
        assert!(matches!(
            cache
                .resolve_host_port_with_loopback("127.0.0.1", 80, false)
                .await,
            Err(SsrfError::BlockedIp { .. })
        ));
        assert!(matches!(
            cache
                .resolve_host_port_with_loopback("localhost", 80, false)
                .await,
            Err(SsrfError::BlockedHostname { .. })
        ));
        assert!(matches!(
            cache
                .resolve_host_port_with_loopback("169.254.169.254", 80, true)
                .await,
            Err(SsrfError::BlockedIp { .. })
        ));
        let lb = cache
            .resolve_host_port_with_loopback("127.0.0.1", 8080, true)
            .await
            .expect("loopback allowed when allow_loopback=true");
        assert_eq!(lb, vec!["127.0.0.1:8080".parse().unwrap()]);
        let pub_res = cache
            .resolve_host_port_with_loopback("93.184.216.34", 443, false)
            .await
            .expect("public IP allowed");
        assert_eq!(pub_res, vec!["93.184.216.34:443".parse().unwrap()]);
    }
}
