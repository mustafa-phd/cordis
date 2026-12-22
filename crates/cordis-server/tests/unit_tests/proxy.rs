use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cordis_server::body::Headers;
use cordis_server::proxy::*;
use url::Url;

#[test]
fn target_validation_accepts_and_rejects() {
    for valid in [
        "",
        "http:",
        "HTTPS:",
        "https://example.com/",
        "https://example.com/api/v1/",
    ] {
        assert!(
            ProxyConfig::new(valid).validate().is_ok(),
            "expected valid target: {valid:?}"
        );
    }
    for invalid in [
        "https://example.com",
        "https://example.com/api/v1",
        "https://example.com/?key=value",
        "https://example.com/#fragment",
        "https:///",
        "file:",
        "file:///",
    ] {
        assert!(
            ProxyConfig::new(invalid).validate().is_err(),
            "expected invalid target: {invalid:?}"
        );
    }
}

#[test]
fn sanitize_ws_close_code_restricts_to_allowed_range() {
    assert_eq!(sanitize_ws_close_code(1000), 1000);
    assert_eq!(sanitize_ws_close_code(1001), 1000);
    assert_eq!(sanitize_ws_close_code(1005), 1000);
    assert_eq!(sanitize_ws_close_code(1006), 1000);
    assert_eq!(sanitize_ws_close_code(1015), 1000);
    assert_eq!(sanitize_ws_close_code(3000), 3000);
    assert_eq!(sanitize_ws_close_code(4999), 4999);
    assert_eq!(sanitize_ws_close_code(5000), 1000);
}

#[test]
fn postcard_roundtrip_config_and_policy() {
    for allow_private in [false, true] {
        let cfg = ProxyConfig::new("https://example.com/api/")
            .with_isolate_origin(true)
            .with_allow_private_targets(allow_private)
            .with_request_header("Authorization", "X-Upstream-Auth")
            .with_request_header("cookie", "x-upstream-cookie");
        let cfg_bytes = cfg.to_postcard().unwrap();
        let cfg_decoded = ProxyConfig::from_postcard(&cfg_bytes).unwrap();
        assert_eq!(cfg_decoded, cfg);
        assert_eq!(cfg_decoded.allow_private_targets, allow_private);

        let policy = Policy::new(&cfg).unwrap();
        assert_eq!(policy.allow_private_targets, allow_private);
        let pol_bytes = policy.to_postcard().unwrap();
        let pol_decoded = Policy::from_postcard(&pol_bytes).unwrap();
        assert_eq!(pol_decoded, policy);
        assert_eq!(pol_decoded.allow_private_targets, allow_private);
    }
}

#[test]
fn prefix_policy_blocks_encoded_and_double_encoded_dot_traversal() {
    let policy = Policy::new(&ProxyConfig::new("https://example.com/api/v1/")).unwrap();

    for escape in [
        "https://example.com/api/v1/%2e%2e/admin",
        "https://example.com/api/v1/%2E%2e/admin",
        "https://example.com/api/v1/%2e%2E/admin",
        "https://example.com/api/v1/%2e%2e%2fadmin",
        "https://example.com/api/v1/%2e%2e%5cadmin",
        "https://example.com/api/v1/%252e%252e/admin",
        "https://example.com/api/v1/%252E%252e%252fadmin",
        "https://example.com/api/v1/%25252e%25252e/admin",
        "https://example.com/api/v1/.%2e/admin",
        "https://example.com/api/v1/%2e./admin",
        "https://example.com/api/v1/%2e%2e",
    ] {
        let url = Url::parse(escape).unwrap();
        assert!(
            !policy.contains(&url),
            "expected traversal URL to be rejected: {escape}"
        );
    }

    // Legitimate prefix paths continue to pass.
    for valid in [
        "https://example.com/api/v1/users/42",
        "https://example.com/api/v1/files/report%2epdf",
        "https://example.com/api/v1/sub/%2e/item",
        "https://example.com/api/v1/foo%2e%2e/bar",
    ] {
        let url = Url::parse(valid).unwrap();
        assert!(
            policy.contains(&url),
            "expected legitimate prefix URL to pass: {valid}"
        );
    }

    let located = policy.locate("/users/42", "/users/42?ok=1", "", &["http", "https"]);
    assert_eq!(
        located.as_ref().map(Url::as_str),
        Some("https://example.com/api/v1/users/42?ok=1")
    );
    assert!(
        policy
            .locate("/%2e%2e/admin", "/%2e%2e/admin", "", &["http", "https"])
            .is_none()
    );
    assert!(
        policy
            .locate(
                "/%252e%252e/admin",
                "/%252e%252e/admin",
                "",
                &["http", "https"]
            )
            .is_none()
    );
}

#[test]
fn ssrf_ip_classification_blocks_private_and_allows_public() {
    let blocked_v4 = [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 255, 255, 255),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 127, 255, 254),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 255, 255, 254),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 0, 0, 1),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 255, 254),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 19, 255, 254),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(239, 255, 255, 255),
        Ipv4Addr::new(240, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ];
    for ip in blocked_v4 {
        assert!(is_private_ip(IpAddr::V4(ip)), "expected blocked IPv4: {ip}");
    }

    let public_v4 = [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(93, 184, 216, 34),
        Ipv4Addr::new(100, 63, 255, 255),
        Ipv4Addr::new(100, 128, 0, 1),
        Ipv4Addr::new(172, 15, 255, 255),
        Ipv4Addr::new(172, 32, 0, 1),
        Ipv4Addr::new(192, 0, 1, 1),
        Ipv4Addr::new(192, 167, 1, 1),
        Ipv4Addr::new(198, 17, 255, 255),
        Ipv4Addr::new(198, 20, 0, 1),
    ];
    for ip in public_v4 {
        assert!(!is_private_ip(IpAddr::V4(ip)), "expected public IPv4: {ip}");
    }

    let blocked_v6 = [
        "::",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "febf::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.0.0.1",
        "::ffff:198.18.0.1",
        "::ffff:240.0.0.1",
        "::ffff:0:127.0.0.1",
        "100::1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
        "2001::1",
        "2002:7f00:1::1",
    ];
    for raw in blocked_v6 {
        let ip: Ipv6Addr = raw.parse().unwrap();
        assert!(is_private_ip(IpAddr::V6(ip)), "expected blocked IPv6: {ip}");
    }

    let public_v6: [&str; 3] = [
        "2001:4860:4860::8888",
        "2606:2800:220:1:248:1893:25c8:1946",
        "::ffff:93.184.216.34",
    ];
    for raw in public_v6 {
        let ip: Ipv6Addr = raw.parse().unwrap();
        assert!(!is_private_ip(IpAddr::V6(ip)), "expected public IPv6: {ip}");
    }
}

#[test]
fn open_and_scheme_policies_block_private_hosts_unless_opted_in() {
    for target in ["", "http:"] {
        let default_policy = Policy::new(&ProxyConfig::new(target)).unwrap();
        for blocked in [
            "http://127.0.0.1:8080/secret",
            "http://localhost:8080/secret",
            "http://sub.localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://[::1]:8080/secret",
            "http://[::ffff:127.0.0.1]:8080/secret",
        ] {
            let url = Url::parse(blocked).unwrap();
            assert!(
                !default_policy.contains(&url),
                "expected {blocked} blocked for target {target:?}"
            );
        }
        assert!(default_policy.contains(&Url::parse("http://93.184.216.34/ok").unwrap()));

        let permissive =
            Policy::new(&ProxyConfig::new(target).with_allow_private_targets(true)).unwrap();
        assert!(permissive.contains(&Url::parse("http://127.0.0.1:8080/ok").unwrap()));
        assert!(permissive.contains(&Url::parse("http://localhost:8080/ok").unwrap()));
    }

    // Prefix policies still allow explicitly configured private upstreams by default.
    let prefix_policy = Policy::new(&ProxyConfig::new("http://127.0.0.1:8080/api/")).unwrap();
    assert!(prefix_policy.contains(&Url::parse("http://127.0.0.1:8080/api/health").unwrap()));
}

#[test]
fn blocked_header_filter_handles_more_than_16_connection_tokens() {
    let mut tokens = Vec::new();
    let mut incoming = Headers::new();
    for i in 0..20 {
        let name = format!("X-Hop-{i}");
        tokens.push(name.clone());
        incoming.append(name, format!("v{i}"));
    }
    incoming.set("Connection", tokens.join(", "));
    incoming.set("X-Keep", "kept");

    let policy = Policy::new(&ProxyConfig::new("http://127.0.0.1:8080/")).unwrap();
    let patch = forward_request_headers(&incoming, &policy, RESERVED_REQUEST_HEADERS);
    let merged = cordis_http::merge_headers([&patch]);
    for i in 0..20 {
        assert!(
            merged.get(&format!("x-hop-{i}")).is_none(),
            "x-hop-{i} should be stripped via Connection header"
        );
    }
    assert_eq!(merged.get("x-keep"), Some("kept"));
}

fn raw_prefix_policy(base_href: &str, decoded_base_href: &str) -> Policy {
    Policy {
        target: base_href.to_owned(),
        target_kind: TargetKind::Prefix {
            base_href: base_href.to_owned(),
            decoded_base_href: decoded_base_href.to_owned(),
        },
        isolate_origin: false,
        allow_private_targets: false,
        header_sources: Default::default(),
        skip_passthrough: Default::default(),
    }
}

#[test]
fn prefix_policy_enforces_segment_boundaries_without_trailing_slash() {
    let direct = raw_prefix_policy("https://api.internal/v1", "https://api.internal/v1");
    let roundtripped = Policy::from_postcard(&direct.to_postcard().unwrap()).unwrap();

    for policy in [&direct, &roundtripped] {
        for rejected in [
            "https://api.internal/v12/admin",
            "https://api.internal/v1-internal",
            "https://api.internal/v1/%2e%2e/v12/admin",
            "https://api.internal/v1%2fadmin",
            "https://api.internal/v1%2Fadmin",
        ] {
            let url = Url::parse(rejected).unwrap();
            assert!(
                !policy.contains(&url),
                "expected non-boundary URL to be rejected: {rejected}"
            );
        }

        for accepted in [
            "https://api.internal/v1",
            "https://api.internal/v1/",
            "https://api.internal/v1/users/42",
            "https://api.internal/v1?active=true",
            "https://api.internal/v1#section",
        ] {
            let url = Url::parse(accepted).unwrap();
            assert!(
                policy.contains(&url),
                "expected valid boundary URL to be accepted: {accepted}"
            );
        }
    }

    let origin_direct = raw_prefix_policy("https://api.internal", "https://api.internal");
    let origin_roundtripped = Policy::from_postcard(&origin_direct.to_postcard().unwrap()).unwrap();

    for policy in [&origin_direct, &origin_roundtripped] {
        for rejected in [
            "https://api.internal.evil.com/v1",
            "https://api.internal:8080/v1",
            "https://api.internal@evil.com/v1",
        ] {
            let url = Url::parse(rejected).unwrap();
            assert!(
                !policy.contains(&url),
                "expected host-suffix URL to be rejected: {rejected}"
            );
        }

        for accepted in [
            "https://api.internal",
            "https://api.internal/",
            "https://api.internal/v1",
            "https://api.internal/?ok=1",
            "https://api.internal/#top",
        ] {
            let url = Url::parse(accepted).unwrap();
            assert!(
                policy.contains(&url),
                "expected origin-matched URL to be accepted: {accepted}"
            );
        }
    }
}

#[test]
fn prefix_policy_rejects_empty_prefix_and_preserves_trailing_slash_behavior() {
    for (base_href, decoded_base_href) in [
        ("", ""),
        ("", "https://api.internal/v1"),
        ("https://api.internal/v1", ""),
    ] {
        let direct = raw_prefix_policy(base_href, decoded_base_href);
        let roundtripped = Policy::from_postcard(&direct.to_postcard().unwrap()).unwrap();
        let url = Url::parse("https://api.internal/v1/users").unwrap();
        assert!(
            !direct.contains(&url),
            "expected empty prefix ({base_href:?}, {decoded_base_href:?}) to be rejected"
        );
        assert!(
            !roundtripped.contains(&url),
            "expected deserialized empty prefix ({base_href:?}, {decoded_base_href:?}) to be rejected"
        );
    }

    let trailing = Policy::new(&ProxyConfig::new("https://api.internal/v1/")).unwrap();
    let trailing_roundtripped = Policy::from_postcard(&trailing.to_postcard().unwrap()).unwrap();
    for policy in [&trailing, &trailing_roundtripped] {
        assert!(policy.contains(&Url::parse("https://api.internal/v1/").unwrap()));
        assert!(policy.contains(&Url::parse("https://api.internal/v1/items?id=1").unwrap()));
        assert!(!policy.contains(&Url::parse("https://api.internal/v1").unwrap()));
        assert!(!policy.contains(&Url::parse("https://api.internal/v12/admin").unwrap()));
    }
}
