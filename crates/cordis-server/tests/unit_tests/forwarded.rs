use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cordis_server::forwarded::*;

#[test]
fn normalizes_ipv4_mapped_ipv6() {
    assert_eq!(
        parse_ip("::ffff:127.0.0.1"),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        parse_ip("::ffff:7f00:1"),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        parse_ip("[::ffff:192.0.2.10]:8443"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
    );
    assert_eq!(
        parse_ip("203.0.113.5:12345"),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    assert_eq!(
        parse_ip("[2001:db8::1]:4711"),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );
    assert_eq!(parse_ip("unknown"), None);
    assert_eq!(parse_ip("_hidden"), None);
    assert_eq!(parse_ip(""), None);
}

#[test]
fn matches_ipv4_ipv6_and_named_cidrs() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec![
        "loopback".to_string(),
        "linklocal, uniquelocal".to_string(),
        "2001:db8::/32".to_string(),
    ]))
    .unwrap();

    assert!(policy.is_trusted(parse_ip("127.0.0.1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("::ffff:127.0.0.1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("::1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("169.254.1.2").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("fe80::1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("10.1.2.3").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("172.16.5.1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("192.168.1.1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("fd12:3456::1").unwrap(), 0));
    assert!(policy.is_trusted(parse_ip("2001:db8:abcd::1").unwrap(), 0));
    assert!(!policy.is_trusted(parse_ip("203.0.113.5").unwrap(), 0));
    assert!(!policy.is_trusted(parse_ip("2001:db9::1").unwrap(), 0));
}

#[test]
fn rejects_invalid_cidr_config() {
    assert!(
        CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["10.0.0.0/33".into()])).is_err()
    );
    assert!(
        CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["not-an-ip".into()])).is_err()
    );
    assert!(
        CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["::1/129".into()])).is_err()
    );
}

#[test]
fn ignores_forwarded_headers_when_trust_proxy_none() {
    let policy = CompiledTrustProxy::None;
    let res = evaluate(
        &policy,
        Some("::ffff:198.51.100.7"),
        false,
        [
            ("host", "api.example.com:8080"),
            ("x-forwarded-for", "203.0.113.1"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "spoofed.example.com"),
        ],
    );

    assert_eq!(res.ip, "198.51.100.7");
    assert!(res.ips.is_empty());
    assert_eq!(res.protocol, "http");
    assert_eq!(res.hostname, "api.example.com");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("198.51.100.7")
    );
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("api.example.com:8080")
    );
    assert_eq!(res.outbound_x_forwarded_proto, "http");
}

#[test]
fn evaluates_hop_count_right_to_left_preventing_spoofing() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Hops(1)).unwrap();
    let res = evaluate(
        &policy,
        Some("10.0.0.1"),
        false,
        [
            ("host", "internal.local:3000"),
            ("x-forwarded-for", "1.1.1.1, 203.0.113.9"),
            ("x-forwarded-proto", "https, http"),
            ("x-forwarded-host", "evil.example, public.example:8443"),
        ],
    );

    assert_eq!(res.ip, "203.0.113.9");
    assert_eq!(res.ips, vec!["10.0.0.1", "203.0.113.9"]);
    assert_eq!(res.protocol, "http");
    assert_eq!(res.hostname, "public.example");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("203.0.113.9, 10.0.0.1")
    );
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("public.example:8443")
    );
    assert_eq!(res.outbound_x_forwarded_proto, "http");
}

#[test]
fn evaluates_cidr_chain_and_stops_at_first_untrusted_hop() {
    let policy =
        CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()])).unwrap();
    let res = evaluate(
        &policy,
        Some("::ffff:10.0.0.1"),
        false,
        [
            ("host", "internal.local"),
            ("x-forwarded-for", "1.2.3.4, 203.0.113.42, 10.0.0.2"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example.com"),
        ],
    );

    assert_eq!(res.ip, "203.0.113.42");
    assert_eq!(res.ips, vec!["10.0.0.1", "10.0.0.2", "203.0.113.42"]);
    assert_eq!(res.protocol, "https");
    assert_eq!(res.hostname, "app.example.com");
    assert_eq!(
        res.outbound_x_forwarded_for.as_deref(),
        Some("203.0.113.42, 10.0.0.2, 10.0.0.1")
    );
}

#[test]
fn parses_rfc7239_forwarded_with_quoted_ipv6_and_delimiters() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::All).unwrap();
    let res = evaluate(
        &policy,
        Some("127.0.0.1"),
        false,
        [
            ("host", "internal"),
            (
                "forwarded",
                r#"for="[2001:db8:cafe::17]:4711";proto=https;host="edge.example.com:8443", for=10.0.0.2;by=127.0.0.1"#,
            ),
        ],
    );

    assert_eq!(res.ip, "2001:db8:cafe::17");
    assert_eq!(res.ips, vec!["127.0.0.1", "10.0.0.2", "2001:db8:cafe::17"]);
    assert_eq!(res.protocol, "https");
    assert_eq!(res.hostname, "edge.example.com");
    assert_eq!(
        res.outbound_x_forwarded_host.as_deref(),
        Some("edge.example.com:8443")
    );
}

#[test]
fn fails_closed_on_malformed_forwarded_headers() {
    let policy = CompiledTrustProxy::compile(&TrustProxyConfig::All).unwrap();
    let res = evaluate(
        &policy,
        Some("10.0.0.1"),
        true,
        [
            ("host", "safe.example.com"),
            ("x-forwarded-for", "203.0.113.1, not-an-ip, 10.0.0.2"),
            ("x-forwarded-proto", "javascript"),
            ("x-forwarded-host", "evil.com/path@good.com"),
        ],
    );

    assert_eq!(res.ip, "10.0.0.2");
    assert_eq!(res.ips, vec!["10.0.0.1", "10.0.0.2"]);
    assert_eq!(res.protocol, "https");
    assert_eq!(res.hostname, "safe.example.com");
}

#[test]
fn postcard_roundtrip_config_and_eval_result() {
    let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
    let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
    let decoded_cfg: TrustProxyConfig = postcard::from_bytes(&cfg_bytes).unwrap();
    assert_eq!(decoded_cfg, cfg);

    let policy = CompiledTrustProxy::compile(&decoded_cfg).unwrap();
    let result = evaluate(
        &policy,
        Some("::ffff:127.0.0.1"),
        false,
        [
            ("host", "localhost:3000"),
            ("x-forwarded-for", "198.51.100.25"),
            ("x-forwarded-host", "example.org"),
            ("x-forwarded-proto", "https"),
        ],
    );

    let res_bytes = postcard::to_allocvec(&result).unwrap();
    let decoded_res: ForwardedEvalResult = postcard::from_bytes(&res_bytes).unwrap();
    assert_eq!(decoded_res.ip, "198.51.100.25");
    assert_eq!(decoded_res.ips, vec!["127.0.0.1", "198.51.100.25"]);
    assert_eq!(decoded_res.protocol, "https");
    assert_eq!(decoded_res.hostname, "example.org");
}

#[test]
fn forwarded_quoted_pair_handles_multibyte_utf8_trailing_backslash_and_ascii_escapes() {
    let policy =
        CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["loopback".to_string()]))
            .expect("policy should compile");

    // 2-byte UTF-8 character after backslash must not panic and falls back safely.
    let res_2byte = evaluate(
        &policy,
        Some("127.0.0.1"),
        false,
        [
            ("host", "example.com"),
            ("forwarded", "for=\"\\\u{00e9}\";proto=https"),
        ],
    );
    assert_eq!(res_2byte.ip, "127.0.0.1");
    assert_eq!(res_2byte.protocol, "https");
    assert_eq!(res_2byte.hostname, "example.com");

    // 4-byte UTF-8 character after backslash must not panic and keeps subsequent params aligned.
    let res_4byte = evaluate(
        &policy,
        Some("127.0.0.1"),
        false,
        [
            ("host", "example.com"),
            ("forwarded", "for=\"\\\u{1f600}\";proto=https"),
        ],
    );
    assert_eq!(res_4byte.ip, "127.0.0.1");
    assert_eq!(res_4byte.protocol, "https");
    assert_eq!(res_4byte.hostname, "example.com");

    // Trailing unclosed backslash terminates cleanly as an unclosed quote (`None`).
    let res_trailing = evaluate(
        &policy,
        Some("127.0.0.1"),
        false,
        [("host", "example.com"), ("forwarded", "for=\"\\")],
    );
    assert_eq!(res_trailing.ip, "127.0.0.1");
    assert_eq!(res_trailing.protocol, "http");
    assert_eq!(res_trailing.hostname, "example.com");

    // Valid ASCII `\"` and `\\` escapes inside quoted strings preserve parser alignment.
    let res_ascii = evaluate(
        &policy,
        Some("127.0.0.1"),
        false,
        [
            ("host", "internal.local"),
            (
                "forwarded",
                r#"by="proxy\\\"node";for="203.0.113.10";proto="https";host="edge.example.com""#,
            ),
        ],
    );
    assert_eq!(res_ascii.ip, "203.0.113.10");
    assert_eq!(res_ascii.ips, vec!["127.0.0.1", "203.0.113.10"]);
    assert_eq!(res_ascii.protocol, "https");
    assert_eq!(res_ascii.hostname, "edge.example.com");
}

#[test]
fn cidr_trie_matches_slash_zero_v4_and_v6() {
    let mut v4_all = CidrTrie::new();
    v4_all.insert(Cidr::parse("0.0.0.0/0").unwrap());
    assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
    assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))));
    assert!(v4_all.contains(IpAddr::V6("::ffff:198.51.100.1".parse().unwrap())));
    assert!(!v4_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let mut v6_all = CidrTrie::new();
    v6_all.insert(Cidr::parse("::/0").unwrap());
    assert!(v6_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(v6_all.contains(IpAddr::V6("2001:db8::1".parse().unwrap())));
    assert!(!v6_all.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
}

#[test]
fn cidr_trie_matches_host_routes_slash_32_and_128() {
    let mut trie = CidrTrie::new();
    trie.insert(Cidr::parse("192.0.2.42/32").unwrap());
    trie.insert(Cidr::parse("2001:db8::dead:beef/128").unwrap());

    assert!(trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
    assert!(!trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 43))));
    assert!(!trie.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 41))));
    assert!(trie.contains(IpAddr::V6("2001:db8::dead:beef".parse().unwrap())));
    assert!(!trie.contains(IpAddr::V6("2001:db8::dead:beee".parse().unwrap())));
}

#[test]
fn cidr_trie_overlapping_prefixes_parity_both_orders() {
    let specs = [
        "10.0.0.0/8",
        "10.20.30.0/24",
        "10.20.30.40/32",
        "172.16.0.0/12",
        "192.168.1.128/25",
        "fc00::/7",
        "fd12:3456:789a::/48",
        "fd12:3456:789a::1/128",
        "2001:db8::/32",
    ];
    let cidrs: Vec<Cidr> = specs.iter().map(|s| Cidr::parse(s).unwrap()).collect();

    let mut forward = CidrTrie::new();
    for &c in &cidrs {
        forward.insert(c);
    }
    let mut reverse = CidrTrie::new();
    for &c in cidrs.iter().rev() {
        reverse.insert(c);
    }

    let probes: Vec<IpAddr> = [
        "10.0.0.1",
        "10.20.30.40",
        "10.20.30.41",
        "10.255.255.255",
        "11.0.0.1",
        "172.15.255.255",
        "172.16.0.1",
        "172.31.255.254",
        "172.32.0.1",
        "192.168.1.127",
        "192.168.1.128",
        "192.168.1.255",
        "::ffff:10.20.30.40",
        "::ffff:192.168.1.200",
        "::ffff:192.168.1.1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fd12:3456:789a::2",
        "fe00::1",
        "2001:db8:ffff::1",
        "2001:db9::1",
    ]
    .iter()
    .map(|s| s.parse::<IpAddr>().unwrap())
    .collect();

    for ip in probes {
        let expected = cidrs.iter().any(|c| c.contains(ip));
        assert_eq!(forward.contains(ip), expected, "forward mismatch for {ip}");
        assert_eq!(reverse.contains(ip), expected, "reverse mismatch for {ip}");
    }
}

#[test]
fn cidr_trie_prefix_buckets_collapse_slash_zero_and_deduplicate() {
    let mut trie = CidrTrie::new();
    trie.insert(Cidr::parse("10.0.0.0/8").unwrap());
    trie.insert(Cidr::parse("10.1.2.0/24").unwrap());
    trie.insert(Cidr::parse("10.1.2.3/32").unwrap());
    assert_eq!(trie.v4_bucket_count(), 3);

    // Inserting 0.0.0.0/0 enables the O(1) fast path and clears narrower IPv4 buckets.
    trie.insert(Cidr::parse("0.0.0.0/0").unwrap());
    assert!(trie.is_v4_any());
    assert_eq!(trie.v4_bucket_count(), 0);
    assert!(trie.contains("198.51.100.7".parse().unwrap()));
    assert!(trie.contains("::ffff:198.51.100.7".parse().unwrap()));
    assert!(!trie.contains("2001:db8::1".parse().unwrap()));

    // Subsequent IPv4 inserts remain a no-op under v4_any.
    trie.insert(Cidr::parse("192.0.2.0/24").unwrap());
    assert_eq!(trie.v4_bucket_count(), 0);
}
