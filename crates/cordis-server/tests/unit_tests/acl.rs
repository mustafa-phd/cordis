use std::borrow::Cow;

use cordis_server::acl::*;
use cordis_server::protocol::RouteOptions;

#[test]
fn strip_port_handles_ipv4_hostname_and_ipv6() {
    assert_eq!(strip_port("LOCALHOST:3000"), "localhost");
    assert_eq!(strip_port("api.example.com:8443"), "api.example.com");
    assert_eq!(strip_port("[::1]:8080"), "[::1]");
    assert_eq!(strip_port("[::1]"), "[::1]");
    assert_eq!(strip_port("::1"), "::1");
    assert_eq!(strip_port("127.0.0.1:80"), "127.0.0.1");
}

#[test]
fn strict_host_port_validation_rejects_malformed_hosts() {
    let valid = [
        ("[::1]", "[::1]"),
        ("[::1]:8080", "[::1]"),
        ("::1", "::1"),
        ("localhost:3000", "localhost"),
        ("127.0.0.1:80", "127.0.0.1"),
        ("Example.COM:443", "example.com"),
    ];
    for (input, expected) in valid {
        assert_eq!(
            parse_host_without_port(input).as_deref(),
            Some(expected),
            "expected valid host for {input:?}"
        );
        assert!(
            is_allowed(Some(&AllowedHosts::LoopbackOnly), Some(input))
                == is_loopback_host(expected)
        );
    }

    let malformed = [
        "",
        "[::1]evil.com",
        "[::1]:notaport",
        "[::1]:99999",
        "[::1]:70000",
        "[::1]:+80",
        "[::1]:",
        "[::1]@attacker.example",
        "[::1",
        "[]",
        "localhost:notaport",
        "localhost:",
        "localhost:70000",
        "localhost:+3000",
        ":8080",
        "foo[bar]",
    ];
    for bad in malformed {
        assert_eq!(
            parse_host_without_port(bad),
            None,
            "expected None for malformed host {bad:?}"
        );
        assert!(
            !is_allowed(Some(&AllowedHosts::LoopbackOnly), Some(bad)),
            "LoopbackOnly must reject malformed host {bad:?}"
        );
        assert!(
            !is_allowed(
                Some(&AllowedHosts::list(["example.com", ".evil.com"])),
                Some(bad)
            ),
            "List rule must reject malformed host {bad:?}"
        );
    }

    assert!(!is_allowed(Some(&AllowedHosts::LoopbackOnly), None));
}

#[test]
fn match_host_exact_and_suffix() {
    assert!(match_host("example.com", "example.com"));
    assert!(!match_host("example.com", "api.example.com"));
    assert!(match_host(".example.com", "example.com"));
    assert!(match_host(".example.com", "api.example.com"));
    assert!(match_host(".example.com", "a.b.example.com"));
    assert!(!match_host(".example.com", "example.org"));
    assert!(!match_host(".example.com", "notexample.com"));
}

#[test]
fn postcard_roundtrip_all_types() {
    let configs = [
        AclConfig::new(),
        AclConfig::with_allowed_hosts(AllowedHosts::Any),
        AclConfig::with_allowed_hosts(AllowedHosts::LoopbackOnly),
        AclConfig::with_allowed_hosts(AllowedHosts::list(["public.example.com", ".example.org"])),
    ];
    for cfg in configs {
        let bytes = cfg.to_postcard().unwrap();
        let decoded = AclConfig::from_postcard(&bytes).unwrap();
        assert_eq!(decoded, cfg);
    }

    let rule = AllowedHosts::list([".cordis.dev"]);
    assert_eq!(
        AllowedHosts::from_postcard(&rule.to_postcard().unwrap()).unwrap(),
        rule
    );

    let opts = AclRouteOptions {
        allowed_hosts: Some(AllowedHosts::LoopbackOnly),
    };
    assert_eq!(
        AclRouteOptions::from_postcard(&opts.to_postcard().unwrap()).unwrap(),
        opts
    );
}

#[test]
fn compiled_allowed_hosts_matches_exact_suffix_and_loopback() {
    let rule = AllowedHosts::list(["API.Example.COM", ".Cordis.Dev", "[2001:db8::1]"]);
    let compiled = CompiledAllowedHosts::compile(&rule);

    for host in [
        "api.example.com",
        "API.EXAMPLE.COM:8443",
        "cordis.dev",
        "docs.cordis.dev",
        "a.b.c.cordis.dev:443",
        "[2001:db8::1]:8080",
        "localhost:3000",
        "127.0.0.1",
        "[::1]:9000",
    ] {
        assert!(
            compiled.is_allowed(Some(host)),
            "expected {host:?} to be allowed"
        );
        assert_eq!(
            compiled.is_allowed(Some(host)),
            is_allowed(Some(&rule), Some(host))
        );
    }

    for host in [
        "example.com",
        "sub.api.example.com",
        "notcordis.dev",
        "cordis.dev.evil.com",
        "evil.com",
        "",
        "[::1]evil.com",
    ] {
        assert!(
            !compiled.is_allowed(Some(host)),
            "expected {host:?} to be denied"
        );
        assert_eq!(
            compiled.is_allowed(Some(host)),
            is_allowed(Some(&rule), Some(host))
        );
    }
    assert!(!compiled.is_allowed(None));
}

#[test]
fn acl_policy_cache_reuses_compiled_route_entries() {
    let cache = AclPolicyCache::new(CompiledAllowedHosts::LoopbackOnly);
    let route_opts = AclRouteOptions::apply_to(
        RouteOptions::new(),
        AllowedHosts::list(["tenant.example.com", ".allowed.org"]),
    );

    assert_eq!(cache.cached_len(), 0);
    assert!(cache.is_allowed(42, &route_opts, Some("tenant.example.com:443")));
    assert_eq!(cache.cached_len(), 1);
    assert!(cache.is_allowed(42, &route_opts, Some("sub.allowed.org")));
    assert!(!cache.is_allowed(42, &route_opts, Some("denied.org")));
    assert_eq!(cache.cached_len(), 1);

    // Lock-free fast paths do not populate the custom cache.
    let any_opts = AclRouteOptions::apply_to(RouteOptions::new(), AllowedHosts::Any);
    let loopback_opts = AclRouteOptions::apply_to(RouteOptions::new(), AllowedHosts::LoopbackOnly);
    assert!(cache.is_allowed(43, &any_opts, Some("anything.example")));
    assert!(!cache.is_allowed(44, &loopback_opts, Some("anything.example")));
    assert!(cache.is_allowed(45, &RouteOptions::new(), Some("localhost")));
    assert_eq!(cache.cached_len(), 1);
}

#[test]
fn parse_host_without_port_cow_borrows_lowercase_inputs() {
    for (input, expected) in [
        ("api.example.com", "api.example.com"),
        ("api.example.com:8443", "api.example.com"),
        ("localhost:3000", "localhost"),
        ("[::1]:8080", "[::1]"),
        ("::1", "::1"),
    ] {
        let parsed = parse_host_without_port_cow(input).expect("valid host");
        assert!(
            matches!(parsed, Cow::Borrowed(_)),
            "expected Cow::Borrowed for already-lowercase host {input:?}"
        );
        assert_eq!(parsed.as_ref(), expected);
    }

    for (input, expected) in [
        ("API.Example.COM", "api.example.com"),
        ("LOCALHOST:3000", "localhost"),
        ("[2001:DB8::1]:443", "[2001:db8::1]"),
    ] {
        let parsed = parse_host_without_port_cow(input).expect("valid host");
        assert!(
            matches!(parsed, Cow::Owned(_)),
            "expected Cow::Owned for uppercase host {input:?}"
        );
        assert_eq!(parsed.as_ref(), expected);
    }
}
