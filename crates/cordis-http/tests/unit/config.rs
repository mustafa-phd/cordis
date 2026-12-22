use std::sync::Arc;

use cordis_spec::{ConfigValue, SchemaType};
use url::Url;

use cordis_http::config::*;

#[test]
fn compiled_no_proxy_matches_all_rules() {
    let rules = vec![
        "example.com".to_owned(),
        ".corp.local".to_owned(),
        "*.wild.internal".to_owned(),
        "port-only.test:8080".to_owned(),
        "default-http.test:80".to_owned(),
        "default-https.test:443".to_owned(),
        "[::1]".to_owned(),
        "[2001:db8::1]:9443".to_owned(),
    ];
    let compiled = compile_no_proxy(&rules);

    let cases = [
        ("http://example.com/a", true),
        ("https://sub.example.com./a", true),
        ("https://notexample.com/a", false),
        ("http://corp.local/", true),
        ("http://a.b.corp.local/", true),
        ("https://svc.wild.internal/", true),
        ("http://port-only.test:8080/", true),
        ("http://port-only.test:9090/", false),
        ("http://default-http.test/", true),
        ("ws://default-http.test/ws", true),
        ("https://default-http.test/", false),
        ("https://default-https.test/", true),
        ("wss://default-https.test/ws", true),
        ("http://[::1]:3000/", true),
        ("https://[2001:db8::1]:9443/", true),
        ("https://[2001:db8::1]:443/", false),
    ];

    for (raw, expected) in cases {
        let url = Url::parse(raw).unwrap();
        assert_eq!(
            compiled.matches(&url),
            expected,
            "compiled mismatch for {raw}"
        );
        assert_eq!(
            bypass_proxy(&url, Some(&rules)),
            expected,
            "bypass_proxy mismatch for {raw}"
        );
    }

    let wild = compile_no_proxy(&["*".to_owned()]);
    assert!(wild.is_wildcard());
    assert!(wild.matches(&Url::parse("https://anything.invalid/").unwrap()));
}

#[test]
fn compiled_no_proxy_threshold_switches_to_indexed_and_drops_dot_domain() {
    // Compile-time and layout verification that `dot_domain` is removed from `CompiledNoProxyRule`.
    let rule = CompiledNoProxyRule {
        domain: "example.com".to_owned(),
        port: Some(443),
    };
    assert_eq!(rule.domain, "example.com");
    assert_eq!(rule.port, Some(443));
    assert!(
        std::mem::size_of::<CompiledNoProxyRule>() < std::mem::size_of::<String>() * 2,
        "CompiledNoProxyRule should not carry an extra dot_domain String field"
    );

    let empty = CompiledNoProxy::default();
    assert!(empty.is_linear());
    assert!(!empty.is_indexed());
    assert!(!empty.is_wildcard());
    assert!(!empty.matches(&Url::parse("https://example.com/").unwrap()));

    // Exactly NO_PROXY_INDEX_THRESHOLD valid rules plus malformed entries stays linear.
    let mut at_threshold: Vec<String> = (0..NO_PROXY_INDEX_THRESHOLD)
        .map(|i| format!("svc-{i}.internal.local"))
        .collect();
    at_threshold.push(String::new());
    at_threshold.push("bad host:80".to_owned());
    at_threshold.push("example.com:99999".to_owned());
    let linear = compile_no_proxy(&at_threshold);
    assert!(linear.is_linear());
    assert!(!linear.is_indexed());
    assert!(linear.matches(&Url::parse("https://api.svc-0.internal.local/").unwrap()));
    assert!(
        linear.matches(
            &Url::parse(&format!(
                "https://svc-{}.internal.local/",
                NO_PROXY_INDEX_THRESHOLD - 1
            ))
            .unwrap()
        )
    );
    assert!(!linear.matches(&Url::parse("https://other.internal.local/").unwrap()));

    // One additional valid rule switches to the suffix index.
    let mut above_threshold = at_threshold;
    above_threshold.push(format!("svc-{NO_PROXY_INDEX_THRESHOLD}.internal.local"));
    let indexed = compile_no_proxy(&above_threshold);
    assert!(indexed.is_indexed());
    assert!(!indexed.is_linear());
    assert!(indexed.matches(&Url::parse("https://api.svc-0.internal.local/").unwrap()));
    assert!(
        indexed.matches(
            &Url::parse(&format!(
                "https://sub.svc-{NO_PROXY_INDEX_THRESHOLD}.internal.local/"
            ))
            .unwrap()
        )
    );
    assert!(!indexed.matches(&Url::parse("https://other.internal.local/").unwrap()));

    // Wildcard anywhere in a large list selects the wildcard fast path.
    let mut with_wildcard = above_threshold;
    with_wildcard.push("*".to_owned());
    let wildcard = compile_no_proxy(&with_wildcard);
    assert!(wildcard.is_wildcard());
    assert!(wildcard.matches(&Url::parse("https://anything.external.test/").unwrap()));
    assert!(wildcard.matches(&Url::parse("data:text/plain,hello").unwrap()));
    assert!(bypass_proxy(
        &Url::parse("data:text/plain,hello").unwrap(),
        Some(&with_wildcard)
    ));
}

#[test]
fn no_proxy_linear_indexed_and_streaming_parity() {
    // Small rule set (<= threshold) tested in both linear mode and padded indexed mode.
    let core_rules = vec![
        "EXAMPLE.COM".to_owned(),
        ".corp.local.".to_owned(),
        "*.wild.internal".to_owned(),
        "multi.test:8080".to_owned(),
        "multi.test:9090".to_owned(),
        "multi.test:8080".to_owned(),
        "subsumed-a.test:8080".to_owned(),
        "subsumed-a.test".to_owned(),
        "subsumed-b.test".to_owned(),
        "subsumed-b.test:8080".to_owned(),
        "child.parent.test:8080".to_owned(),
        "parent.test:9090".to_owned(),
        "default-http.test:80".to_owned(),
        "default-https.test:443".to_owned(),
        "[::1]".to_owned(),
        "[2001:db8::1]:9443".to_owned(),
    ];
    let linear = compile_no_proxy(&core_rules);
    assert!(linear.is_linear());

    let mut padded_rules = core_rules.clone();
    padded_rules.extend([
        "2001:db8::2".to_owned(),
        "127.0.0.1".to_owned(),
        "10.0.0.1:8080".to_owned(),
        "münchen.de".to_owned(),
        "bücher.example:8443".to_owned(),
        "xn--caf-dma.test".to_owned(),
        // Malformed entries must be safely ignored by all matchers.
        String::new(),
        ":".to_owned(),
        ".".to_owned(),
        "*.".to_owned(),
        "bad host".to_owned(),
        "bad.test:abc".to_owned(),
        "bad.test:99999".to_owned(),
        "[::1".to_owned(),
        "[not-ipv6]:80".to_owned(),
    ]);
    for i in 0..20 {
        padded_rules.push(format!("pad-{i}.unused.invalid"));
    }
    let indexed = compile_no_proxy(&padded_rules);
    assert!(indexed.is_indexed());

    // Core cases verified across linear, indexed, streaming, and HttpConfig (cached & uncached).
    let core_cases = [
        ("http://example.com/", true),
        ("https://sub.example.com./path", true),
        ("https://notexample.com/", false),
        ("http://corp.local/", true),
        ("http://a.b.corp.local./", true),
        ("https://svc.wild.internal/", true),
        ("https://wild.internal/", true),
        ("http://multi.test:8080/", true),
        ("http://sub.multi.test:9090/", true),
        ("http://multi.test:7070/", false),
        ("http://multi.test/", false),
        ("http://subsumed-a.test:1234/", true),
        ("https://sub.subsumed-a.test/", true),
        ("http://subsumed-b.test:1234/", true),
        ("https://sub.subsumed-b.test/", true),
        // Child port mismatch must still fall through to matching parent domain + port.
        ("http://child.parent.test:8080/", true),
        ("http://child.parent.test:9090/", true),
        ("http://child.parent.test:7070/", false),
        ("http://default-http.test/", true),
        ("ws://default-http.test/ws", true),
        ("https://default-http.test/", false),
        ("https://default-https.test/", true),
        ("wss://default-https.test/ws", true),
        ("http://default-https.test/", false),
        ("http://[::1]:3000/", true),
        ("http://[::1]/", true),
        ("https://[2001:db8::1]:9443/", true),
        ("https://[2001:db8::1]:443/", false),
        ("https://unmatched.external.org/", false),
        ("data:text/plain,hello", false),
    ];

    let mut cached_linear_cfg = HttpConfig {
        no_proxy: Some(core_rules.clone()),
        ..HttpConfig::default()
    };
    cached_linear_cfg.precompile_no_proxy();
    let uncached_linear_cfg = HttpConfig {
        no_proxy: Some(core_rules.clone()),
        ..HttpConfig::default()
    };

    let mut cached_indexed_cfg = HttpConfig {
        no_proxy: Some(padded_rules.clone()),
        ..HttpConfig::default()
    };
    cached_indexed_cfg.precompile_no_proxy();
    let uncached_indexed_cfg = HttpConfig {
        no_proxy: Some(padded_rules.clone()),
        ..HttpConfig::default()
    };

    for (raw_url, expected) in core_cases {
        let url = Url::parse(raw_url).unwrap();
        assert_eq!(linear.matches(&url), expected, "linear mismatch: {raw_url}");
        assert_eq!(
            indexed.matches(&url),
            expected,
            "indexed mismatch: {raw_url}"
        );
        assert_eq!(
            bypass_proxy(&url, Some(&core_rules)),
            expected,
            "streaming core mismatch: {raw_url}"
        );
        assert_eq!(
            bypass_proxy(&url, Some(&padded_rules)),
            expected,
            "streaming padded mismatch: {raw_url}"
        );
        assert_eq!(
            cached_linear_cfg.bypass_proxy(&url),
            expected,
            "cached linear HttpConfig mismatch: {raw_url}"
        );
        assert_eq!(
            uncached_linear_cfg.bypass_proxy(&url),
            expected,
            "uncached linear HttpConfig mismatch: {raw_url}"
        );
        assert_eq!(
            cached_indexed_cfg.bypass_proxy(&url),
            expected,
            "cached indexed HttpConfig mismatch: {raw_url}"
        );
        assert_eq!(
            uncached_indexed_cfg.bypass_proxy(&url),
            expected,
            "uncached indexed HttpConfig mismatch: {raw_url}"
        );
    }

    // Extended cases (bare IPv6, IPv4, IDNA, malformed rules) verified across linear, indexed, and streaming.
    let extra_only = vec![
        "2001:db8::2".to_owned(),
        "127.0.0.1".to_owned(),
        "10.0.0.1:8080".to_owned(),
        "münchen.de".to_owned(),
        "bücher.example:8443".to_owned(),
        "xn--caf-dma.test".to_owned(),
        "bad.test:99999".to_owned(),
    ];
    let extra_linear = compile_no_proxy(&extra_only);
    assert!(extra_linear.is_linear());

    let extra_cases = [
        ("http://[2001:db8::2]:8080/", true),
        ("http://127.0.0.1:3000/", true),
        ("http://10.0.0.1:8080/", true),
        ("http://10.0.0.1:9090/", false),
        ("https://münchen.de/", true),
        ("https://sub.xn--mnchen-3ya.de./", true),
        ("https://bücher.example:8443/", true),
        ("https://bücher.example:443/", false),
        ("https://café.test/", true),
        ("http://bad.test:9999/", false),
    ];

    for (raw_url, expected) in extra_cases {
        let url = Url::parse(raw_url).unwrap();
        assert_eq!(
            extra_linear.matches(&url),
            expected,
            "extra linear mismatch: {raw_url}"
        );
        assert_eq!(
            indexed.matches(&url),
            expected,
            "extra indexed mismatch: {raw_url}"
        );
        assert_eq!(
            bypass_proxy(&url, Some(&padded_rules)),
            expected,
            "extra streaming mismatch: {raw_url}"
        );
    }
}

#[test]
#[ignore = "manual release benchmark for hybrid no_proxy scaling"]
fn bench_no_proxy_hybrid_and_streaming() {
    use std::hint::black_box;
    use std::time::Instant;

    let miss_url = Url::parse("https://api.v2.external-service.example.org/items").unwrap();
    for &r in &[10usize, 50, 200, 1000] {
        let rules: Vec<String> = (0..r)
            .map(|i| format!(".svc-{i}.internal.corp.local"))
            .collect();
        let compiled = compile_no_proxy(&rules);
        let early_hit_url = Url::parse("https://api.svc-0.internal.corp.local/items").unwrap();
        let tail_hit_url = Url::parse(&format!(
            "https://api.svc-{}.internal.corp.local/items",
            r - 1
        ))
        .unwrap();

        let iters = 100_000u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(compiled.matches(black_box(&miss_url)));
        }
        let miss_ns = t0.elapsed().as_nanos() as f64 / f64::from(iters);

        let t1 = Instant::now();
        for _ in 0..iters {
            black_box(compiled.matches(black_box(&tail_hit_url)));
        }
        let tail_ns = t1.elapsed().as_nanos() as f64 / f64::from(iters);

        let stream_iters = if r <= 200 { 10_000u32 } else { 2_000u32 };
        let t2 = Instant::now();
        for _ in 0..stream_iters {
            black_box(bypass_proxy(black_box(&miss_url), Some(black_box(&rules))));
        }
        let stream_miss_ns = t2.elapsed().as_nanos() as f64 / f64::from(stream_iters);

        let t3 = Instant::now();
        for _ in 0..iters {
            black_box(bypass_proxy(
                black_box(&early_hit_url),
                Some(black_box(&rules)),
            ));
        }
        let stream_early_ns = t3.elapsed().as_nanos() as f64 / f64::from(iters);

        println!(
            "R={r:>4} | mode={:<7} | compiled_miss={miss_ns:>6.1} ns | compiled_tail_hit={tail_ns:>6.1} ns | stream_miss={stream_miss_ns:>7.1} ns | stream_early_hit={stream_early_ns:>5.1} ns",
            if compiled.is_indexed() {
                "indexed"
            } else {
                "linear"
            }
        );
    }
}

#[test]
fn http_config_direct_no_proxy_mutation_invalidates_cache() {
    let mut cfg = RequestConfig::new()
        .no_proxy(vec!["internal.local".to_owned()])
        .config;
    assert!(cfg.compiled_no_proxy().is_some());

    let internal = Url::parse("https://api.internal.local/v1").unwrap();
    let added = Url::parse("https://added.local/v1").unwrap();
    assert!(cfg.bypass_proxy(&internal));
    assert!(!cfg.bypass_proxy(&added));

    // Direct in-place push invalidates the precompiled snapshot.
    cfg.no_proxy
        .as_mut()
        .unwrap()
        .push("added.local".to_owned());
    assert!(cfg.compiled_no_proxy().is_none());
    assert!(cfg.bypass_proxy(&internal));
    assert!(cfg.bypass_proxy(&added));

    // Direct in-place replacement invalidates the precompiled snapshot.
    cfg.no_proxy.as_mut().unwrap()[0] = "other.local".to_owned();
    assert!(!cfg.bypass_proxy(&internal));
    assert!(cfg.bypass_proxy(&Url::parse("https://other.local/").unwrap()));

    // Direct mutation to empty or None disables bypass.
    cfg.no_proxy.as_mut().unwrap().clear();
    assert!(!cfg.bypass_proxy(&added));
    cfg.no_proxy = None;
    assert!(!cfg.bypass_proxy(&added));
}

#[test]
fn http_config_merge_all_reuses_fresh_cache_and_recompiles_stale() {
    let base = RequestConfig::new()
        .no_proxy(vec!["internal.local".to_owned()])
        .config;
    let base_arc = base
        .compiled_no_proxy()
        .expect("base should be precompiled");

    let merged = HttpConfig::merge_all([&base, &HttpConfig::default()]);
    let merged_arc = merged
        .compiled_no_proxy()
        .expect("merged should reuse precompiled cache");
    assert!(Arc::ptr_eq(&base_arc, &merged_arc));

    // Mutating `base.no_proxy` directly causes `merge_all` to recompile cleanly.
    let mut mutated = base.clone();
    mutated
        .no_proxy
        .as_mut()
        .unwrap()
        .push("extra.local".to_owned());
    let remerged = HttpConfig::merge_all([&mutated]);
    let remerged_arc = remerged
        .compiled_no_proxy()
        .expect("remerged should compile mutated rules");
    assert!(!Arc::ptr_eq(&base_arc, &remerged_arc));
    assert!(remerged.bypass_proxy(&Url::parse("https://extra.local/").unwrap()));
}

#[test]
fn http_config_postcard_round_trip_identical_with_precompiled_cache() {
    let raw = HttpConfig {
        base_url: Some("https://api.example.com".to_owned()),
        timeout: Some(1500),
        keep_alive: Some(true),
        proxy_agent: Some("http://127.0.0.1:8080".to_owned()),
        no_proxy: Some(vec!["localhost".to_owned(), ".corp.local".to_owned()]),
        headers: HeaderPatch::new().set("x-a", "1"),
        retry: Some(RetryConfig {
            max_retries: Some(3),
            ..RetryConfig::default()
        }),
        ..HttpConfig::default()
    };
    let mut precompiled = raw.clone();
    precompiled.precompile_no_proxy();
    assert!(raw.compiled_no_proxy().is_none());
    assert!(precompiled.compiled_no_proxy().is_some());
    assert_eq!(raw, precompiled);

    let raw_bytes = to_postcard_bytes(&raw).unwrap();
    let precompiled_bytes = to_postcard_bytes(&precompiled).unwrap();
    assert_eq!(raw_bytes, precompiled_bytes);

    let decoded: HttpConfig = from_postcard_bytes(&precompiled_bytes).unwrap();
    assert_eq!(decoded, precompiled);
    assert!(decoded.compiled_no_proxy().is_none());
    assert!(decoded.bypass_proxy(&Url::parse("http://svc.corp.local/").unwrap()));
}

#[test]
fn sanitize_url_strips_credentials_from_valid_and_malformed_urls() {
    assert_eq!(
        sanitize_url("https://alice:secret@example.com:8443/v1?email=a@b"),
        "https://example.com:8443/v1?email=a@b"
    );
    // Unparseable port
    assert_eq!(
        sanitize_url("http://alice:secret@127.0.0.1:99999/path?k=1@2"),
        "http://127.0.0.1:99999/path?k=1@2"
    );
    // Unparseable host with spaces
    assert_eq!(
        sanitize_url("http://alice:secret@bad host/path?a=b@c"),
        "http://bad host/path?a=b@c"
    );
    // Multiple `@` in authority (unencoded `@` in password)
    assert_eq!(
        sanitize_url("http://alice:p@ss@bad host/x"),
        "http://bad host/x"
    );
    // Broken IPv6 bracket
    assert_eq!(
        sanitize_url("socks5://alice:secret@[::1:bad/x"),
        "socks5://[::1:bad/x"
    );
    // Scheme-relative malformed URL
    assert_eq!(
        sanitize_url("//alice:secret@bad host/path"),
        "//bad host/path"
    );
    // No userinfo in authority; `@` in query must stay intact
    assert_eq!(
        sanitize_url("http://example.com:99999/path?email=alice@example.com"),
        "http://example.com:99999/path?email=alice@example.com"
    );
    // Plain non-URL string unchanged
    assert_eq!(sanitize_url("alice@example.com"), "alice@example.com");
}

#[test]
fn sanitize_text_redacts_embedded_urls_without_touching_plain_emails() {
    let input = "dial http://u:p@proxy.local:8080/a and https://a:b@bad:99999/b for user@corp.test";
    assert_eq!(
        sanitize_text(input),
        "dial http://proxy.local:8080/a and https://bad:99999/b for user@corp.test"
    );
}

#[test]
fn resolve_url_redacts_credentials_in_parse_errors() {
    let err = resolve_url("http://alice:secret@127.0.0.1:99999/x", None, &[], false).unwrap_err();
    assert_eq!(
        err.code(),
        Some(cordis_http::error::HttpErrorCode::ConfigError)
    );
    assert!(!err.to_string().contains("alice"));
    assert!(!err.to_string().contains("secret"));
    assert!(err.to_string().contains("http://127.0.0.1:99999/x"));

    let base_err =
        resolve_url("/v1", Some("http://bob:pw@bad host:99999"), &[], false).unwrap_err();
    assert_eq!(
        base_err.code(),
        Some(cordis_http::error::HttpErrorCode::ConfigError)
    );
    assert!(!base_err.to_string().contains("bob"));
    assert!(!base_err.to_string().contains("pw"));
    assert!(base_err.to_string().contains("http://bad host:99999"));
}

#[test]
fn merge_all_and_validate_raw_config_json_handle_split_timeouts_redirects_and_jitter() {
    let base = HttpConfig {
        timeout: Some(5000),
        connect_timeout: Some(1000),
        headers_timeout: Some(2000),
        body_timeout: Some(3000),
        redirect: Some(RedirectMode::Manual),
        max_redirects: Some(5),
        retry: Some(RetryConfig {
            max_retries: Some(3),
            jitter: Some(true),
            ..RetryConfig::default()
        }),
        ..HttpConfig::default()
    };
    let child = HttpConfig {
        headers_timeout: Some(2500),
        body_timeout: Some(0),
        redirect: Some(RedirectMode::Error),
        max_redirects: Some(0),
        retry: Some(RetryConfig {
            jitter: Some(false),
            ..RetryConfig::default()
        }),
        ..HttpConfig::default()
    };

    let merged = HttpConfig::merge_all([&base, &child]);
    assert_eq!(merged.timeout, Some(5000));
    assert_eq!(merged.connect_timeout, Some(1000));
    assert_eq!(merged.headers_timeout, Some(2500));
    assert_eq!(merged.body_timeout, Some(0));
    assert_eq!(merged.redirect, Some(RedirectMode::Error));
    assert_eq!(merged.max_redirects, Some(0));
    assert_eq!(merged.retry.as_ref().unwrap().max_retries, Some(3));
    assert_eq!(merged.retry.as_ref().unwrap().jitter, Some(false));

    // RequestConfig builder + effective_redirect inheritance
    let default_req = RequestConfig::new();
    assert_eq!(default_req.effective_redirect(&base), RedirectMode::Manual);
    assert_eq!(
        RequestConfig::new()
            .redirect(RedirectMode::Follow)
            .effective_redirect(&base),
        RedirectMode::Follow
    );
    let built = RequestConfig::new()
        .connect_timeout(150)
        .headers_timeout(250)
        .body_timeout(350)
        .redirect(RedirectMode::Manual)
        .max_redirects(2);
    assert_eq!(built.config.connect_timeout, Some(150));
    assert_eq!(built.config.headers_timeout, Some(250));
    assert_eq!(built.config.body_timeout, Some(350));
    assert_eq!(built.config.redirect, Some(RedirectMode::Manual));
    assert_eq!(built.redirect, RedirectMode::Manual);
    assert_eq!(built.config.max_redirects, Some(2));

    // Valid camelCase ConfigValue parsing
    let raw_valid = ConfigValue::object(vec![
        ("connectTimeout".into(), ConfigValue::Int(1200)),
        ("headersTimeout".into(), ConfigValue::Int(2400)),
        ("bodyTimeout".into(), ConfigValue::Int(0)),
        ("redirect".into(), ConfigValue::String("manual".into())),
        ("maxRedirects".into(), ConfigValue::Int(0)),
        (
            "retry".into(),
            ConfigValue::object(vec![
                ("maxRetries".into(), ConfigValue::Int(2)),
                ("jitter".into(), ConfigValue::Bool(false)),
            ]),
        ),
    ]);
    let parsed = validate_raw_config_json(&raw_valid, true).unwrap();
    assert_eq!(parsed.connect_timeout, Some(1200));
    assert_eq!(parsed.headers_timeout, Some(2400));
    assert_eq!(parsed.body_timeout, Some(0));
    assert_eq!(parsed.redirect, Some(RedirectMode::Manual));
    assert_eq!(parsed.max_redirects, Some(0));
    assert_eq!(parsed.retry.as_ref().unwrap().jitter, Some(false));

    // Postcard round-trip preserves all new fields
    let bytes = to_postcard_bytes(&parsed).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(decoded, parsed);

    // Invalid camelCase values are rejected with matching field names
    let invalid_cases: Vec<(&str, ConfigValue)> = vec![
        (
            "connectTimeout",
            ConfigValue::object(vec![("connectTimeout".into(), ConfigValue::Int(-1))]),
        ),
        (
            "headersTimeout",
            ConfigValue::object(vec![("headersTimeout".into(), ConfigValue::Float(12.5))]),
        ),
        (
            "bodyTimeout",
            ConfigValue::object(vec![(
                "bodyTimeout".into(),
                ConfigValue::String("100".into()),
            )]),
        ),
        (
            "redirect",
            ConfigValue::object(vec![(
                "redirect".into(),
                ConfigValue::String("auto".into()),
            )]),
        ),
        (
            "maxRedirects",
            ConfigValue::object(vec![("maxRedirects".into(), ConfigValue::Int(-5))]),
        ),
        (
            "retry.jitter",
            ConfigValue::object(vec![(
                "retry".into(),
                ConfigValue::object(vec![("jitter".into(), ConfigValue::String("yes".into()))]),
            )]),
        ),
    ];

    for (expected_field, raw) in invalid_cases {
        let err = validate_raw_config_json(&raw, true).unwrap_err();
        assert_eq!(err.field, expected_field, "unexpected error field: {err:?}");
    }
}

#[test]
fn http_config_schema_validates_headers_map_declaratively() {
    let schema = http_config_schema(true);

    // Verify `headers` is declared as a SchemaType::Map of strings
    let SchemaType::Object { ref fields, .. } = schema else {
        panic!("expected Object schema for HttpConfig");
    };
    assert!(
        matches!(
            fields.get("headers").map(|f| &f.schema),
            Some(SchemaType::Map { .. })
        ),
        "expected headers field to use SchemaType::Map"
    );

    let invalid = ConfigValue::object(vec![(
        "headers".into(),
        ConfigValue::object(vec![
            ("x-valid".into(), ConfigValue::String("ok".into())),
            ("x-count".into(), ConfigValue::Int(42)),
            ("x-flag".into(), ConfigValue::Bool(true)),
        ]),
    )]);

    let errs = schema.validate_all(&invalid).unwrap_err();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0].path, "$.headers.x-count");
    assert_eq!(errs[0].message, "expected string, got number");
    assert_eq!(errs[1].path, "$.headers.x-flag");
    assert_eq!(errs[1].message, "expected string, got boolean");

    let cfg_err = validate_raw_config_json(&invalid, true).unwrap_err();
    assert_eq!(cfg_err.field, "headers.x-count");
    assert_eq!(cfg_err.message, "expected string, got number");
}

#[test]
fn http_headers_case_insensitive_o1_lookups_long_keys_and_deterministic_serde() {
    let mut h1 = HttpHeaders::new();
    h1.set("X-Custom-Header", "first");
    h1.append("x-custom-header", "second");
    h1.set("Content-Type", "application/json");
    h1.set("Accept", "*/*");

    // Header name exceeding the 64-byte stack buffer exercises the heap fallback path.
    let long_name = format!("X-{}", "Very-Long-Header-Segment-".repeat(4));
    assert!(long_name.len() > STACK_HEADER_KEY_LEN);
    h1.set(long_name.clone(), "long-val");

    assert_eq!(h1.get("x-custom-header"), Some("first"));
    assert_eq!(h1.get("X-CUSTOM-HEADER"), Some("first"));
    assert_eq!(
        h1.get_all("X-Custom-Header"),
        &["first".to_owned(), "second".to_owned()]
    );
    assert!(h1.contains("CONTENT-TYPE"));
    assert!(h1.contains("content-type"));
    assert!(h1.contains(&long_name.to_ascii_lowercase()));
    assert_eq!(h1.get(&long_name.to_ascii_uppercase()), Some("long-val"));

    // Overwriting an existing key in place updates original casing and replaces values.
    h1.set("CONTENT-TYPE", "text/plain");
    assert_eq!(h1.get("content-type"), Some("text/plain"));
    assert_eq!(h1.get_all("content-type"), &["text/plain".to_owned()]);

    // Insert the exact same headers in a different order and verify identical postcard,
    // JSON, and `to_patch()` output.
    let mut h2 = HttpHeaders::new();
    h2.set("Accept", "*/*");
    h2.set(long_name.clone(), "long-val");
    h2.set("CONTENT-TYPE", "text/plain");
    h2.set("X-Custom-Header", "first");
    h2.append("X-CUSTOM-HEADER", "second");

    assert_eq!(h1, h2);
    assert_eq!(h1.to_patch(), h2.to_patch());

    let bytes1 = to_postcard_bytes(&h1).expect("postcard encode h1");
    let bytes2 = to_postcard_bytes(&h2).expect("postcard encode h2");
    assert_eq!(bytes1, bytes2, "postcard output must be deterministic");

    let decoded: HttpHeaders = from_postcard_bytes(&bytes1).expect("postcard decode");
    assert_eq!(decoded, h1);

    #[cfg(target_arch = "wasm32")]
    use serde_json::{from_str, to_string};
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::{from_str, to_string};

    let json1 = to_string(&h1).expect("json encode h1");
    let json2 = to_string(&h2).expect("json encode h2");
    assert_eq!(json1, json2, "JSON output must be deterministic");

    let decoded_json: HttpHeaders = from_str(&json1).expect("json decode");
    assert_eq!(decoded_json, h1);

    // Case-insensitive remove works for both standard and >64-byte names.
    assert_eq!(h1.remove("x-custom-header"), Some("first".to_owned()));
    assert!(!h1.contains("X-Custom-Header"));
    assert_eq!(
        h1.remove(&long_name.to_ascii_lowercase()),
        Some("long-val".to_owned())
    );
    assert!(!h1.contains(&long_name));
}

#[test]
fn redirect_changes_host_or_port_detects_host_port_and_scheme_changes() {
    let parse = |s: &str| Url::parse(s).unwrap();

    // Same host and port (including explicit vs implicit default port)
    assert!(!redirect_changes_host_or_port(
        &parse("http://example.com/a"),
        &parse("http://example.com/b?x=1"),
    ));
    assert!(!redirect_changes_host_or_port(
        &parse("http://example.com:80/a"),
        &parse("http://example.com/b"),
    ));
    assert!(!redirect_changes_host_or_port(
        &parse("https://example.com:443/a"),
        &parse("https://EXAMPLE.COM/b"),
    ));
    assert!(!redirect_changes_host_or_port(
        &parse("http://127.0.0.1:8080/a"),
        &parse("http://127.0.0.1:8080/b"),
    ));

    // Port change on same host
    assert!(redirect_changes_host_or_port(
        &parse("http://127.0.0.1:8080/a"),
        &parse("http://127.0.0.1:9090/a"),
    ));

    // Host change on same port
    assert!(redirect_changes_host_or_port(
        &parse("http://a.example.com:8080/a"),
        &parse("http://b.example.com:8080/a"),
    ));

    // Scheme change on default ports (80 vs 443)
    assert!(redirect_changes_host_or_port(
        &parse("http://example.com/a"),
        &parse("https://example.com/a"),
    ));
}

#[test]
fn auth_builders_set_headers_support_utf8_overrides_and_reject_invalid_inputs() {
    use cordis_http::error::HttpErrorCode;

    // HttpConfig and RequestConfig bearer_auth
    let client_bearer = HttpConfig::default().bearer_auth("tok_123.abc").unwrap();
    let headers = merge_headers([&client_bearer.headers]);
    assert_eq!(headers.get("authorization"), Some("Bearer tok_123.abc"));

    let req_bearer = RequestConfig::new()
        .bearer_auth("req_override_456")
        .unwrap();
    let merged = HttpConfig::merge_all([&client_bearer, &req_bearer.config]);
    assert_eq!(
        merge_headers([&merged.headers]).get("authorization"),
        Some("Bearer req_override_456")
    );

    // HttpConfig and RequestConfig basic_auth (with password, None password, and UTF-8)
    let client_basic = HttpConfig::default()
        .basic_auth("Aladdin", Some("open sesame"))
        .unwrap();
    assert_eq!(
        merge_headers([&client_basic.headers]).get("authorization"),
        Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
    );

    let no_pass = RequestConfig::new()
        .basic_auth("api-key-only", None::<&str>)
        .unwrap();
    assert_eq!(
        merge_headers([&no_pass.config.headers]).get("authorization"),
        Some("Basic YXBpLWtleS1vbmx5Og==")
    );

    // Per-request basic_auth overrides client bearer_auth
    let overridden = HttpConfig::merge_all([&client_bearer, &no_pass.config]);
    assert_eq!(
        merge_headers([&overridden.headers]).get("authorization"),
        Some("Basic YXBpLWtleS1vbmx5Og==")
    );

    // UTF-8 credentials (RFC 7617)
    let utf8_basic = RequestConfig::new()
        .basic_auth("üser", Some("päss:word"))
        .unwrap();
    let expected_utf8 = format!(
        "Basic {}",
        cordis_http::protocol::encode_base64("üser:päss:word".as_bytes())
    );
    assert_eq!(
        merge_headers([&utf8_basic.config.headers]).get("authorization"),
        Some(expected_utf8.as_str())
    );

    // Reject CR, LF, NUL, and control chars in bearer tokens without leaking secrets
    for bad_token in [
        "secret_crlf\r\nX-Injected: 1",
        "secret_lf\nX-Injected: 1",
        "secret_nul\0tail",
        "secret_ctrl\x1ftail",
        "secret_del\x7ftail",
    ] {
        for err in [
            HttpConfig::default().bearer_auth(bad_token).unwrap_err(),
            RequestConfig::new()
                .bearer_auth(bad_token)
                .err()
                .expect("expected bearer_auth error"),
        ] {
            assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
            assert!(!err.to_string().contains("secret_"));
        }
    }

    // Reject ':' in Basic username and control chars in username/password without leaking secrets
    let colon_err = HttpConfig::default()
        .basic_auth("bad:user_secret", Some("pw_secret"))
        .unwrap_err();
    assert_eq!(colon_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(!colon_err.to_string().contains("user_secret"));
    assert!(!colon_err.to_string().contains("pw_secret"));

    for (user, pass) in [
        ("user_secret\r\n", Some("pw_secret")),
        ("user_secret\0", None),
        ("user_secret", Some("pw_secret\nX-Injected: 1")),
        ("user_secret", Some("pw_secret\x01ctrl")),
    ] {
        let err = RequestConfig::new()
            .basic_auth(user, pass)
            .err()
            .expect("expected basic_auth error");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(!err.to_string().contains("user_secret"));
        assert!(!err.to_string().contains("pw_secret"));
    }
}

#[test]
fn request_config_params_and_query_builders_serialize_and_encode_once() {
    use std::collections::BTreeMap;

    use serde::Serialize;

    use cordis_http::error::HttpErrorCode;

    #[derive(Serialize)]
    enum SortOrder {
        Asc,
    }

    #[derive(Serialize)]
    struct SearchQuery {
        q: String,
        page: u32,
        active: bool,
        sort: SortOrder,
        optional_some: Option<&'static str>,
        optional_none: Option<&'static str>,
    }

    #[derive(Serialize)]
    struct ExtraQuery {
        cursor: &'static str,
    }

    let search = SearchQuery {
        q: "hello world & a=b %20+?#世界".to_owned(),
        page: 2,
        active: true,
        sort: SortOrder::Asc,
        optional_some: Some("yes"),
        optional_none: None,
    };

    let mut map: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    map.insert("filter", Some("a=1&b=2"));
    map.insert("omitted", None);

    let seq = [
        ("tag", Some("rust")),
        ("skip", None),
        ("tag", Some("http 100%")),
    ];

    let req = RequestConfig::new()
        .param("first", "1")
        .params([("batch_a", "a b"), ("batch_b", "x&y=z")])
        .query(&search)
        .unwrap()
        .query(&map)
        .unwrap()
        .query(&seq)
        .unwrap()
        .query(&ExtraQuery { cursor: "next%2F1" })
        .unwrap();

    let url = resolve_url(
        "https://api.example.com/search?existing=keep",
        None,
        &req.params,
        false,
    )
    .unwrap();

    // Verify existing query parameter is preserved and all new pairs appear in call order,
    // with Option::None omitted and special characters decoded back identically (no double-encoding).
    let decoded_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        decoded_pairs,
        vec![
            ("existing".to_owned(), "keep".to_owned()),
            ("first".to_owned(), "1".to_owned()),
            ("batch_a".to_owned(), "a b".to_owned()),
            ("batch_b".to_owned(), "x&y=z".to_owned()),
            ("q".to_owned(), "hello world & a=b %20+?#世界".to_owned()),
            ("page".to_owned(), "2".to_owned()),
            ("active".to_owned(), "true".to_owned()),
            ("sort".to_owned(), "Asc".to_owned()),
            ("optional_some".to_owned(), "yes".to_owned()),
            ("filter".to_owned(), "a=1&b=2".to_owned()),
            ("tag".to_owned(), "rust".to_owned()),
            ("tag".to_owned(), "http 100%".to_owned()),
            ("cursor".to_owned(), "next%2F1".to_owned()),
        ]
    );

    // Ensure '%' was encoded once (%2520, not double-encoded %252520).
    let raw_query = url.query().unwrap();
    assert!(raw_query.contains("%2520"), "unexpected query: {raw_query}");
    assert!(
        !raw_query.contains("%252520"),
        "query must not double-encode: {raw_query}"
    );
    assert!(
        raw_query.contains("cursor=next%252F1"),
        "unexpected cursor encoding: {raw_query}"
    );

    // Invalid top-level query types propagate ConfigError.
    for err in [
        RequestConfig::new().query(&"bare-string").err().unwrap(),
        RequestConfig::new().query(&42u32).err().unwrap(),
        RequestConfig::new().query(&true).err().unwrap(),
    ] {
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    }

    // Nested struct values in query propagate ConfigError.
    #[derive(Serialize)]
    struct NestedInner {
        x: u32,
    }
    #[derive(Serialize)]
    struct NestedQuery {
        inner: NestedInner,
    }
    let nested_err = RequestConfig::new()
        .query(&NestedQuery {
            inner: NestedInner { x: 1 },
        })
        .err()
        .unwrap();
    assert_eq!(nested_err.code(), Some(HttpErrorCode::ConfigError));
}

#[test]
fn request_config_json_builder_serializes_payload_and_propagates_errors() {
    use serde::{Deserialize, Serialize, Serializer};

    use cordis_http::body::decode_json_bytes;
    use cordis_http::error::HttpErrorCode;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct CreateItem {
        id: u64,
        title: String,
        tags: Vec<String>,
    }

    let payload = CreateItem {
        id: 7,
        title: "cordis-http".to_owned(),
        tags: vec!["fast".to_owned(), "typed".to_owned()],
    };

    let req = RequestConfig::new().json(&payload).unwrap();
    let (content_type, bytes) = req.body.encode_buffered().unwrap();
    assert_eq!(content_type, Some("application/json"));
    let decoded: CreateItem = decode_json_bytes(&bytes).unwrap();
    assert_eq!(decoded, payload);

    struct FailingPayload;
    impl Serialize for FailingPayload {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("boom"))
        }
    }

    let err = RequestConfig::new().json(&FailingPayload).err().unwrap();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
}
