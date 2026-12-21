use std::sync::Arc;

use cordis_config_core::{ConfigValue, SchemaType};
use url::Url;

use super::headers::STACK_HEADER_KEY_LEN;
use super::*;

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
    assert!(wild.matches(&Url::parse("https://anything.invalid/").unwrap()));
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
    assert_eq!(err.code(), Some(crate::error::HttpErrorCode::ConfigError));
    assert!(!err.to_string().contains("alice"));
    assert!(!err.to_string().contains("secret"));
    assert!(err.to_string().contains("http://127.0.0.1:99999/x"));

    let base_err =
        resolve_url("/v1", Some("http://bob:pw@bad host:99999"), &[], false).unwrap_err();
    assert_eq!(
        base_err.code(),
        Some(crate::error::HttpErrorCode::ConfigError)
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
