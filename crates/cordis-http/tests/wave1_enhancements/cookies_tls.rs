use std::sync::Arc;

use cordis_core::Context;
use cordis_http::{
    CookieStore, Http, HttpConfig, HttpTlsConfig, MemoryCookieJar, RedirectMode, RequestConfig,
    from_postcard_bytes, to_postcard_bytes, validate_http_config,
};
use url::Url;

use crate::harness::spawn_http_server;

// ============================================================================
// 3. Automatic RFC 6265 CookieStore & Domain-Indexed MemoryCookieJar
// ============================================================================

#[tokio::test]
async fn cookie_jar_persists_across_redirects_and_strips_cross_origin() {
    // Origin A: sets cookie on 302 -> /step2, checks cookie on /step2 -> 307 to /step3,
    // and also has /cross-origin redirecting to Origin B.
    let (origin_b_ip, server_b) = spawn_http_server(|_method, path, headers, _body| async move {
        let cookie = headers.get("cookie").cloned().unwrap_or_default();
        if path == "/seed-b" {
            return (
                200,
                vec![("Set-Cookie".into(), "b_tok=from_b; Path=/".into())],
                b"seeded".to_vec(),
            );
        }
        let body = serde_json::json!({ "origin": "B", "cookie": cookie });
        (
            200,
            vec![("Content-Type".into(), "application/json".into())],
            serde_json::to_vec(&body).unwrap(),
        )
    })
    .await;
    // Use `localhost` for Origin B so it has a distinct RFC 6265 host from `127.0.0.1`
    let origin_b = origin_b_ip.replace("127.0.0.1", "localhost");

    let origin_b_for_a = origin_b.clone();
    let (origin_a, server_a) = spawn_http_server(move |_method, path, headers, _body| {
        let origin_b_for_a = origin_b_for_a.clone();
        async move {
            let cookie = headers.get("cookie").cloned().unwrap_or_default();
            match path.as_str() {
                "/start" => (
                    302,
                    vec![
                        ("Location".into(), "/step2".into()),
                        ("Set-Cookie".into(), "a_sess=111; Path=/".into()),
                    ],
                    vec![],
                ),
                "/step2" => (
                    307,
                    vec![
                        ("Location".into(), "/final".into()),
                        ("Set-Cookie".into(), "a_step=222; Path=/".into()),
                    ],
                    vec![],
                ),
                "/final" => {
                    let body = serde_json::json!({ "origin": "A", "cookie": cookie });
                    (
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        serde_json::to_vec(&body).unwrap(),
                    )
                }
                "/cross-origin" => (
                    302,
                    vec![
                        ("Location".into(), format!("{origin_b_for_a}/landing")),
                        ("Set-Cookie".into(), "a_secret=stay_on_a; Path=/".into()),
                    ],
                    vec![],
                ),
                "/manual-cookie" => (
                    302,
                    vec![
                        ("Location".into(), "/final".into()),
                        ("Set-Cookie".into(), "manual_c=ok; Path=/".into()),
                    ],
                    vec![],
                ),
                _ => (404, vec![], vec![]),
            }
        }
    })
    .await;

    let jar = Arc::new(MemoryCookieJar::new());
    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            cookie_store: Some(jar.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Multi-hop redirect chain accumulates Set-Cookie on each hop
    let resp: serde_json::Value = http
        .request(&format!("{origin_a}/start"), RequestConfig::default())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cookie_hdr = resp["cookie"].as_str().unwrap();
    assert!(cookie_hdr.contains("a_sess=111"));
    assert!(cookie_hdr.contains("a_step=222"));

    // 2. Explicit caller Cookie header is respected on initial request (not overwritten by jar)
    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/final"),
            RequestConfig::new().header("Cookie", "explicit=yes"),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "explicit=yes");

    // 3. Seed Origin B, then follow cross-origin redirect from A -> B with explicit Cookie on A.
    //    Origin B must NOT receive A's cookies or the explicit caller cookie, ONLY B's jar cookie!
    let _ = http
        .request(&format!("{origin_b}/seed-b"), RequestConfig::default())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/cross-origin"),
            RequestConfig::new().header("Cookie", "caller_secret=nope"),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["origin"].as_str().unwrap(), "B");
    assert_eq!(resp["cookie"].as_str().unwrap(), "b_tok=from_b");

    // 4. RedirectMode::Manual still persists Set-Cookie headers
    let manual_resp = http
        .request(
            &format!("{origin_a}/manual-cookie"),
            RequestConfig::new().redirect(RedirectMode::Manual),
        )
        .await
        .unwrap();
    assert_eq!(manual_resp.status, 302);
    let url_a = Url::parse(&format!("{origin_a}/final")).unwrap();
    let header_a = jar.cookie_header_for_url(&url_a).unwrap();
    assert!(header_a.contains("manual_c=ok"));

    // 5. Custom CookieStore via RequestConfig override
    struct StaticCookieStore;
    impl CookieStore for StaticCookieStore {
        fn cookie_header_for_url(&self, _url: &Url) -> Option<String> {
            Some("custom_store=42".to_string())
        }
        fn store_response_cookies(&self, _url: &Url, _set_cookie_headers: &[String]) {}
    }

    let resp: serde_json::Value = http
        .request(
            &format!("{origin_a}/final"),
            RequestConfig::new().cookie_store(Arc::new(StaticCookieStore)),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["cookie"].as_str().unwrap(), "custom_store=42");

    // 6. postcard round-trip of HttpConfig ignores #[serde(skip)] cookie_store
    let cfg = HttpConfig {
        base_url: Some(origin_a.clone()),
        cookie_store: Some(jar),
        ..Default::default()
    };
    let encoded = to_postcard_bytes(&cfg).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.base_url, cfg.base_url);
    assert!(decoded.cookie_store.is_none());

    // 7. MemoryCookieJar postcard snapshot persists non-session cookies and skips session cookies
    let snap_jar = MemoryCookieJar::new();
    let snap_url = Url::parse("https://app.example.com/v1").unwrap();
    snap_jar.store_response_cookies(
        &snap_url,
        &[
            "persist=yes; Max-Age=3600; Path=/".to_string(),
            "session_only=no; Path=/".to_string(),
        ],
    );
    let snap_bytes = snap_jar.to_postcard_bytes().unwrap();
    let restored = MemoryCookieJar::from_postcard_bytes(&snap_bytes).unwrap();
    let restored_hdr = restored.cookie_header_for_url(&snap_url).unwrap();
    assert_eq!(restored_hdr, "persist=yes");

    server_a.abort();
    server_b.abort();
}

// ============================================================================
// 4. Outbound TLS Config Support in HttpConfig & Http::register
// ============================================================================

#[tokio::test]
async fn http_config_tls_validation_merge_postcard_and_register() {
    let tls_a = HttpTlsConfig {
        require_pq_kex: false,
        use_webpki_roots: true,
        custom_ca_certs_pem: vec![
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
        ],
        custom_ca_certs_der: vec![],
        session_cache_capacity: 128,
        client_identity: None,
    };
    let tls_b = HttpTlsConfig {
        require_pq_kex: true,
        use_webpki_roots: false,
        custom_ca_certs_pem: vec![],
        custom_ca_certs_der: vec![vec![0x30, 0x82]],
        session_cache_capacity: 256,
        client_identity: None,
    };

    // PartialEq & merge_all
    assert_ne!(tls_a, tls_b);
    let merged = HttpConfig::merge_all(&[
        HttpConfig {
            tls: Some(tls_a.clone()),
            ..Default::default()
        },
        HttpConfig {
            tls: Some(tls_b.clone()),
            ..Default::default()
        },
    ]);
    assert_eq!(merged.tls, Some(tls_b.clone()));

    // postcard round-trip
    let encoded = to_postcard_bytes(&merged).unwrap();
    let decoded: HttpConfig = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded.tls, Some(tls_b));

    let valid_cfg = HttpConfig {
        tls: Some(HttpTlsConfig::default()),
        ..Default::default()
    };

    #[cfg(feature = "tls")]
    {
        // validate_http_config accepts valid TLS config
        assert!(validate_http_config(&valid_cfg).is_ok());

        // validate_http_config rejects invalid PEM
        let bad_pem_cfg = HttpConfig {
            tls: Some(HttpTlsConfig {
                custom_ca_certs_pem: vec!["not-a-pem".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_http_config(&bad_pem_cfg).is_err());

        // validate_http_config rejects empty DER
        let bad_der_cfg = HttpConfig {
            tls: Some(HttpTlsConfig {
                custom_ca_certs_der: vec![vec![]],
                ..Default::default()
            }),
            ..Default::default()
        };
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
