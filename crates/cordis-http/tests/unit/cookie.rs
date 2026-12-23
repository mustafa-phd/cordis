use url::Url;

use cordis_http::cookie::*;

#[test]
fn domain_suffix_boundary_and_host_only_matching() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;

    let api_url = Url::parse("https://api.example.com/v1/items").unwrap();
    jar.store_response_cookies_at(
        &api_url,
        &[
            "host_tok=abc".to_owned(),
            "dom_tok=xyz; Domain=.example.com; Path=/".to_owned(),
            "bad_tld=1; Domain=com".to_owned(),
            "bad_cross=2; Domain=other.com".to_owned(),
            "bad_ip=3; Domain=127.0.0.1".to_owned(),
        ],
        now,
    );

    assert_eq!(
        jar.cookie_header_for_url_at(&api_url, now).as_deref(),
        Some("host_tok=abc; dom_tok=xyz")
    );

    let sub_url = Url::parse("https://cdn.example.com/assets").unwrap();
    assert_eq!(
        jar.cookie_header_for_url_at(&sub_url, now).as_deref(),
        Some("dom_tok=xyz")
    );

    let apex_url = Url::parse("https://example.com/").unwrap();
    assert_eq!(
        jar.cookie_header_for_url_at(&apex_url, now).as_deref(),
        Some("dom_tok=xyz")
    );

    let evil_url = Url::parse("https://notexample.com/").unwrap();
    assert_eq!(jar.cookie_header_for_url_at(&evil_url, now), None);

    let other_url = Url::parse("https://other.com/").unwrap();
    assert_eq!(jar.cookie_header_for_url_at(&other_url, now), None);
}

#[test]
fn path_matching_and_precedence() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let url = Url::parse("https://example.com/app/v1/users").unwrap();

    jar.store_response_cookies_at(
        &url,
        &[
            "root=1; Path=/".to_owned(),
            "app=2; Path=/app".to_owned(),
            "v1=3; Path=/app/v1".to_owned(),
        ],
        now,
    );

    assert_eq!(
        jar.cookie_header_for_url_at(&url, now).as_deref(),
        Some("v1=3; app=2; root=1")
    );
    let apple = Url::parse("https://example.com/apple").unwrap();
    assert_eq!(
        jar.cookie_header_for_url_at(&apple, now).as_deref(),
        Some("root=1")
    );
}

#[test]
fn secure_flag_max_age_and_expires_eviction() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let https_url = Url::parse("https://example.com/").unwrap();
    let http_url = Url::parse("http://example.com/").unwrap();

    jar.store_response_cookies_at(
        &https_url,
        &[
            "sec=1; Secure; Path=/".to_owned(),
            "plain=2; Max-Age=60; Path=/".to_owned(),
            "exp=3; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/".to_owned(),
        ],
        now,
    );

    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sec=1; plain=2")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&http_url, now).as_deref(),
        Some("plain=2")
    );

    jar.store_response_cookies_at(
        &https_url,
        &["plain=gone; Max-Age=0; Path=/".to_owned()],
        now,
    );
    assert_eq!(jar.cookie_header_for_url_at(&http_url, now), None);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sec=1")
    );
}

#[test]
fn capacity_bounds_evict_oldest_cookies() {
    let jar = MemoryCookieJar::with_limits(3, 2);
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();

    jar.store_response_cookies_at(
        &a,
        &["c1=1".to_owned(), "c2=2".to_owned(), "c3=3".to_owned()],
        now,
    );
    assert_eq!(jar.len(), 2);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("c2=2; c3=3")
    );

    jar.store_response_cookies_at(&b, &["b1=1".to_owned(), "b2=2".to_owned()], now);
    assert_eq!(jar.len(), 3);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("c3=3")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&b, now).as_deref(),
        Some("b1=1; b2=2")
    );
}

#[test]
fn postcard_snapshot_persists_only_non_session_non_expired_cookies() {
    let jar = MemoryCookieJar::new();
    let url = Url::parse("https://example.com/api").unwrap();

    jar.store_response_cookies(
        &url,
        &[
            "session_only=abc; Path=/".to_owned(),
            "persistent=xyz; Max-Age=3600; Path=/".to_owned(),
        ],
    );

    let snapshot = jar.to_postcard_bytes().unwrap();
    let restored = MemoryCookieJar::from_postcard_bytes(&snapshot).unwrap();
    assert_eq!(
        restored.cookie_header_for_url(&url).as_deref(),
        Some("persistent=xyz")
    );
}

#[test]
fn non_secure_origins_cannot_set_overwrite_or_delete_secure_cookies() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let https_url = Url::parse("https://example.com/app").unwrap();
    let http_url = Url::parse("http://example.com/app").unwrap();
    let ftp_url = Url::parse("ftp://example.com/app").unwrap();

    jar.store_response_cookies_at(&ftp_url, &["ftp_c=1; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    jar.store_response_cookies_at(&http_url, &["s1=bad; Secure; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    jar.store_response_cookies_at(&https_url, &["sid=secret; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=secret")
    );

    jar.store_response_cookies_at(
        &http_url,
        &[
            "sid=hijacked; Path=/".to_owned(),
            "sid=gone; Max-Age=0; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=secret")
    );
    assert_eq!(jar.cookie_header_for_url_at(&http_url, now), None);

    jar.store_response_cookies_at(&https_url, &["sid=rotated; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=rotated")
    );
    jar.store_response_cookies_at(&https_url, &["sid=gone; Max-Age=0; Path=/".to_owned()], now);
    assert_eq!(jar.cookie_header_for_url_at(&https_url, now), None);
}

#[test]
fn rfc6265bis_secure_and_host_cookie_prefixes_enforced_case_insensitively() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let https_root = Url::parse("https://app.example.com/").unwrap();
    let https_sub = Url::parse("https://app.example.com/sub/page").unwrap();
    let http_root = Url::parse("http://app.example.com/").unwrap();

    jar.store_response_cookies_at(
        &http_root,
        &[
            "__Secure-a=1; Secure; Path=/".to_owned(),
            "__secure-b=1; Path=/".to_owned(),
        ],
        now,
    );
    jar.store_response_cookies_at(
        &https_root,
        &[
            "__Secure-noflag=1; Path=/".to_owned(),
            "__sEcUrE-noflag=1; Path=/".to_owned(),
        ],
        now,
    );
    assert!(jar.is_empty());

    jar.store_response_cookies_at(
        &https_sub,
        &[
            "__Secure-ok=1; Secure; Domain=example.com; Path=/sub".to_owned(),
            "__sEcUrE-ok2=2; Secure; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_sub, now).as_deref(),
        Some("__Secure-ok=1; __sEcUrE-ok2=2")
    );

    jar.store_response_cookies_at(
        &http_root,
        &["__Host-http=1; Secure; Path=/".to_owned()],
        now,
    );
    jar.store_response_cookies_at(
        &https_sub,
        &[
            "__Host-nosec=1; Path=/".to_owned(),
            "__host-dom=1; Secure; Domain=app.example.com; Path=/".to_owned(),
            "__HOST-subpath=1; Secure; Path=/sub".to_owned(),
            "__Host-defaultsub=1; Secure".to_owned(),
        ],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_sub, now).as_deref(),
        Some("__Secure-ok=1; __sEcUrE-ok2=2")
    );

    jar.store_response_cookies_at(&https_sub, &["__hOsT-ok=3; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_root, now).as_deref(),
        Some("__sEcUrE-ok2=2; __hOsT-ok=3")
    );
}

#[test]
fn multi_level_suffix_lookup_and_ip_host_isolation() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;

    let deep = Url::parse("https://a.b.c.example.com/api/v1").unwrap();
    let mid = Url::parse("https://b.c.example.com/api").unwrap();
    let apex = Url::parse("https://example.com/").unwrap();
    let unrelated = Url::parse("https://other.example.org/").unwrap();

    jar.store_response_cookies_at(
        &deep,
        &[
            "host_deep=1; Path=/".to_owned(),
            "dom_mid=2; Domain=b.c.example.com; Path=/".to_owned(),
            "dom_apex=3; Domain=example.com; Path=/".to_owned(),
        ],
        now,
    );
    jar.store_response_cookies_at(&unrelated, &["other=9; Path=/".to_owned()], now);

    assert_eq!(
        jar.cookie_header_for_url_at(&deep, now).as_deref(),
        Some("host_deep=1; dom_mid=2; dom_apex=3")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&mid, now).as_deref(),
        Some("dom_mid=2; dom_apex=3")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&apex, now).as_deref(),
        Some("dom_apex=3")
    );

    // IPv4 and bracketed IPv6 hosts must only match their exact host, never parent suffixes.
    let ipv4 = Url::parse("http://127.0.0.1/").unwrap();
    let ipv6 = Url::parse("http://[::1]/").unwrap();
    let ipv4_mapped_v6 = Url::parse("http://[::ffff:127.0.0.1]/").unwrap();
    jar.store_response_cookies_at(&ipv4, &["v4=1; Path=/".to_owned()], now);
    jar.store_response_cookies_at(&ipv6, &["v6=1; Path=/".to_owned()], now);
    jar.store_response_cookies_at(
        &ipv4_mapped_v6,
        &[
            "v6mapped=1; Path=/".to_owned(),
            "bad_v6_dom=2; Domain=0.0.1; Path=/".to_owned(),
        ],
        now,
    );

    assert_eq!(
        jar.cookie_header_for_url_at(&ipv4, now).as_deref(),
        Some("v4=1")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&ipv6, now).as_deref(),
        Some("v6=1")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&ipv4_mapped_v6, now)
            .as_deref(),
        Some("v6mapped=1")
    );
}

#[test]
fn lru_access_refresh_per_domain_and_global_eviction_and_unlimited_caps() {
    let jar = MemoryCookieJar::with_limits(3, 2);
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();
    let c = Url::parse("https://c.example.com/").unwrap();

    // Insert a1, a2 on domain a; reading a refreshes both, then overwriting a1 makes a2 oldest.
    jar.store_response_cookies_at(&a, &["a1=1".to_owned(), "a2=2".to_owned()], now);
    jar.store_response_cookies_at(&a, &["a1=1_updated".to_owned()], now);
    // Inserting a3 exceeds max_per_domain=2 and must evict a2 (oldest last_access_order).
    jar.store_response_cookies_at(&a, &["a3=3".to_owned()], now);
    assert_eq!(jar.len(), 2);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("a1=1_updated; a3=3")
    );

    // Insert b1 (total=3), then read a to refresh a1 and a3 so b1 becomes globally oldest.
    jar.store_response_cookies_at(&b, &["b1=1".to_owned()], now);
    assert_eq!(jar.len(), 3);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("a1=1_updated; a3=3")
    );

    // Insert c1 (exceeds max_cookies=3) -> must evict b1 and clean up domain b's empty bucket.
    jar.store_response_cookies_at(&c, &["c1=1".to_owned()], now);
    assert_eq!(jar.len(), 3);
    assert_eq!(jar.cookie_header_for_url_at(&b, now), None);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("a1=1_updated; a3=3")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&c, now).as_deref(),
        Some("c1=1")
    );

    // Zero limits mean unlimited capacity.
    let unlimited = MemoryCookieJar::with_limits(0, 0);
    for i in 0..200 {
        let u = Url::parse(&format!("https://d{}.example.com/", i % 5)).unwrap();
        unlimited.store_response_cookies_at(&u, &[format!("k{i}=v{i}")], now);
    }
    assert_eq!(unlimited.len(), 200);
    unlimited.clear();
    assert!(unlimited.is_empty());
}

#[test]
fn lazy_expiration_prunes_bucket_and_avoids_evicting_live_cookie() {
    let jar = MemoryCookieJar::with_limits(10, 2);
    let now = 1_700_000_000;
    let url = Url::parse("https://expire.example.com/").unwrap();

    jar.store_response_cookies_at(
        &url,
        &[
            "short=1; Max-Age=10; Path=/".to_owned(),
            "long=2; Max-Age=1000; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(jar.len(), 2);

    // At now + 20, `short` is expired. Inserting `fresh` triggers per-domain pruning of `short`
    // before LRU eviction, so `long` is preserved alongside `fresh`.
    jar.store_response_cookies_at(
        &url,
        &["fresh=3; Max-Age=1000; Path=/".to_owned()],
        now + 20,
    );
    assert_eq!(jar.len(), 2);
    assert_eq!(
        jar.cookie_header_for_url_at(&url, now + 20).as_deref(),
        Some("long=2; fresh=3")
    );

    // Once all cookies in the domain expire, lookup lazily removes them and decrements len to 0.
    assert_eq!(jar.cookie_header_for_url_at(&url, now + 2000), None);
    assert_eq!(jar.len(), 0);
}

#[test]
fn postcard_snapshot_resequences_colliding_last_access_order_values() {
    let future = 4_102_444_800; // year 2100
    let snap = CookieJarSnapshot {
        version: 1,
        cookies: vec![
            StoredCookie {
                name: "first".into(),
                value: "1".into(),
                domain: "a.example.com".into(),
                host_only: true,
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: None,
                expires_at_unix_secs: Some(future),
                creation_order: 1,
                last_access_order: 5,
            },
            StoredCookie {
                name: "second".into(),
                value: "2".into(),
                domain: "b.example.com".into(),
                host_only: true,
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: None,
                expires_at_unix_secs: Some(future),
                creation_order: 2,
                last_access_order: 5, // collides with `first`
            },
            StoredCookie {
                name: "third".into(),
                value: "3".into(),
                domain: "c.example.com".into(),
                host_only: true,
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: None,
                expires_at_unix_secs: Some(future),
                creation_order: 3,
                last_access_order: 6, // equals max + 1 of first if seq wasn't pre-scanned
            },
        ],
    };

    let bytes = cordis_http::to_postcard_bytes(&snap).unwrap();
    let restored = MemoryCookieJar::from_postcard_bytes(&bytes).unwrap();
    assert_eq!(restored.len(), 3);
    assert_eq!(
        restored
            .cookie_header_for_url(&Url::parse("https://a.example.com/").unwrap())
            .as_deref(),
        Some("first=1")
    );
    assert_eq!(
        restored
            .cookie_header_for_url(&Url::parse("https://b.example.com/").unwrap())
            .as_deref(),
        Some("second=2")
    );
    assert_eq!(
        restored
            .cookie_header_for_url(&Url::parse("https://c.example.com/").unwrap())
            .as_deref(),
        Some("third=3")
    );
}
