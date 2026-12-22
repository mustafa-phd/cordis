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
    let ws_url = Url::parse("ws://example.com/app").unwrap();
    let wss_url = Url::parse("wss://example.com/app").unwrap();
    let ftp_url = Url::parse("ftp://example.com/app").unwrap();

    jar.store_response_cookies_at(&ftp_url, &["ftp_c=1; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    jar.store_response_cookies_at(&http_url, &["s1=bad; Secure; Path=/".to_owned()], now);
    jar.store_response_cookies_at(&ws_url, &["s2=bad; Secure; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    jar.store_response_cookies_at(&https_url, &["sid=secret; Secure; Path=/".to_owned()], now);
    jar.store_response_cookies_at(
        &wss_url,
        &["ws_sid=secret2; Secure; Path=/".to_owned()],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=secret; ws_sid=secret2")
    );

    jar.store_response_cookies_at(
        &http_url,
        &[
            "sid=hijacked; Path=/".to_owned(),
            "sid=gone; Max-Age=0; Path=/".to_owned(),
            "ws_sid=gone; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=secret; ws_sid=secret2")
    );
    assert_eq!(jar.cookie_header_for_url_at(&http_url, now), None);

    jar.store_response_cookies_at(&https_url, &["sid=rotated; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=rotated; ws_sid=secret2")
    );
    jar.store_response_cookies_at(&https_url, &["sid=gone; Max-Age=0; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("ws_sid=secret2")
    );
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
