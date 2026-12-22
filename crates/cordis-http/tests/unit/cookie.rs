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
            // Invalid domain attributes must be ignored:
            "bad_tld=1; Domain=com".to_owned(),
            "bad_cross=2; Domain=other.com".to_owned(),
            "bad_ip=3; Domain=127.0.0.1".to_owned(),
        ],
        now,
    );

    // Exact host receives both host_only and domain cookies (longer path first: /v1 before /).
    assert_eq!(
        jar.cookie_header_for_url_at(&api_url, now).as_deref(),
        Some("host_tok=abc; dom_tok=xyz")
    );

    // Sibling subdomain receives only the domain cookie.
    let sub_url = Url::parse("https://cdn.example.com/assets").unwrap();
    assert_eq!(
        jar.cookie_header_for_url_at(&sub_url, now).as_deref(),
        Some("dom_tok=xyz")
    );

    // Apex domain receives the domain cookie.
    let apex_url = Url::parse("https://example.com/").unwrap();
    assert_eq!(
        jar.cookie_header_for_url_at(&apex_url, now).as_deref(),
        Some("dom_tok=xyz")
    );

    // Suffix-collision host must NOT match `.example.com`.
    let evil_url = Url::parse("https://notexample.com/").unwrap();
    assert_eq!(jar.cookie_header_for_url_at(&evil_url, now), None);

    // Unrelated domain must NOT match.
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
    // `/apple` must NOT match `Path=/app`.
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

    // Expired cookie was never stored; Secure cookie hidden on http://.
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sec=1; plain=2")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&http_url, now).as_deref(),
        Some("plain=2")
    );

    // Max-Age=0 evicts immediately.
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
    let jar = MemoryCookieJar::with_capacity(3, 2);
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();

    jar.store_response_cookies_at(
        &a,
        &["c1=1".to_owned(), "c2=2".to_owned(), "c3=3".to_owned()],
        now,
    );
    // Per-domain cap = 2 -> c1 evicted, c2 and c3 remain.
    assert_eq!(jar.len(), 2);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now).as_deref(),
        Some("c2=2; c3=3")
    );

    // Global cap = 3 -> adding two on b.example.com evicts oldest globally (c2).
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
    let now = 1_700_000_000;
    let url = Url::parse("https://example.com/api").unwrap();

    jar.store_response_cookies_at(
        &url,
        &[
            "session_only=abc; Path=/".to_owned(),
            "persistent=xyz; Max-Age=3600; Path=/".to_owned(),
            "short_lived=soon; Max-Age=10; Path=/".to_owned(),
        ],
        now,
    );

    let snapshot = jar.to_postcard_bytes_at(now).unwrap();

    // Restoring at now + 5 keeps both persistent and short_lived, drops session_only.
    let restored = MemoryCookieJar::from_postcard_bytes_at(&snapshot, now + 5).unwrap();
    assert_eq!(
        restored.cookie_header_for_url_at(&url, now + 5).as_deref(),
        Some("persistent=xyz; short_lived=soon")
    );

    // Restoring at now + 20 drops short_lived as expired.
    let restored_later = MemoryCookieJar::from_postcard_bytes_at(&snapshot, now + 20).unwrap();
    assert_eq!(
        restored_later
            .cookie_header_for_url_at(&url, now + 20)
            .as_deref(),
        Some("persistent=xyz")
    );
}

#[test]
fn slab_slot_reuse_and_exact_replacement_preserve_bounds() {
    let jar = MemoryCookieJar::with_capacity(4, 4);
    let now = 1_700_000_000;
    let url = Url::parse("https://example.com/app").unwrap();

    // Insert 4 cookies, then replace and evict repeatedly — slab length must stay bounded.
    for i in 0..20 {
        jar.store_response_cookies_at(&url, &[format!("k{}=v{i}; Path=/app", i % 4)], now);
    }
    assert_eq!(jar.len(), 4);
    let stats = jar.debug_stats();
    assert!(
        stats.nodes_len <= 5,
        "expected slab slot reuse, got nodes.len() = {}",
        stats.nodes_len
    );
    assert_eq!(stats.by_key_len, 4);

    // Replacing k0 updates its value and moves its created_seq to the newest position.
    jar.store_response_cookies_at(&url, &["k0=updated; Path=/app".to_owned()], now);
    assert_eq!(jar.len(), 4);
    assert_eq!(
        jar.cookie_header_for_url_at(&url, now).as_deref(),
        Some("k1=v17; k2=v18; k3=v19; k0=updated")
    );
}

#[test]
fn multi_subdomain_kway_merge_preserves_rfc6265_ordering() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let deep_url = Url::parse("https://v2.api.example.com/a/b/c").unwrap();

    // Interleave path lengths and creation sequences across 3 domain levels:
    // example.com, api.example.com, v2.api.example.com.
    jar.store_response_cookies_at(
        &deep_url,
        &[
            "apex_root=1; Domain=example.com; Path=/".to_owned(),
            "api_ab=2; Domain=api.example.com; Path=/a/b".to_owned(),
            "host_a=3; Path=/a".to_owned(),
            "apex_ab=4; Domain=example.com; Path=/a/b".to_owned(),
            "host_abc=5; Path=/a/b/c".to_owned(),
            "api_root=6; Domain=api.example.com; Path=/".to_owned(),
            "host_root=7; Path=/".to_owned(),
            // Non-matching sibling path of equal length must be filtered out:
            "other_ab=8; Domain=example.com; Path=/x/y".to_owned(),
        ],
        now,
    );

    // Expected RFC 6265 §5.4 order:
    // len 6 (/a/b/c): host_abc (seq 5)
    // len 4 (/a/b):   api_ab (seq 2), apex_ab (seq 4)
    // len 2 (/a):     host_a (seq 3)
    // len 1 (/):      apex_root (seq 1), api_root (seq 6), host_root (seq 7)
    assert_eq!(
        jar.cookie_header_for_url_at(&deep_url, now).as_deref(),
        Some("host_abc=5; api_ab=2; apex_ab=4; host_a=3; apex_root=1; api_root=6; host_root=7")
    );
}

#[test]
fn expired_head_reclaimed_before_live_eviction_and_snapshot_fifo_order() {
    let jar = MemoryCookieJar::with_capacity(2, 2);
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();

    jar.store_response_cookies_at(
        &a,
        &[
            "short=1; Max-Age=5; Path=/".to_owned(),
            "long=2; Max-Age=3600; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(jar.len(), 2);

    // At now + 10, `short` is at the global & domain FIFO head and expired; inserting
    // on `b` reclaims `short` without evicting `long`.
    jar.store_response_cookies_at(&b, &["b1=3; Max-Age=3600; Path=/".to_owned()], now + 10);
    assert_eq!(jar.len(), 2);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
        Some("long=2")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&b, now + 10).as_deref(),
        Some("b1=3")
    );

    // Snapshot emits cookies in global FIFO order without sorting, and load_postcard_bytes_at
    // enforces capacity via the unified upsert path.
    let bytes = jar.to_postcard_bytes_at(now + 10).unwrap();
    let small = MemoryCookieJar::with_capacity(1, 1);
    small.load_postcard_bytes_at(&bytes, now + 10).unwrap();
    assert_eq!(small.len(), 1);
    // `long` was inserted first, `b1` second -> global cap 1 keeps `b1`.
    assert_eq!(small.cookie_header_for_url_at(&a, now + 10), None);
    assert_eq!(
        small.cookie_header_for_url_at(&b, now + 10).as_deref(),
        Some("b1=3")
    );
}

#[test]
fn expired_non_head_cookie_reclaimed_before_live_eviction() {
    // Global eviction: session cookie at global_head, long-lived second, short-lived third.
    let jar = MemoryCookieJar::with_capacity(3, 3);
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();

    jar.store_response_cookies_at(
        &a,
        &[
            "sess=1; Path=/".to_owned(),
            "long=2; Max-Age=3600; Path=/".to_owned(),
            "short=3; Max-Age=5; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(jar.len(), 3);

    // At now + 10, `sess` is at global_head (live), `long` is live, and `short` (tail) is expired.
    // Inserting on `b` must reclaim `short` from expiry_heap instead of evicting `sess`.
    jar.store_response_cookies_at(&b, &["b1=4; Max-Age=3600; Path=/".to_owned()], now + 10);
    assert_eq!(jar.len(), 3);
    assert_eq!(
        jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
        Some("sess=1; long=2")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&b, now + 10).as_deref(),
        Some("b1=4")
    );

    // Per-domain eviction: session cookie at domain fifo_head, newer short-lived cookie expired.
    let domain_jar = MemoryCookieJar::with_capacity(10, 2);
    domain_jar.store_response_cookies_at(
        &a,
        &[
            "sess=1; Path=/".to_owned(),
            "ephemeral=2; Max-Age=5; Path=/".to_owned(),
        ],
        now,
    );
    domain_jar.store_response_cookies_at(
        &a,
        &["fresh=3; Max-Age=3600; Path=/".to_owned()],
        now + 10,
    );
    assert_eq!(domain_jar.len(), 2);
    assert_eq!(
        domain_jar.cookie_header_for_url_at(&a, now + 10).as_deref(),
        Some("sess=1; fresh=3")
    );
}

#[test]
fn expiry_heap_skips_tombstones_and_compacts_under_repeated_overwrites() {
    let jar = MemoryCookieJar::with_capacity(4, 4);
    let now = 1_700_000_000;
    let url = Url::parse("https://example.com/").unwrap();

    // Insert a short-lived cookie and overwrite it with a long-lived one so a stale
    // tombstone `(now + 5, slot, old_seq)` remains in expiry_heap.
    jar.store_response_cookies_at(&url, &["k0=old; Max-Age=5; Path=/".to_owned()], now);
    jar.store_response_cookies_at(&url, &["k0=new; Max-Age=3600; Path=/".to_owned()], now);
    jar.store_response_cookies_at(
        &url,
        &[
            "k1=1; Max-Age=3600; Path=/".to_owned(),
            "k2=2; Max-Age=3600; Path=/".to_owned(),
            "k3=3; Max-Age=5; Path=/".to_owned(),
        ],
        now,
    );

    // At now + 10, the stale tombstone for `k0` is popped and skipped, while live expired
    // `k3` is reclaimed, keeping `k0=new`, `k1=1`, `k2=2`, and `k4=4`.
    jar.store_response_cookies_at(&url, &["k4=4; Max-Age=3600; Path=/".to_owned()], now + 10);
    assert_eq!(jar.len(), 4);
    assert_eq!(
        jar.cookie_header_for_url_at(&url, now + 10).as_deref(),
        Some("k0=new; k1=1; k2=2; k4=4")
    );

    // Repeatedly overwrite expiring cookies well past the compaction threshold (64)
    // and verify expiry_heap stays bounded.
    let threshold = 4usize.saturating_mul(2).max(64);
    for i in 0..200 {
        jar.store_response_cookies_at(
            &url,
            &[format!("k{}=v{i}; Max-Age=3600; Path=/", i % 4)],
            now + 10,
        );
        let stats = jar.debug_stats();
        assert!(
            stats.expiry_heap_len <= threshold,
            "expiry_heap grew beyond compaction bound: {} > {}",
            stats.expiry_heap_len,
            threshold
        );
    }
    assert_eq!(jar.len(), 4);
}

#[test]
fn capacity_zero_and_one_edge_cases_and_clear_resets_expiry_heap() {
    let now = 1_700_000_000;
    let a = Url::parse("https://a.example.com/").unwrap();
    let b = Url::parse("https://b.example.com/").unwrap();

    // Capacity 0 (global or per-domain) stores nothing and keeps expiry_heap empty.
    for jar in [
        MemoryCookieJar::with_capacity(0, 4),
        MemoryCookieJar::with_capacity(4, 0),
    ] {
        jar.store_response_cookies_at(&a, &["k=1; Max-Age=60; Path=/".to_owned()], now);
        assert!(jar.is_empty());
        assert_eq!(jar.cookie_header_for_url_at(&a, now), None);
        let stats = jar.debug_stats();
        assert_eq!(stats.expiry_heap_len, 0);
        assert_eq!(stats.nodes_len, 0);
    }

    // Capacity 1 handles overwrite, live eviction, and clear().
    let jar1 = MemoryCookieJar::with_capacity(1, 1);
    jar1.store_response_cookies_at(&a, &["k1=1; Max-Age=60; Path=/".to_owned()], now);
    assert_eq!(jar1.len(), 1);
    assert_eq!(
        jar1.cookie_header_for_url_at(&a, now).as_deref(),
        Some("k1=1")
    );

    // Overwrite same key.
    jar1.store_response_cookies_at(&a, &["k1=2; Max-Age=120; Path=/".to_owned()], now);
    assert_eq!(jar1.len(), 1);
    assert_eq!(
        jar1.cookie_header_for_url_at(&a, now).as_deref(),
        Some("k1=2")
    );

    // Insert on another domain evicts k1.
    jar1.store_response_cookies_at(&b, &["k2=3; Max-Age=120; Path=/".to_owned()], now);
    assert_eq!(jar1.len(), 1);
    assert_eq!(jar1.cookie_header_for_url_at(&a, now), None);
    assert_eq!(
        jar1.cookie_header_for_url_at(&b, now).as_deref(),
        Some("k2=3")
    );

    // clear() resets all internal structures including expiry_heap.
    jar1.clear();
    assert!(jar1.is_empty());
    let stats = jar1.debug_stats();
    assert_eq!(stats.nodes_len, 0);
    assert!(stats.free_slots_is_empty);
    assert_eq!(stats.by_key_len, 0);
    assert!(stats.by_domain_is_empty);
    assert!(stats.global_head_is_none);
    assert!(stats.global_tail_is_none);
    assert_eq!(stats.expiry_heap_len, 0);
    assert_eq!(stats.total_cookies, 0);
}

#[test]
fn invalid_only_set_cookie_headers_do_not_modify_jar_or_acquire_write_lock() {
    let jar = MemoryCookieJar::new();
    let now = 1_700_000_000;
    let url = Url::parse("https://api.example.com/v1").unwrap();

    jar.store_response_cookies_at(&url, &["valid=1; Max-Age=60; Path=/".to_owned()], now);
    let seq_before = jar.debug_stats().next_seq;

    // Hold a read lock on the same thread; because invalid-only headers return before
    // acquiring the write lock, this call completes without blocking or modifying state.
    jar.with_read_lock(|_| {
        jar.store_response_cookies_at(
            &url,
            &[
                "not-a-cookie".to_owned(),
                "=missing_name".to_owned(),
                "bad_tld=1; Domain=com".to_owned(),
                "bad_cross=2; Domain=other.com".to_owned(),
                "bad_ip=3; Domain=127.0.0.1".to_owned(),
            ],
            now,
        );
    });
    let stats = jar.debug_stats();
    assert_eq!(stats.total_cookies, 1);
    assert_eq!(stats.next_seq, seq_before);

    assert_eq!(jar.len(), 1);
    assert_eq!(
        jar.cookie_header_for_url_at(&url, now).as_deref(),
        Some("valid=1")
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

    // Non-HTTP/WS schemes are ignored completely.
    jar.store_response_cookies_at(&ftp_url, &["ftp_c=1; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    // http:// and ws:// cannot store Secure cookies.
    jar.store_response_cookies_at(&http_url, &["s1=bad; Secure; Path=/".to_owned()], now);
    jar.store_response_cookies_at(&ws_url, &["s2=bad; Secure; Path=/".to_owned()], now);
    assert!(jar.is_empty());

    // https:// and wss:// can store Secure cookies.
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

    // http:// and ws:// cannot overwrite or evict existing Secure cookies (via value, Max-Age=0,
    // or past Expires).
    jar.store_response_cookies_at(
        &http_url,
        &[
            "sid=hijacked; Path=/".to_owned(),
            "sid=gone; Max-Age=0; Path=/".to_owned(),
            "ws_sid=gone; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/".to_owned(),
        ],
        now,
    );
    jar.store_response_cookies_at(
        &ws_url,
        &[
            "sid=ws_hijacked; Path=/".to_owned(),
            "ws_sid=gone; Max-Age=0; Path=/".to_owned(),
        ],
        now,
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("sid=secret; ws_sid=secret2")
    );
    assert_eq!(jar.cookie_header_for_url_at(&http_url, now), None);

    // Secure origin CAN update and delete its own Secure cookie.
    jar.store_response_cookies_at(&https_url, &["sid=rotated; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("ws_sid=secret2; sid=rotated")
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

    // Invalid __Secure- cookies: non-secure origin or missing Secure flag.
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

    // Valid __Secure- cookies (case-insensitive prefix, may include Domain and non-root Path).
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

    // Invalid __Host- cookies: non-secure origin, missing Secure, Domain present, or Path != "/".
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

    // Valid __Host- cookie (case-insensitive, Secure, no Domain, Path=/).
    jar.store_response_cookies_at(&https_sub, &["__hOsT-ok=3; Secure; Path=/".to_owned()], now);
    assert_eq!(
        jar.cookie_header_for_url_at(&https_root, now).as_deref(),
        Some("__sEcUrE-ok2=2; __hOsT-ok=3")
    );
}

#[test]
fn postcard_snapshot_validates_bytes_domains_prefixes_and_blocks_secure_downgrade() {
    let now = 1_700_000_000;
    let future = Some(now + 3600);
    let mk = |name: &str, value: &str, domain: &str, host_only: bool, path: &str, secure: bool| {
        StoredCookie {
            name: name.to_owned(),
            value: value.to_owned(),
            domain: domain.to_owned(),
            host_only,
            path: path.to_owned(),
            secure,
            http_only: false,
            same_site: None,
            expires_at_unix_secs: future,
            created_seq: 0,
        }
    };

    let snapshot = CookieJarSnapshot {
        cookies: vec![
            // Valid cookie (with uppercase domain to verify normalization).
            mk("good", "ok", "EXAMPLE.COM", true, "/", false),
            // Header injection / control bytes in name, value, path.
            mk("bad\r\nname", "1", "example.com", true, "/", false),
            mk("bad;name", "1", "example.com", true, "/", false),
            mk("bad=name", "1", "example.com", true, "/", false),
            mk("v_cr", "a\rb", "example.com", true, "/", false),
            mk("v_lf", "a\nb", "example.com", true, "/", false),
            mk("v_semi", "a;b", "example.com", true, "/", false),
            mk("v_nul", "a\0b", "example.com", true, "/", false),
            mk("p_ctrl", "1", "example.com", true, "/\x07bad", false),
            // Invalid domains.
            mk("d_tld", "1", "com", false, "/", false),
            mk("d_ip", "1", "127.0.0.1", false, "/", false),
            mk("d_crlf", "1", "example.com\r\n", true, "/", false),
            mk("d_dots", "1", "..example.com", true, "/", false),
            // Broken __Secure- and __Host- invariants.
            mk("__Secure-nosec", "1", "example.com", true, "/", false),
            mk("__host-nosec", "1", "example.com", true, "/", false),
            mk("__Host-dom", "1", "example.com", false, "/", true),
            mk("__Host-sub", "1", "example.com", true, "/sub", true),
            // Attempt to downgrade an existing Secure cookie.
            mk("session", "downgraded", "example.com", true, "/", false),
            // Valid __Host- cookie in snapshot.
            mk("__Host-valid", "yes", "example.com", true, "/", true),
        ],
    };
    let bytes = cordis_http::config::to_postcard_bytes(&snapshot).unwrap();

    let jar = MemoryCookieJar::new();
    let https_url = Url::parse("https://example.com/").unwrap();
    let http_url = Url::parse("http://example.com/").unwrap();
    jar.store_response_cookies_at(
        &https_url,
        &["session=original; Secure; Max-Age=3600; Path=/".to_owned()],
        now,
    );

    jar.load_postcard_bytes_at(&bytes, now).unwrap();

    // Existing Secure cookie must remain intact; only valid snapshot cookies are loaded.
    assert_eq!(
        jar.cookie_header_for_url_at(&https_url, now).as_deref(),
        Some("session=original; good=ok; __Host-valid=yes")
    );
    assert_eq!(
        jar.cookie_header_for_url_at(&http_url, now).as_deref(),
        Some("good=ok")
    );
}
