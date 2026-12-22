use std::collections::BTreeMap;
use url::Url;

use cordis_http::config::{
    HttpProxyScope, ProxyDescriptor, SocksDnsMode, SocksProxyDescriptor, SocksVersion,
};
use cordis_http::proxy_pool::{LruProxyPool, ProxyKey, is_normalized_http_url};

fn http_desc(url: &str) -> ProxyDescriptor {
    ProxyDescriptor::Http {
        url: url.to_owned(),
    }
}

#[test]
fn is_normalized_http_url_matches_url_parse_invariance() {
    let cases = [
        ("http://127.0.0.1:8080/", true),
        ("https://proxy.example.com:8443/", true),
        ("http://user:pass@127.0.0.1:8080/", true),
        ("http://user@127.0.0.1:8080/", true),
        ("http://:pass@127.0.0.1:8080/", true),
        ("http://0.0.0.0:8080/", true),
        ("http://127.0.0.1:8080", false),
        ("HTTP://127.0.0.1:8080/", false),
        ("http://PROXY.LOCAL:8080/", false),
        ("http://127.0.0.1:80/", false),
        ("https://proxy.example.com:443/", false),
        ("http://127.1:8080/", false),
        ("http://0177.0.0.1:8080/", false),
        ("http://user:@127.0.0.1:8080/", false),
        ("http://:@127.0.0.1:8080/", false),
        ("http://[::1]:8080/", false),
    ];
    for (raw, expect_fast) in cases {
        assert_eq!(is_normalized_http_url(raw), expect_fast, "case: {raw}");
        if expect_fast {
            assert_eq!(
                Url::parse(raw).unwrap().as_str(),
                raw,
                "not invariant: {raw}"
            );
        }
    }
}

#[test]
fn proxy_key_collision_free_semantics() {
    // HTTP URL normalization equivalence
    assert_eq!(
        ProxyKey::from_descriptor(&http_desc("HTTP://PROXY.LOCAL:8080"), None),
        ProxyKey::from_descriptor(&http_desc("http://proxy.local:8080/"), None)
    );
    assert_eq!(
        ProxyKey::from_descriptor(&http_desc("http://proxy.local:80"), None),
        ProxyKey::from_descriptor(&http_desc("http://proxy.local/"), None)
    );

    // SOCKS case-insensitive host, None vs Some(""), and delimiters
    let socks_base = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "PROXY.LOCAL".to_owned(),
        port: 1080,
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: None,
    });
    let socks_lower = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "proxy.local".to_owned(),
        port: 1080,
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: None,
    });
    let socks_empty_user = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "proxy.local".to_owned(),
        port: 1080,
        dns: SocksDnsMode::Remote,
        username: Some(String::new()),
        password: None,
        timeout: None,
    });
    assert_eq!(
        ProxyKey::from_descriptor(&socks_base, None),
        ProxyKey::from_descriptor(&socks_lower, None)
    );
    assert_ne!(
        ProxyKey::from_descriptor(&socks_lower, None),
        ProxyKey::from_descriptor(&socks_empty_user, None)
    );

    // Pool lookup matches uppercase SOCKS host against lowercase stored key
    let mut pool: LruProxyPool<u32> = LruProxyPool::new();
    pool.get_or_insert_with(&socks_lower, None, || Ok::<u32, ()>(42), |_| {})
        .unwrap();
    assert_eq!(pool.get(&socks_base, None), Some(&42));
    assert_eq!(pool.get(&socks_empty_user, None), None);

    // Custom descriptor field collision resistance
    let mut f1 = BTreeMap::new();
    f1.insert("a=b".to_owned(), "c".to_owned());
    let mut f2 = BTreeMap::new();
    f2.insert("a".to_owned(), "b=c".to_owned());
    assert_ne!(
        ProxyKey::from_descriptor(
            &ProxyDescriptor::Custom {
                kind: "x".to_owned(),
                fields: f1,
            },
            None
        ),
        ProxyKey::from_descriptor(
            &ProxyDescriptor::Custom {
                kind: "x".to_owned(),
                fields: f2,
            },
            None
        )
    );
}

#[test]
fn lru_exact_eviction_order_promotion_and_scope_eviction() {
    let mut pool: LruProxyPool<usize> = LruProxyPool::with_capacity(3);
    let scope1 = HttpProxyScope {
        registration_id: 1,
        scheme: "http".to_owned(),
    };
    let scope2 = HttpProxyScope {
        registration_id: 2,
        scheme: "https".to_owned(),
    };

    let d = |n: usize| http_desc(&format!("http://127.0.0.1:{}/", 8000 + n));

    // Insert 1, 2, 3 -> order: [1, 2, 3]
    for i in 1..=3 {
        pool.get_or_insert_with(&d(i), Some(&scope1), || Ok::<usize, ()>(i), |_| {})
            .unwrap();
    }
    // Promote head (1) via `get` -> order: [2, 3, 1]
    assert_eq!(pool.get(&d(1), Some(&scope1)), Some(&1));
    // Promote middle (3) via `get_or_insert_with` -> order: [2, 1, 3]
    assert_eq!(
        *pool
            .get_or_insert_with(&d(3), Some(&scope1), || Ok::<usize, ()>(99), |_| {})
            .unwrap(),
        3
    );
    // Promote tail (3) (no-op) -> order: [2, 1, 3]
    assert_eq!(pool.get(&d(3), Some(&scope1)), Some(&3));

    // Insert 4 under scope2 -> must evict 2 -> order: [1, 3, 4]
    let mut evicted = Vec::new();
    pool.get_or_insert_with(
        &d(4),
        Some(&scope2),
        || Ok::<usize, ()>(4),
        |v| evicted.push(v),
    )
    .unwrap();
    assert_eq!(evicted, vec![2]);
    assert_eq!(pool.get(&d(2), Some(&scope1)), None);

    // Insert 5 under scope1 -> must evict 1 -> order: [3, 4, 5]
    pool.get_or_insert_with(
        &d(5),
        Some(&scope1),
        || Ok::<usize, ()>(5),
        |v| evicted.push(v),
    )
    .unwrap();
    assert_eq!(evicted, vec![2, 1]);

    // Evict scope1 -> returns [3, 5] in LRU-to-MRU order, leaving [4]
    let scope_evicted = pool.evict_scope(1, Some("http"));
    assert_eq!(scope_evicted, vec![3, 5]);
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.get(&d(4), Some(&scope2)), Some(&4));

    // Drain all -> returns [4] and pool is empty and reusable
    assert_eq!(pool.drain_all(), vec![4]);
    assert!(pool.is_empty());
    pool.get_or_insert_with(&d(6), Some(&scope2), || Ok::<usize, ()>(6), |_| {})
        .unwrap();
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.get(&d(6), Some(&scope2)), Some(&6));
}
