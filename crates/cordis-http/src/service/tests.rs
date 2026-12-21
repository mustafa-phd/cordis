use cordis_core::Context;
use cordis_fs::Fs;
use std::sync::Arc;

use url::Url;

use crate::config::{HttpConfig, HttpProxyScope, ProxyDescriptor};

use super::proxy_cache::{
    PROXY_RESOLUTION_CACHE_LIMIT, ProxyResolutionCache, ResolvedProxyCacheEntry,
};
use super::runtime::default_transport;
use super::*;

fn make_entry(reg_id: u64, scheme: &str, url: &str) -> ResolvedProxyCacheEntry {
    ResolvedProxyCacheEntry {
        registration_id: reg_id,
        scheme: scheme.to_owned(),
        proxy: ProxyDescriptor::Http {
            url: url.to_owned(),
        },
        scope: HttpProxyScope {
            registration_id: reg_id,
            scheme: scheme.to_owned(),
        },
    }
}

#[test]
fn proxy_resolution_cache_enforces_128_cap_and_evicts_by_scope() {
    let mut cache = ProxyResolutionCache::new(PROXY_RESOLUTION_CACHE_LIMIT);
    for i in 0..PROXY_RESOLUTION_CACHE_LIMIT {
        let key = format!("http://127.0.0.1:{}", 10_000 + i);
        let scheme = if i % 2 == 0 { "http" } else { "https" };
        let reg_id = if i < 64 { 1 } else { 2 };
        cache.insert(key.clone(), make_entry(reg_id, scheme, &key));
    }
    assert_eq!(cache.len(), 128);
    assert!(cache.get("http://127.0.0.1:10000").is_some());

    // Updating an existing key does not evict anything.
    cache.insert(
        "http://127.0.0.1:10000".to_owned(),
        make_entry(1, "http", "http://127.0.0.1:10000/"),
    );
    assert_eq!(cache.len(), 128);
    assert_eq!(
        cache.get("http://127.0.0.1:10000").unwrap().proxy,
        ProxyDescriptor::Http {
            url: "http://127.0.0.1:10000/".to_owned()
        }
    );

    // Inserting a 129th distinct key evicts the oldest entry (10000).
    cache.insert(
        "http://127.0.0.1:20000".to_owned(),
        make_entry(3, "http", "http://127.0.0.1:20000/"),
    );
    assert_eq!(cache.len(), 128);
    assert!(cache.get("http://127.0.0.1:10000").is_none());
    assert!(cache.get("http://127.0.0.1:10001").is_some());
    assert!(cache.get("http://127.0.0.1:20000").is_some());

    // Evict only (reg_id = 1, scheme = "https"): 32 entries removed.
    cache.evict(1, Some("https"));
    assert_eq!(cache.len(), 96);
    assert!(cache.get("http://127.0.0.1:10001").is_none());
    assert!(cache.get("http://127.0.0.1:10002").is_some());

    // Evict all schemes for reg_id = 2: 64 entries removed.
    cache.evict(2, None);
    assert_eq!(cache.len(), 32);
    assert!(cache.get("http://127.0.0.1:10064").is_none());
    assert!(cache.get("http://127.0.0.1:20000").is_some());

    // Re-keying an existing entry to a different (registration_id, scheme) updates scope index.
    cache.insert(
        "http://127.0.0.1:20000".to_owned(),
        make_entry(99, "socks5", "http://127.0.0.1:20000/v2"),
    );
    cache.evict(3, Some("http"));
    assert!(cache.get("http://127.0.0.1:20000").is_some());
    cache.evict(99, Some("socks5"));
    assert!(cache.get("http://127.0.0.1:20000").is_none());

    // Clear resets all internal structures cleanly and allows subsequent reuse.
    cache.clear();
    assert_eq!(cache.len(), 0);
    cache.insert(
        "http://127.0.0.1:30000".to_owned(),
        make_entry(10, "http", "http://127.0.0.1:30000/"),
    );
    assert_eq!(cache.len(), 1);
}

#[test]
fn resolve_proxy_normalizes_http_descriptor_and_respects_precompiled_and_mutated_no_proxy() {
    let ctx = Context::new();
    let initial_cfg = HttpConfig {
        proxy_agent: Some("myproxy://PROXY.INTERNAL:8080".to_owned()),
        no_proxy: Some(vec!["bypass.local".to_owned()]),
        ..HttpConfig::default()
    };
    let http =
        Http::register_with(&ctx, initial_cfg, Arc::new(Fs::new()), default_transport()).unwrap();
    assert!(http.config.compiled_no_proxy().is_some());

    let child = http.extend(HttpConfig {
        no_proxy: Some(vec!["child.local".to_owned()]),
        ..HttpConfig::default()
    });
    assert!(child.config.compiled_no_proxy().is_some());

    let _disp = http
        .proxy(&["myproxy"], |url| ProxyDescriptor::Http {
            url: format!("HTTP://{}:{}", url.host_str().unwrap(), url.port().unwrap()),
        })
        .unwrap();

    let target = Url::parse("https://api.example.com/v1").unwrap();
    let (proxy, _scope) = http
        .shared
        .resolve_proxy(&target, &http.config)
        .unwrap()
        .expect("should resolve proxy");
    assert_eq!(
        proxy,
        ProxyDescriptor::Http {
            url: "http://proxy.internal:8080/".to_owned()
        }
    );

    let bypassed = Url::parse("https://svc.bypass.local/").unwrap();
    assert!(
        http.shared
            .resolve_proxy(&bypassed, &http.config)
            .unwrap()
            .is_none()
    );

    // Direct mutation of no_proxy on a cloned config takes effect immediately.
    let mut mutated = http.config.clone();
    mutated
        .no_proxy
        .as_mut()
        .unwrap()
        .push("api.example.com".to_owned());
    assert!(
        http.shared
            .resolve_proxy(&target, &mutated)
            .unwrap()
            .is_none()
    );
}
