use cordis_package_wasm::bridges::DnsCache;
use cordis_package_wasm::bridges::WasmHttpPolicy;
use cordis_package_wasm::host::WasmRpcCallerContext;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[test]
fn dns_cache_repeated_overwrites_behind_live_front_stay_bounded() {
    let cache = DnsCache::new();
    let ttl = Duration::from_secs(30);
    let max_entries = 2;
    let base = Instant::now();
    let front_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let mut latest_hot_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();

    // Insert a live front key and a second key that gets repeatedly overwritten.
    cache.insert(
        "front.example".to_owned(),
        443,
        &[front_addr],
        base,
        ttl,
        max_entries,
    );
    cache.insert(
        "hot.example".to_owned(),
        443,
        &[latest_hot_addr],
        base,
        ttl,
        max_entries,
    );

    for i in 1u16..=500 {
        latest_hot_addr = SocketAddr::from(([1, 1, (i >> 8) as u8, (i & 0xff) as u8], 443));
        cache.insert(
            "hot.example".to_owned(),
            443,
            &[latest_hot_addr],
            base + Duration::from_millis(u64::from(i)),
            ttl,
            max_entries,
        );
    }

    assert_eq!(cache.len(), 2);
    assert_eq!(cache.node_slots_len(), 2);
    assert_eq!(cache.free_slots_len(), 0);
    assert_eq!(
        cache
            .get(
                "hot.example",
                443,
                base + Duration::from_secs(1),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([latest_hot_addr].as_slice())
    );

    // Overwriting hot.example moved it to head, so front.example is LRU and evicted first.
    let third_addr: SocketAddr = "8.8.8.8:443".parse().unwrap();
    cache.insert(
        "third.example".to_owned(),
        443,
        &[third_addr],
        base + Duration::from_secs(2),
        ttl,
        max_entries,
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.node_slots_len(), 2);
    assert_eq!(cache.free_slots_len(), 0);
    assert_eq!(
        cache.get(
            "front.example",
            443,
            base + Duration::from_secs(2),
            ttl,
            max_entries
        ),
        None
    );
    assert_eq!(
        cache
            .get(
                "hot.example",
                443,
                base + Duration::from_secs(2),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([latest_hot_addr].as_slice())
    );
    assert_eq!(
        cache
            .get(
                "third.example",
                443,
                base + Duration::from_secs(2),
                ttl,
                max_entries
            )
            .as_deref(),
        Some([third_addr].as_slice())
    );
}

#[tokio::test]
async fn wasm_http_policy_direct_dns_cache_ttl_mutation_takes_effect_immediately() {
    let host_caller = WasmRpcCallerContext::host();
    let base = Instant::now();
    let addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

    // Direct field mutation: shortening TTL immediately expires older entries on lookup.
    let mut policy = WasmHttpPolicy::default();
    policy.allow_loopback = true;
    policy.dns_cache().insert(
        "ttl.example".to_owned(),
        443,
        &[addr],
        base,
        policy.dns_cache_ttl,
        policy.dns_cache_max_entries,
    );
    assert_eq!(
        policy
            .dns_cache()
            .get(
                "ttl.example",
                443,
                base + Duration::from_secs(5),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            )
            .as_deref(),
        Some([addr].as_slice())
    );

    policy.dns_cache_ttl = Duration::from_secs(2);
    assert_eq!(
        policy.dns_cache().get(
            "ttl.example",
            443,
            base + Duration::from_secs(5),
            policy.dns_cache_ttl,
            policy.dns_cache_max_entries,
        ),
        None
    );
    assert_eq!(policy.dns_cache().len(), 0);

    // Populate via validate_and_resolve_url, then set dns_cache_ttl = Duration::ZERO directly.
    policy
        .validate_and_resolve_url("http://localhost:8081/ping", &host_caller)
        .await
        .expect("localhost should resolve when allow_loopback is true");
    assert_eq!(policy.dns_cache().len(), 1);

    policy.dns_cache_ttl = Duration::ZERO;
    policy
        .validate_and_resolve_url("http://localhost:8081/ping", &host_caller)
        .await
        .expect("localhost should still resolve when cache is disabled");
    assert_eq!(policy.dns_cache().len(), 0);
    assert_eq!(policy.dns_cache().node_slots_len(), 0);
    assert_eq!(policy.dns_cache().free_slots_len(), 0);

    // Struct literal with Duration::ZERO never caches entries.
    let mut disabled_literal = WasmHttpPolicy::default();
    disabled_literal.allow_loopback = true;
    disabled_literal.dns_cache_ttl = Duration::ZERO;
    disabled_literal
        .validate_and_resolve_url("http://localhost:8082/ping", &host_caller)
        .await
        .expect("localhost should resolve with zero TTL literal");
    assert_eq!(disabled_literal.dns_cache().len(), 0);
}

#[tokio::test]
async fn wasm_http_policy_direct_dns_cache_max_entries_mutation_evicts_immediately() {
    let host_caller = WasmRpcCallerContext::host();
    let base = Instant::now();
    let a1: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let a2: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let a3: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let a4: SocketAddr = "9.9.9.9:443".parse().unwrap();

    let mut policy = WasmHttpPolicy::default();
    policy.allow_loopback = true;
    for (host, addr) in [
        ("one.example", a1),
        ("two.example", a2),
        ("three.example", a3),
        ("four.example", a4),
    ] {
        policy.dns_cache().insert(
            host.to_owned(),
            443,
            &[addr],
            base,
            policy.dns_cache_ttl,
            policy.dns_cache_max_entries,
        );
    }
    assert_eq!(policy.dns_cache().len(), 4);

    // Direct mutation shrinking max_entries below current count evicts LRU tail entries immediately.
    policy.dns_cache_max_entries = 2;
    assert_eq!(
        policy.dns_cache().get(
            "one.example",
            443,
            base + Duration::from_secs(1),
            policy.dns_cache_ttl,
            policy.dns_cache_max_entries,
        ),
        None
    );
    assert_eq!(policy.dns_cache().len(), 2);
    assert_eq!(
        policy.dns_cache().get(
            "two.example",
            443,
            base + Duration::from_secs(1),
            policy.dns_cache_ttl,
            policy.dns_cache_max_entries,
        ),
        None
    );
    assert_eq!(
        policy
            .dns_cache()
            .get(
                "three.example",
                443,
                base + Duration::from_secs(1),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            )
            .as_deref(),
        Some([a3].as_slice())
    );
    assert_eq!(
        policy
            .dns_cache()
            .get(
                "four.example",
                443,
                base + Duration::from_secs(1),
                policy.dns_cache_ttl,
                policy.dns_cache_max_entries,
            )
            .as_deref(),
        Some([a4].as_slice())
    );

    // Shrinking max_entries to 0 clears the table and bypasses caching on validate_and_resolve_url.
    policy.dns_cache_max_entries = 0;
    policy
        .validate_and_resolve_url("http://localhost:8083/ping", &host_caller)
        .await
        .expect("localhost should resolve with max_entries = 0");
    assert_eq!(policy.dns_cache().len(), 0);
    assert_eq!(policy.dns_cache().node_slots_len(), 0);
    assert_eq!(policy.dns_cache().free_slots_len(), 0);

    // Builder helpers allocate a fresh Arc<DnsCache> so cloned policies remain isolated.
    let base_policy = WasmHttpPolicy::default().with_allow_loopback(true);
    base_policy
        .validate_and_resolve_url("http://localhost:8084/ping", &host_caller)
        .await
        .expect("localhost should resolve");
    assert_eq!(base_policy.dns_cache().len(), 1);

    let cloned_ttl = base_policy
        .clone()
        .with_dns_cache_ttl(Duration::from_secs(5));
    let cloned_cap = base_policy.clone().with_dns_cache_max_entries(4);
    assert_eq!(cloned_ttl.dns_cache().len(), 0);
    assert_eq!(cloned_cap.dns_cache().len(), 0);
    assert_eq!(base_policy.dns_cache().len(), 1);
}

#[test]
fn dns_cache_concurrent_reads_share_arc_slice() {
    use std::sync::{Arc, Barrier};

    let cache = Arc::new(DnsCache::new());
    let ttl = Duration::from_secs(30);
    let max_entries = 16;
    let base = Instant::now();
    let addrs: [SocketAddr; 2] = [
        "93.184.216.34:443".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    ];
    cache.insert(
        "shared.example".to_owned(),
        443,
        &addrs,
        base,
        ttl,
        max_entries,
    );

    let initial = cache
        .get(
            "shared.example",
            443,
            base + Duration::from_secs(1),
            ttl,
            max_entries,
        )
        .expect("cached entry");
    assert_eq!(&*initial, &addrs);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let cache = Arc::clone(&cache);
        let barrier = Arc::clone(&barrier);
        let expected = Arc::clone(&initial);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..200 {
                let got = cache
                    .get(
                        "shared.example",
                        443,
                        base + Duration::from_secs(2),
                        ttl,
                        max_entries,
                    )
                    .expect("cache hit");
                assert!(
                    Arc::ptr_eq(&got, &expected),
                    "concurrent cache hits must share the same Arc<[SocketAddr]>"
                );
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
}
