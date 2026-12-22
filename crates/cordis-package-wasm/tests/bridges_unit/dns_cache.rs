use cordis_package_wasm::bridges::WasmHttpPolicy;
use cordis_package_wasm::host::WasmRpcCallerContext;
use std::time::Duration;

#[tokio::test]
async fn wasm_http_policy_direct_dns_cache_ttl_and_cap_mutation_takes_effect_immediately() {
    let host_caller = WasmRpcCallerContext::host();

    let mut policy = WasmHttpPolicy::default()
        .with_allow_loopback(true)
        .with_dns_cache_ttl(Duration::from_secs(30))
        .with_dns_cache_max_entries(8);
    let _ = policy
        .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
        .await
        .expect("localhost should resolve when allow_loopback is true");
    assert_eq!(policy.dns_cache().len(), 1);

    // Direct field mutation: setting TTL to zero resets/disables caching.
    policy.dns_cache_ttl = Duration::ZERO;
    assert_eq!(policy.dns_cache().len(), 0);
    let _ = policy
        .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
        .await
        .expect("localhost resolves without caching when ttl is zero");
    assert_eq!(policy.dns_cache().len(), 0);

    // Restoring TTL and setting capacity to zero disables caching immediately.
    policy.dns_cache_ttl = Duration::from_secs(30);
    policy.dns_cache_max_entries = 0;
    assert_eq!(policy.dns_cache().len(), 0);
    let _ = policy
        .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
        .await
        .expect("localhost resolves without caching when max_entries is zero");
    assert_eq!(policy.dns_cache().len(), 0);

    // Builder helpers allocate a fresh isolated cache so cloned policies remain independent.
    let base_policy = WasmHttpPolicy::default().with_allow_loopback(true);
    let _ = base_policy
        .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
        .await
        .unwrap();
    assert_eq!(base_policy.dns_cache().len(), 1);

    let cloned_ttl = base_policy
        .clone()
        .with_dns_cache_ttl(Duration::from_secs(60));
    let cloned_cap = base_policy.clone().with_dns_cache_max_entries(4);
    assert_eq!(cloned_ttl.dns_cache().len(), 0);
    assert_eq!(cloned_cap.dns_cache().len(), 0);
    assert_eq!(base_policy.dns_cache().len(), 1);
}
