use cordis_server::forwarded::TrustProxyConfig;
use cordis_server::rate_limit::*;

#[test]
fn postcard_roundtrip_config_and_route_override() {
    let cfg = RateLimitConfig::new(50, 30_000)
        .with_burst(60)
        .with_max_entries(4096)
        .with_shards(16)
        .with_allowlist(["127.0.0.1", "10.0.0.0/8", "internal-health"])
        .with_trust_proxy(TrustProxyConfig::Hops(1))
        .with_ban(5, 120_000)
        .with_headers(true)
        .with_error_message("Slow down");

    let bytes = cfg.to_postcard().unwrap();
    let decoded = RateLimitConfig::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, cfg);

    let overrides = [
        RateLimitRouteOverride::Disabled,
        RateLimitRouteOverride::Inherit,
        RateLimitRouteOverride::Custom(cfg.clone()),
    ];
    for ov in overrides {
        let encoded = ov.to_postcard().unwrap();
        let round = RateLimitRouteOverride::from_postcard(&encoded).unwrap();
        assert_eq!(round, ov);

        let opt_val = ov.to_route_option_value();
        let parsed = RateLimitRouteOverride::from_route_option_value(&opt_val).unwrap();
        assert_eq!(parsed, ov);
    }
}

#[test]
fn gcra_enforces_quota_replenishment_allowlist_and_ban() {
    let cfg = RateLimitConfig::new(3, 3_000)
        .with_allowlist(["127.0.0.1", "10.0.0.0/8", "vip-key"])
        .with_ban(2, 10_000);
    let store = RateLimitStore::new(cfg).unwrap();

    // Allowlisted IP, CIDR, and exact key bypass limits.
    for _ in 0..10 {
        assert!(matches!(
            store.check_at("127.0.0.1", 0),
            RateLimitDecision::Allowed {
                allowlisted: true,
                ..
            }
        ));
        assert!(matches!(
            store.check_at("10.42.1.7", 0),
            RateLimitDecision::Allowed {
                allowlisted: true,
                ..
            }
        ));
        assert!(matches!(
            store.check_at("vip-key", 0),
            RateLimitDecision::Allowed {
                allowlisted: true,
                ..
            }
        ));
    }

    // Non-allowlisted client gets 3 burst requests at t=0.
    assert_eq!(
        store.check_at("203.0.113.5", 0),
        RateLimitDecision::Allowed {
            limit: 3,
            remaining: 2,
            reset_secs: 1,
            allowlisted: false,
        }
    );
    assert_eq!(
        store.check_at("203.0.113.5", 0),
        RateLimitDecision::Allowed {
            limit: 3,
            remaining: 1,
            reset_secs: 2,
            allowlisted: false,
        }
    );
    assert_eq!(
        store.check_at("203.0.113.5", 0),
        RateLimitDecision::Allowed {
            limit: 3,
            remaining: 0,
            reset_secs: 3,
            allowlisted: false,
        }
    );

    // 4th request at t=0 is rejected (violation 1, not yet banned).
    assert_eq!(
        store.check_at("203.0.113.5", 0),
        RateLimitDecision::Limited {
            limit: 3,
            remaining: 0,
            reset_secs: 3,
            retry_after_secs: 1,
            banned: false,
        }
    );

    // 5th request at t=0 triggers ban (violation 2 >= threshold 2) for 10s.
    assert_eq!(
        store.check_at("203.0.113.5", 0),
        RateLimitDecision::Limited {
            limit: 3,
            remaining: 0,
            reset_secs: 10,
            retry_after_secs: 10,
            banned: true,
        }
    );

    // Even after 2s (when GCRA cell would have replenished), ban remains active.
    assert!(matches!(
        store.check_at("203.0.113.5", 2_000_000_000),
        RateLimitDecision::Limited {
            banned: true,
            retry_after_secs: 8,
            ..
        }
    ));

    // After ban expires (t=10s), client is allowed again.
    assert!(matches!(
        store.check_at("203.0.113.5", 10_000_000_000),
        RateLimitDecision::Allowed {
            remaining: 2,
            allowlisted: false,
            ..
        }
    ));
}

#[test]
fn high_cardinality_stress_test_enforces_strict_max_entries_bound() {
    let max_entries = 256;
    let cfg = RateLimitConfig::new(5, 60_000)
        .with_max_entries(max_entries)
        .with_shards(16);
    let store = RateLimitStore::new(cfg).unwrap();

    for i in 0..20_000u32 {
        let key = format!("198.51.{}.{}", (i >> 8) & 0xFF, i & 0xFF);
        let decision = store.check_at(&key, u64::from(i) * 1_000);
        assert!(decision.is_allowed());
        assert!(
            store.len() <= max_entries,
            "store exceeded max_entries: {} > {max_entries}",
            store.len()
        );
    }
    assert_eq!(store.len(), max_entries);
}

#[test]
fn shard_placement_is_randomized_per_store() {
    let cfg = RateLimitConfig::new(10, 60_000)
        .with_max_entries(1024)
        .with_shards(64);
    let store_a = RateLimitStore::new(cfg.clone()).unwrap();
    let store_b = RateLimitStore::new(cfg).unwrap();

    let diffs = (0..64)
        .filter(|i| {
            let key = format!("client-key-{i}");
            store_a.shard_index(&key) != store_b.shard_index(&key)
        })
        .count();
    assert!(
        diffs > 0,
        "expected independently seeded RateLimitStore instances to assign different shards"
    );
}

#[test]
fn active_bans_survive_shard_flooding() {
    // Single shard of capacity 8 so every key lands in the same shard.
    let cfg = RateLimitConfig::new(1, 60_000)
        .with_max_entries(8)
        .with_shards(1)
        .with_ban(1, 30_000);
    let store = RateLimitStore::new(cfg).unwrap();

    // Trigger an active temporary ban for attacker at t=0.
    assert!(store.check_at("attacker", 0).is_allowed());
    assert!(matches!(
        store.check_at("attacker", 0),
        RateLimitDecision::Limited { banned: true, .. }
    ));

    // Flood the same shard with 200 distinct non-banned keys while the ban is active.
    for i in 0..200 {
        let key = format!("flood-{i}");
        assert!(store.check_at(&key, 1_000).is_allowed());
        assert!(store.len() <= 8);
    }

    // The active ban must still be enforced (not evicted by FIFO flooding).
    assert!(matches!(
        store.check_at("attacker", 5_000_000_000),
        RateLimitDecision::Limited { banned: true, .. }
    ));
}

#[test]
fn max_entries_bound_holds_when_all_entries_are_banned() {
    let max_entries = 6;
    let cfg = RateLimitConfig::new(1, 60_000)
        .with_max_entries(max_entries)
        .with_shards(1)
        .with_ban(1, 60_000);
    let store = RateLimitStore::new(cfg).unwrap();

    for i in 0..25 {
        let key = format!("banned-{i}");
        assert!(store.check_at(&key, 0).is_allowed());
        assert!(matches!(
            store.check_at(&key, 0),
            RateLimitDecision::Limited { banned: true, .. }
        ));
        assert!(
            store.len() <= max_entries,
            "store exceeded max_entries under all-banned load: {} > {max_entries}",
            store.len()
        );
    }
    assert_eq!(store.len(), max_entries);
}
