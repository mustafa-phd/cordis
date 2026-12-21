//! O(1) Generic Cell Rate Algorithm (GCRA) HTTP rate-limiting middleware (`server:rate-limit`)
//! for `cordis-server` and `ntex`.
//!
//! Features:
//! - Pure-Rust, zero-regex, zero-`unsafe` O(1) GCRA algorithm with sharded `HashMap` buckets and
//!   bounded O(1) FIFO eviction (`max_entries`) using `cordis_core::lock`
//! - Binary `postcard` serialization for [`RateLimitConfig`] and [`RateLimitRouteOverride`]
//! - Full `wasm32-unknown-unknown` compatibility for configuration, allowlist matching, and GCRA evaluation
//! - Trusted client IP extraction via [`crate::forwarded::evaluate`] and exact/CIDR allowlists via
//!   [`crate::forwarded::CidrTrie`]
//! - Optional consecutive-violation ban thresholds
//! - Standard `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` headers
//! - Native `cordis-server` lifecycle integration (`ServerRequestEvent` / `ServerRouteRequestEvent`)
//!   and `ntex` middleware adapter ([`RateLimitMiddleware`]) gated behind `#[cfg(not(target_arch = "wasm32"))]`

pub mod config;
pub mod core;

#[cfg(not(target_arch = "wasm32"))]
pub mod cordis_integration;
#[cfg(not(target_arch = "wasm32"))]
pub mod ntex_middleware;

pub use config::{
    DEFAULT_MAX_ENTRIES, DEFAULT_MAX_REQUESTS, DEFAULT_SHARDS, DEFAULT_WINDOW_MS,
    ROUTE_OPTION_RATE_LIMIT, RateLimitConfig, RateLimitError, RateLimitRouteOverride,
};
pub use core::{
    CompiledAllowlist, CompiledRateLimitPolicy, GcraParams, RateLimitDecision, RateLimitStore,
};

#[cfg(not(target_arch = "wasm32"))]
pub use cordis_integration::{
    KeyExtractor, RateLimitHandle, register, register_with_key_extractor,
};
#[cfg(not(target_arch = "wasm32"))]
pub use ntex_middleware::{NtexKeyExtractor, RateLimitMiddleware, RateLimitMiddlewareService};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarded::TrustProxyConfig;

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
}
