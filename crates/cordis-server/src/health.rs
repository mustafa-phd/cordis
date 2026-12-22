//! Built-in health probe registry and content negotiation (`wasm32-unknown-unknown` compatible).
//!
//! Provides an O(1) map-backed registry of fiber-scoped async readiness indicators and
//! `Accept`-negotiated `application/x-postcard` / `application/json` serialization for
//! [`HealthReport`].

use cordis_core::lock::{read, write};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use futures_util::future::BoxFuture;

use crate::accept::negotiate_accept;
pub use crate::protocol::{
    HealthProbeConfig, HealthReport, HealthStatus, IndicatorReport, POSTCARD_CONTENT_TYPE,
};

/// Async readiness indicator callback returning `Ok(())` when healthy or `Err(reason)` when unhealthy.
pub type HealthIndicatorFn =
    Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync + 'static>;

struct HealthIndicatorEntry {
    name: String,
    check: HealthIndicatorFn,
}

/// O(1) map-backed registry of named async readiness indicators.
#[derive(Default)]
pub struct HealthRegistry {
    next_id: AtomicU64,
    indicators: RwLock<HashMap<u64, HealthIndicatorEntry>>,
}

impl HealthRegistry {
    /// Creates an empty [`HealthRegistry`].
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            indicators: RwLock::new(HashMap::new()),
        }
    }

    /// Registers a named readiness indicator and returns its unique registration ID.
    pub fn register(&self, name: impl Into<String>, check: HealthIndicatorFn) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        write(&self.indicators).insert(
            id,
            HealthIndicatorEntry {
                name: name.into(),
                check,
            },
        );
        id
    }

    /// Unregisters a previously registered indicator by ID.
    pub fn unregister(&self, id: u64) -> bool {
        write(&self.indicators).remove(&id).is_some()
    }

    /// Returns the number of currently registered readiness indicators.
    pub fn len(&self) -> usize {
        read(&self.indicators).len()
    }

    /// Returns `true` when no readiness indicators are registered.
    pub fn is_empty(&self) -> bool {
        read(&self.indicators).is_empty()
    }

    /// Evaluates all registered readiness indicators concurrently with an optional per-indicator
    /// timeout (`timeout_ms == 0` disables the timeout).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn evaluate_all(&self, timeout_ms: u64) -> HealthReport {
        use std::time::{Duration, Instant};

        let mut snapshot: Vec<(u64, String, HealthIndicatorFn)> = {
            let guard = read(&self.indicators);
            guard
                .iter()
                .map(|(&id, entry)| (id, entry.name.clone(), Arc::clone(&entry.check)))
                .collect()
        };
        snapshot.sort_by_key(|(id, _, _)| *id);

        let futures = snapshot.into_iter().map(|(_, name, check)| async move {
            let started = Instant::now();
            let outcome = if timeout_ms > 0 {
                match tokio::time::timeout(Duration::from_millis(timeout_ms), check()).await {
                    Ok(res) => res,
                    Err(_) => Err("health indicator timed out".to_owned()),
                }
            } else {
                check().await
            };
            let duration_ms = started.elapsed().as_millis() as u64;
            match outcome {
                Ok(()) => IndicatorReport {
                    name,
                    healthy: true,
                    message: None,
                    duration_ms,
                },
                Err(msg) => IndicatorReport {
                    name,
                    healthy: false,
                    message: Some(msg),
                    duration_ms,
                },
            }
        });

        let indicators = futures_util::future::join_all(futures).await;
        let all_healthy = indicators.iter().all(|ind| ind.healthy);
        HealthReport {
            status: if all_healthy {
                HealthStatus::Ok
            } else {
                HealthStatus::Error
            },
            indicators,
        }
    }

    /// Evaluates all registered readiness indicators concurrently on `wasm32` targets.
    #[cfg(target_arch = "wasm32")]
    pub async fn evaluate_all(&self, _timeout_ms: u64) -> HealthReport {
        let mut snapshot: Vec<(u64, String, HealthIndicatorFn)> = {
            let guard = read(&self.indicators);
            guard
                .iter()
                .map(|(&id, entry)| (id, entry.name.clone(), Arc::clone(&entry.check)))
                .collect()
        };
        snapshot.sort_by_key(|(id, _, _)| *id);

        let futures = snapshot.into_iter().map(|(_, name, check)| async move {
            match check().await {
                Ok(()) => IndicatorReport {
                    name,
                    healthy: true,
                    message: None,
                    duration_ms: 0,
                },
                Err(msg) => IndicatorReport {
                    name,
                    healthy: false,
                    message: Some(msg),
                    duration_ms: 0,
                },
            }
        });

        let indicators = futures_util::future::join_all(futures).await;
        let all_healthy = indicators.iter().all(|ind| ind.healthy);
        HealthReport {
            status: if all_healthy {
                HealthStatus::Ok
            } else {
                HealthStatus::Error
            },
            indicators,
        }
    }
}

/// Returns `true` when the `Accept` header prefers `application/x-postcard` over `application/json`.
pub fn wants_postcard(accept_header: Option<&str>) -> bool {
    matches!(
        negotiate_accept(accept_header, &["application/json", POSTCARD_CONTENT_TYPE]),
        Some(ct) if ct == POSTCARD_CONTENT_TYPE
    )
}

/// Serializes `report` according to the `Accept` header, returning `(content_type, body_bytes)`.
///
/// Uses binary `postcard` when `Accept` prefers `application/x-postcard`, and typed JSON
/// serialization (`crate::http_util::to_json_vec` via `sonic-rs` on native targets, zero
/// intermediate DOM allocations) otherwise.
pub fn encode_health_report(
    report: &HealthReport,
    accept_header: Option<&str>,
) -> (&'static str, Vec<u8>) {
    if wants_postcard(accept_header) {
        let bytes = report.to_postcard().unwrap_or_default();
        (POSTCARD_CONTENT_TYPE, bytes)
    } else {
        let bytes = crate::http_util::to_json_vec(report)
            .unwrap_or_else(|_| b"{\"status\":\"error\",\"indicators\":[]}".to_vec());
        ("application/json", bytes)
    }
}
