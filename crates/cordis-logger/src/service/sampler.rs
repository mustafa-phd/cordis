use std::sync::atomic::{AtomicU64, Ordering};

use crate::exporter::SamplingPolicy;

/// Power-of-two bucket count for the lock-free per-exporter burst sampler.
const SAMPLER_BUCKET_COUNT: usize = 512;
const SAMPLER_BUCKET_MASK: usize = SAMPLER_BUCKET_COUNT - 1;

/// Sentinel indicating that a bucket has not yet recorded a window start timestamp.
/// Using `u64::MAX` allows `now_ms == 0` (e.g., deterministic tests or default WASM clock)
/// to serve as a valid window start timestamp.
const UNINITIALIZED_WINDOW: u64 = u64::MAX;

struct SamplerBucket {
    window_start_ms: AtomicU64,
    count: AtomicU64,
}

impl SamplerBucket {
    #[inline]
    const fn new() -> Self {
        Self {
            window_start_ms: AtomicU64::new(UNINITIALIZED_WINDOW),
            count: AtomicU64::new(0),
        }
    }
}

/// Fixed-size, lock-free atomic burst sampler modeled on Uber Zap's `NewSamplerWithOptions`.
///
/// Tracks per-window event counts keyed by `(logger_name, level)` with O(1) lookup,
/// zero heap allocations, and zero mutex locks on the hot path.
pub(super) struct BurstSampler {
    buckets: [SamplerBucket; SAMPLER_BUCKET_COUNT],
}

impl BurstSampler {
    pub(super) fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| SamplerBucket::new()),
        }
    }

    /// Evaluates whether an event for `(name, level)` at `now_ms` should be emitted under `policy`.
    #[inline]
    pub(super) fn allow(&self, name: &str, level: u8, now_ms: u64, policy: SamplingPolicy) -> bool {
        if policy.tick_ms == 0 {
            return true;
        }

        let bucket = &self.buckets[hash_key(name, level)];
        let start = bucket.window_start_ms.load(Ordering::Acquire);

        let count =
            if start == UNINITIALIZED_WINDOW || now_ms.saturating_sub(start) >= policy.tick_ms {
                if bucket
                    .window_start_ms
                    .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    bucket.count.store(1, Ordering::Release);
                    1
                } else {
                    bucket.count.fetch_add(1, Ordering::AcqRel) + 1
                }
            } else {
                bucket.count.fetch_add(1, Ordering::AcqRel) + 1
            };

        should_emit(count, policy)
    }
}

#[inline]
fn should_emit(count: u64, policy: SamplingPolicy) -> bool {
    if count <= policy.initial {
        return true;
    }
    policy.thereafter > 0 && (count - policy.initial).is_multiple_of(policy.thereafter)
}

/// Deterministic 64-bit FNV-1a hash over `(logger_name, level)` masked to `SAMPLER_BUCKET_COUNT`.
#[inline]
fn hash_key(name: &str, level: u8) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in name.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= u64::from(level);
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    (hash as usize) & SAMPLER_BUCKET_MASK
}
