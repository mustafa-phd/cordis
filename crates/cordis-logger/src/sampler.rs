use std::hash::Hasher as _;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_integrity::fxhash::FxHasher;
use serde::{Deserialize, Serialize};

use crate::message::LogValue;

const SAMPLER_BUCKETS: usize = 4_096;
const SAMPLER_BUCKET_MASK: usize = SAMPLER_BUCKETS - 1;
const _: () = assert!(SAMPLER_BUCKETS.is_power_of_two());

/// Configuration for lock-free per-key log sampling within fixed tick windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SamplingPolicy {
  /// Duration of each sampling window in milliseconds.
  pub tick_ms: u64,
  /// Number of matching records emitted unconditionally per tick window.
  pub initial: u32,
  /// Emit every `thereafter`-th matching record after `initial` (`0` drops all after `initial`).
  pub thereafter: u32,
}

impl Default for SamplingPolicy {
  fn default() -> Self {
    Self { tick_ms: 1_000, initial: 100, thereafter: 100 }
  }
}

impl SamplingPolicy {
  pub const fn new(tick_ms: u64, initial: u32, thereafter: u32) -> Self {
    Self { tick_ms, initial, thereafter }
  }
}

#[derive(Default)]
struct SamplerBucket {
  reset_at: AtomicU64,
  count: AtomicU64,
}

pub(crate) struct Sampler {
  policy: SamplingPolicy,
  buckets: Box<[SamplerBucket]>,
}

impl Sampler {
  pub(crate) fn new(policy: SamplingPolicy) -> Self {
    let buckets = (0..SAMPLER_BUCKETS).map(|_| SamplerBucket::default()).collect::<Vec<_>>().into_boxed_slice();
    Self { policy, buckets }
  }

  #[inline(always)]
  pub(crate) const fn policy(&self) -> SamplingPolicy {
    self.policy
  }

  #[inline]
  pub(crate) fn allow_at(&self, level: u8, target: &str, first_arg: Option<&LogValue>, now_ms: u64) -> bool {
    let idx = bucket_index(level, target, first_arg);
    let bucket = &self.buckets[idx];
    let reset_at = bucket.reset_at.load(Ordering::Relaxed);
    let n = if now_ms >= reset_at {
      let next_reset = now_ms.saturating_add(self.policy.tick_ms);
      if bucket.reset_at.compare_exchange(reset_at, next_reset, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
        if reset_at == 0 && next_reset > 0 {
          bucket.count.fetch_add(1, Ordering::Relaxed).saturating_add(1)
        } else {
          bucket.count.store(1, Ordering::Relaxed);
          1
        }
      } else {
        bucket.count.fetch_add(1, Ordering::Relaxed).saturating_add(1)
      }
    } else {
      bucket.count.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    };
    let initial = u64::from(self.policy.initial);
    if n <= initial {
      return true;
    }
    let thereafter = u64::from(self.policy.thereafter);
    thereafter > 0 && (n - initial).is_multiple_of(thereafter)
  }
}

#[inline]
fn bucket_index(level: u8, target: &str, first_arg: Option<&LogValue>) -> usize {
  let mut h = FxHasher::new();
  h.write_u8(level);
  h.write(target.as_bytes());
  h.write_word(target.len() as u64);
  match first_arg {
    None => h.write_u8(0),
    Some(LogValue::String(s)) => {
      h.write_u8(1);
      h.write(s.as_bytes());
      h.write_word(s.len() as u64);
    }
    Some(LogValue::Int(i)) => {
      h.write_u8(2);
      h.write_i64(*i);
    }
    Some(LogValue::Uint(u)) => {
      h.write_u8(3);
      h.write_u64(*u);
    }
    Some(LogValue::Float(f)) => {
      h.write_u8(4);
      h.write_u64(if *f == 0.0 { 0 } else { f.to_bits() });
    }
    Some(LogValue::Bool(b)) => {
      h.write_u8(5);
      h.write_u8(u8::from(*b));
    }
    Some(LogValue::Null) => h.write_u8(6),
    Some(LogValue::Array(items)) => {
      h.write_u8(7);
      h.write_usize(items.len());
    }
    Some(LogValue::Object(map)) => {
      h.write_u8(8);
      h.write_usize(map.len());
    }
  }
  (h.finish_avalanching() as usize) & SAMPLER_BUCKET_MASK
}
