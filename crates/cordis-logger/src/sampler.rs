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
  state: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<SamplerBucket>() == std::mem::size_of::<u64>());

#[inline(always)]
fn should_emit(policy: SamplingPolicy, n: u32) -> bool {
  if n <= policy.initial {
    return true;
  }
  policy.thereafter > 0 && (n - policy.initial).is_multiple_of(policy.thereafter)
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
    if self.policy.tick_ms == 0 {
      return should_emit(self.policy, 1);
    }
    let idx = bucket_index(level, target, first_arg);
    let bucket = &self.buckets[idx];
    let window = (now_ms / self.policy.tick_ms) as u32;
    let mut cur = bucket.state.load(Ordering::Relaxed);
    let n = loop {
      let cur_window = (cur >> 32) as u32;
      let cur_count = cur as u32;
      let (next_window, next_count) = if cur_count == 0 || (window.wrapping_sub(cur_window) as i32) > 0 { (window, 1) } else { (cur_window, cur_count.saturating_add(1)) };
      let next = (u64::from(next_window) << 32) | u64::from(next_count);
      if next == cur {
        break next_count;
      }
      match bucket.state.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => break next_count,
        Err(observed) => cur = observed,
      }
    };
    should_emit(self.policy, n)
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
