use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::level::LoggerLevel;
use crate::message::LogValue;

const SAMPLER_SETS: usize = 4_096;
const SAMPLER_WAYS: usize = 2;
const SAMPLER_SLOTS: usize = SAMPLER_SETS * SAMPLER_WAYS;
const SAMPLER_SET_MASK: usize = SAMPLER_SETS - 1;
const _: () = assert!(SAMPLER_SETS.is_power_of_two());

const UPDATING_BIT: u64 = 1 << 63;
const TAG_BITS: u32 = 24;
const GEN_BITS: u32 = 19;
const COUNT_BITS: u32 = 20;
const _: () = assert!(1 + TAG_BITS + GEN_BITS + COUNT_BITS == 64);

const TAG_MASK: u32 = (1 << TAG_BITS) - 1;
const GEN_MASK: u32 = (1 << GEN_BITS) - 1;
const COUNT_MASK: u32 = (1 << COUNT_BITS) - 1;

const MAX_HASH_DEPTH: usize = 4;
const MAX_HASH_NODES: usize = 16;

const fn default_min_level() -> u8 {
  LoggerLevel::Info.as_u8()
}

/// Configuration for lock-free per-key log sampling within fixed tick windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SamplingPolicy {
  /// Duration of each sampling window in milliseconds.
  pub tick_ms: u64,
  /// Number of matching records emitted unconditionally per tick window.
  pub initial: u32,
  /// Emit every `thereafter`-th matching record after `initial` (`0` drops all after `initial`).
  pub thereafter: u32,
  /// Minimum numeric severity level subject to sampling (defaults to `LoggerLevel::Info`, exempting `Error` and `Warn`).
  #[serde(default = "default_min_level")]
  pub min_level: u8,
}

impl Default for SamplingPolicy {
  fn default() -> Self {
    Self { tick_ms: 1_000, initial: 100, thereafter: 100, min_level: default_min_level() }
  }
}

impl SamplingPolicy {
  pub const fn new(tick_ms: u64, initial: u32, thereafter: u32) -> Self {
    Self { tick_ms, initial, thereafter, min_level: default_min_level() }
  }

  pub const fn with_min_level(mut self, min_level: u8) -> Self {
    self.min_level = min_level;
    self
  }
}

#[inline(always)]
fn should_emit(policy: SamplingPolicy, n: u32) -> bool {
  n <= policy.initial || (policy.thereafter > 0 && (n - policy.initial).is_multiple_of(policy.thereafter))
}

#[inline(always)]
const fn pack_state(tag: u32, generation: u32, count: u32) -> u64 {
  (((tag & TAG_MASK) as u64) << 39) | (((generation & GEN_MASK) as u64) << 20) | ((count & COUNT_MASK) as u64)
}

#[inline(always)]
const fn unpack_state(raw: u64) -> (u32, u32, u32) {
  (((raw >> 39) as u32) & TAG_MASK, ((raw >> 20) as u32) & GEN_MASK, (raw as u32) & COUNT_MASK)
}

#[inline(always)]
fn next_counter(policy: SamplingPolicy, cur_count: u32) -> Option<u32> {
  if cur_count < COUNT_MASK {
    return Some(cur_count + 1);
  }
  if policy.thereafter == 0 {
    return if policy.initial >= COUNT_MASK { None } else { Some(COUNT_MASK) };
  }
  if cur_count < policy.initial {
    return None;
  }
  let offset = u64::from(cur_count - policy.initial) + 1;
  let rem = offset % u64::from(policy.thereafter);
  let folded_offset = if rem == 0 { u64::from(policy.thereafter) } else { rem };
  let folded = u64::from(policy.initial) + folded_offset;
  (folded <= u64::from(COUNT_MASK)).then_some(folded as u32)
}

struct Slot {
  state: AtomicU64,
  window: AtomicU64,
}

impl Slot {
  fn new() -> Self {
    Self { state: AtomicU64::new(0), window: AtomicU64::new(0) }
  }
}

pub(crate) struct Sampler {
  policy: SamplingPolicy,
  hasher: RandomState,
  slots: Box<[Slot]>,
}

impl Sampler {
  pub(crate) fn new(policy: SamplingPolicy) -> Self {
    Self { policy, hasher: RandomState::new(), slots: (0..SAMPLER_SLOTS).map(|_| Slot::new()).collect::<Vec<_>>().into_boxed_slice() }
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
    let (set_idx, tag) = self.hash_key(level, target, first_arg);
    let base = set_idx * SAMPLER_WAYS;
    let slot0 = &self.slots[base];
    let slot1 = &self.slots[base + 1];
    let window = now_ms / self.policy.tick_ms;

    loop {
      let s0 = slot0.state.load(Ordering::Acquire);
      if (s0 & UPDATING_BIT) != 0 {
        std::hint::spin_loop();
        continue;
      }
      let w0 = slot0.window.load(Ordering::Relaxed);

      let s1 = slot1.state.load(Ordering::Acquire);
      if (s1 & UPDATING_BIT) != 0 {
        std::hint::spin_loop();
        continue;
      }
      let w1 = slot1.window.load(Ordering::Relaxed);

      let (t0, g0, c0) = unpack_state(s0);
      let (t1, g1, c1) = unpack_state(s1);

      let matched = if t0 == tag && c0 > 0 {
        Some((slot0, s0, g0, w0, c0))
      } else if t1 == tag && c1 > 0 {
        Some((slot1, s1, g1, w1, c1))
      } else {
        None
      };

      if let Some((slot, cur, cur_gen, cur_window, cur_count)) = matched {
        if window > cur_window {
          if slot.state.compare_exchange_weak(cur, cur | UPDATING_BIT, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            slot.window.store(window, Ordering::Relaxed);
            slot.state.store(pack_state(tag, cur_gen.wrapping_add(1), 1), Ordering::Release);
            return should_emit(self.policy, 1);
          }
          continue;
        }
        let Some(next_count) = next_counter(self.policy, cur_count) else {
          if slot.state.load(Ordering::Acquire) == cur {
            return true;
          }
          continue;
        };
        let next = pack_state(tag, cur_gen, next_count);
        if next == cur {
          if slot.state.load(Ordering::Acquire) == cur {
            return should_emit(self.policy, next_count);
          }
          continue;
        }
        if slot.state.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
          return should_emit(self.policy, next_count);
        }
        continue;
      }

      let claimable = if t0 == 0 || c0 == 0 || window > w0 {
        Some((slot0, s0, g0))
      } else if t1 == 0 || c1 == 0 || window > w1 {
        Some((slot1, s1, g1))
      } else {
        None
      };

      if let Some((slot, cur, cur_gen)) = claimable {
        if slot.state.compare_exchange_weak(cur, cur | UPDATING_BIT, Ordering::Acquire, Ordering::Relaxed).is_ok() {
          slot.window.store(window, Ordering::Relaxed);
          slot.state.store(pack_state(tag, cur_gen.wrapping_add(1), 1), Ordering::Release);
          return should_emit(self.policy, 1);
        }
        continue;
      }

      if slot0.state.load(Ordering::Acquire) != s0 || slot1.state.load(Ordering::Acquire) != s1 {
        continue;
      }
      return true;
    }
  }

  #[inline]
  fn hash_key(&self, level: u8, target: &str, first_arg: Option<&LogValue>) -> (usize, u32) {
    let mut h = self.hasher.build_hasher();
    h.write_u8(level);
    h.write_usize(target.len());
    h.write(target.as_bytes());
    match first_arg {
      None => h.write_u8(0),
      Some(val) => {
        let mut budget = MAX_HASH_NODES;
        hash_log_value(&mut h, val, 0, &mut budget);
      }
    }
    let hash = h.finish();
    let set_idx = (hash as usize) & SAMPLER_SET_MASK;
    let raw_tag = ((hash >> 12) as u32) & TAG_MASK;
    (set_idx, if raw_tag == 0 { 1 } else { raw_tag })
  }
}

fn hash_log_value(h: &mut impl Hasher, val: &LogValue, depth: usize, budget: &mut usize) {
  if *budget == 0 {
    h.write_u8(0xFF);
    return;
  }
  *budget -= 1;
  match val {
    LogValue::String(s) => {
      h.write_u8(1);
      h.write_usize(s.len());
      h.write(s.as_bytes());
    }
    LogValue::Int(i) => {
      h.write_u8(2);
      h.write_i64(*i);
    }
    LogValue::Uint(u) => {
      h.write_u8(3);
      h.write_u64(*u);
    }
    LogValue::Float(f) => {
      h.write_u8(4);
      h.write_u64(if *f == 0.0 { 0 } else { f.to_bits() });
    }
    LogValue::Bool(b) => {
      h.write_u8(5);
      h.write_u8(u8::from(*b));
    }
    LogValue::Null => h.write_u8(6),
    LogValue::Array(items) => {
      h.write_u8(7);
      h.write_usize(items.len());
      if depth < MAX_HASH_DEPTH {
        for item in items {
          if *budget == 0 {
            break;
          }
          hash_log_value(h, item, depth + 1, budget);
        }
      }
    }
    LogValue::Object(map) => {
      h.write_u8(8);
      h.write_usize(map.len());
      if depth < MAX_HASH_DEPTH {
        for (k, v) in map {
          if *budget == 0 {
            break;
          }
          h.write_usize(k.len());
          h.write(k.as_bytes());
          hash_log_value(h, v, depth + 1, budget);
        }
      }
    }
  }
}
