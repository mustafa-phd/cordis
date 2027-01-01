use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher as _, Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::level::LoggerLevel;
use crate::message::LogValue;

thread_local! {
  static IN_SAMPLING_HOOK: Cell<bool> = const { Cell::new(false) };
}

const SAMPLER_SETS: usize = 4_096;
const SAMPLER_WAYS: usize = 2;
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

const HASH_P0: u64 = 0xa076_1d64_78bd_642f;
const HASH_P1: u64 = 0xe703_7ed1_a0b4_28db;
const HASH_P2: u64 = 0x8ebc_6af0_9c88_c6e3;

#[inline(always)]
const fn wymix(a: u64, b: u64) -> u64 {
  let prod = (a as u128).wrapping_mul(b as u128);
  (prod as u64) ^ ((prod >> 64) as u64)
}

struct SamplerHasher {
  acc: u64,
  k1: u64,
}

impl SamplerHasher {
  #[inline(always)]
  const fn new(k0: u64, k1: u64) -> Self {
    Self { acc: k0, k1 }
  }

  #[inline(always)]
  fn write_u64(&mut self, v: u64) {
    self.acc = wymix(self.acc ^ v, self.k1);
  }

  #[inline(always)]
  fn write_bytes(&mut self, bytes: &[u8]) {
    self.write_u64(bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      self.write_u64(u64::from_le_bytes(*chunk));
    }
    if !rem.is_empty() {
      let mut tail = [0u8; 8];
      tail[..rem.len()].copy_from_slice(rem);
      self.write_u64(u64::from_le_bytes(tail));
    }
  }

  #[inline(always)]
  const fn finish(self) -> u64 {
    wymix(self.acc ^ HASH_P1, self.k1 ^ HASH_P2)
  }
}

const fn default_min_level() -> u8 {
  LoggerLevel::Info.as_u8()
}

/// Decision made by the log sampler for an evaluated record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SamplingDecision {
  /// The record was emitted.
  Emitted,
  /// The record was suppressed by the sampling policy.
  Dropped,
}

/// Per-decision callback invoked by the log sampler with `(target, level, decision)`.
pub type SamplingHook = Arc<dyn Fn(&str, u8, SamplingDecision) + Send + Sync>;

/// Configuration for lock-free per-key log sampling within fixed tick windows.
#[derive(Clone, Serialize, Deserialize)]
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
  /// Optional per-decision hook invoked on each evaluated record (zero overhead when unset).
  #[serde(skip)]
  hook: Option<SamplingHook>,
}

impl fmt::Debug for SamplingPolicy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SamplingPolicy")
      .field("tick_ms", &self.tick_ms)
      .field("initial", &self.initial)
      .field("thereafter", &self.thereafter)
      .field("min_level", &self.min_level)
      .field("has_hook", &self.hook.is_some())
      .finish()
  }
}

impl PartialEq for SamplingPolicy {
  fn eq(&self, other: &Self) -> bool {
    self.tick_ms == other.tick_ms
      && self.initial == other.initial
      && self.thereafter == other.thereafter
      && self.min_level == other.min_level
      && match (&self.hook, &other.hook) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
      }
  }
}

impl Eq for SamplingPolicy {}

impl Hash for SamplingPolicy {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.tick_ms.hash(state);
    self.initial.hash(state);
    self.thereafter.hash(state);
    self.min_level.hash(state);
    self.hook.as_ref().map(|h| Arc::as_ptr(h).cast::<()>() as usize).hash(state);
  }
}

impl Default for SamplingPolicy {
  fn default() -> Self {
    Self { tick_ms: 1_000, initial: 100, thereafter: 100, min_level: default_min_level(), hook: None }
  }
}

impl SamplingPolicy {
  pub const fn new(tick_ms: u64, initial: u32, thereafter: u32) -> Self {
    Self { tick_ms, initial, thereafter, min_level: default_min_level(), hook: None }
  }

  pub const fn with_min_level(mut self, min_level: u8) -> Self {
    self.min_level = min_level;
    self
  }

  /// Attaches a per-decision callback invoked with `(target, level, decision)` for each record evaluated by the sampler.
  pub fn with_hook(mut self, hook: impl Fn(&str, u8, SamplingDecision) + Send + Sync + 'static) -> Self {
    self.hook = Some(Arc::new(hook));
    self
  }

  /// Returns `true` if a sampling decision hook is attached.
  pub const fn has_hook(&self) -> bool {
    self.hook.is_some()
  }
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
fn next_counter(policy: &SamplingPolicy, cur_count: u32) -> Option<u32> {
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

#[inline(always)]
fn next_u64_counter(policy: &SamplingPolicy, cur: u64) -> u64 {
  if cur < u64::MAX {
    return cur + 1;
  }
  if policy.thereafter == 0 {
    return u64::MAX;
  }
  let (init, step) = (u64::from(policy.initial), u64::from(policy.thereafter));
  let rem = ((cur - init) % step + 1) % step;
  init + if rem == 0 { step } else { rem }
}

struct Slot {
  state: AtomicU64,
  window: AtomicU64,
  overflow_count: AtomicU64,
}

impl Slot {
  fn new() -> Self {
    Self { state: AtomicU64::new(0), window: AtomicU64::new(0), overflow_count: AtomicU64::new(u64::from(COUNT_MASK)) }
  }

  #[inline(always)]
  fn try_claim(&self, cur: u64, cur_gen: u32, tag: u32, window: u64) -> bool {
    if self.state.compare_exchange_weak(cur, cur | UPDATING_BIT, Ordering::Acquire, Ordering::Relaxed).is_ok() {
      self.window.store(window, Ordering::Relaxed);
      self.overflow_count.store(u64::from(COUNT_MASK), Ordering::Relaxed);
      self.state.store(pack_state(tag, cur_gen.wrapping_add(1), 1), Ordering::Release);
      true
    } else {
      false
    }
  }
}

#[repr(align(64))]
struct Set {
  slots: [Slot; SAMPLER_WAYS],
}

impl Set {
  fn new() -> Self {
    Self { slots: [Slot::new(), Slot::new()] }
  }
}

pub(crate) struct Sampler {
  policy: SamplingPolicy,
  k0: u64,
  k1: u64,
  sets: Box<[Set]>,
}

impl Sampler {
  pub(crate) fn new(policy: SamplingPolicy) -> Self {
    let state = RandomState::new();
    let k0 = state.hash_one(0u64);
    let k1 = (state.hash_one(1u64) ^ HASH_P0) | 1;
    Self { policy, k0, k1, sets: (0..SAMPLER_SETS).map(|_| Set::new()).collect::<Vec<_>>().into_boxed_slice() }
  }

  #[inline(always)]
  pub(crate) fn policy(&self) -> SamplingPolicy {
    self.policy.clone()
  }

  #[inline(always)]
  pub(crate) const fn min_level(&self) -> u8 {
    self.policy.min_level
  }

  #[inline(always)]
  const fn should_emit(&self, n: u32) -> bool {
    self.should_emit_u64(n as u64)
  }

  #[inline(always)]
  const fn should_emit_u64(&self, n: u64) -> bool {
    let init = self.policy.initial as u64;
    n <= init || (self.policy.thereafter != 0 && (n - init).is_multiple_of(self.policy.thereafter as u64))
  }

  #[inline]
  pub(crate) fn allow_at(&self, level: u8, target: &str, first_arg: Option<&LogValue>, now_ms: u64) -> bool {
    let allowed = self.decide_at(level, target, first_arg, now_ms);
    if let Some(hook) = self.policy.hook.as_deref() {
      let decision = if allowed { SamplingDecision::Emitted } else { SamplingDecision::Dropped };
      crate::with_reentrancy_guard(&IN_SAMPLING_HOOK, || hook(target, level, decision));
    }
    allowed
  }

  #[inline]
  fn decide_at(&self, level: u8, target: &str, first_arg: Option<&LogValue>, now_ms: u64) -> bool {
    let window = match now_ms.checked_div(self.policy.tick_ms) {
      Some(w) => w,
      None => {
        if self.policy.initial > 0 || self.policy.thereafter == 1 {
          return true;
        }
        if self.policy.thereafter == 0 {
          return false;
        }
        0
      }
    };
    let (set_idx, tag) = self.hash_key(level, target, first_arg);
    let [slot0, slot1] = &self.sets[set_idx].slots;

    loop {
      let s0 = slot0.state.load(Ordering::Acquire);
      if (s0 & UPDATING_BIT) != 0 {
        std::hint::spin_loop();
        continue;
      }
      let w0 = slot0.window.load(Ordering::Relaxed);
      let (t0, g0, c0) = unpack_state(s0);

      let matched = if t0 == tag && c0 > 0 {
        Some((slot0, s0, g0, w0, c0))
      } else {
        let s1 = slot1.state.load(Ordering::Acquire);
        if (s1 & UPDATING_BIT) != 0 {
          std::hint::spin_loop();
          continue;
        }
        let w1 = slot1.window.load(Ordering::Relaxed);
        let (t1, g1, c1) = unpack_state(s1);
        if t1 == tag && c1 > 0 {
          Some((slot1, s1, g1, w1, c1))
        } else {
          let claimable = if t0 == 0 || c0 == 0 || window > w0 {
            Some((slot0, s0, g0))
          } else if t1 == 0 || c1 == 0 || window > w1 {
            Some((slot1, s1, g1))
          } else {
            None
          };
          if let Some((slot, cur, cur_gen)) = claimable {
            if slot.try_claim(cur, cur_gen, tag, window) {
              return self.should_emit(1);
            }
            continue;
          }
          if slot0.state.load(Ordering::Acquire) != s0 || slot1.state.load(Ordering::Acquire) != s1 {
            continue;
          }
          return true;
        }
      };

      if let Some((slot, cur, cur_gen, cur_window, cur_count)) = matched {
        if window > cur_window {
          if slot.try_claim(cur, cur_gen, tag, window) {
            return self.should_emit(1);
          }
          continue;
        }
        let Some(next_count) = next_counter(&self.policy, cur_count) else {
          if slot.state.compare_exchange_weak(cur, cur | UPDATING_BIT, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            let next_n = next_u64_counter(&self.policy, slot.overflow_count.load(Ordering::Relaxed));
            slot.overflow_count.store(next_n, Ordering::Relaxed);
            slot.state.store(cur, Ordering::Release);
            return self.should_emit_u64(next_n);
          }
          continue;
        };
        let next = pack_state(tag, cur_gen, next_count);
        if next == cur {
          if slot.state.load(Ordering::Acquire) == cur {
            return self.should_emit(next_count);
          }
          continue;
        }
        if slot.state.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
          return self.should_emit(next_count);
        }
        continue;
      }
    }
  }

  #[inline]
  fn hash_key(&self, level: u8, target: &str, first_arg: Option<&LogValue>) -> (usize, u32) {
    let mut h = SamplerHasher::new(self.k0 ^ u64::from(level), self.k1);
    h.write_bytes(target.as_bytes());
    match first_arg {
      None => h.write_u64(0),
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

fn hash_log_value(h: &mut SamplerHasher, val: &LogValue, depth: usize, budget: &mut usize) {
  if *budget == 0 {
    h.write_u64(0xFF);
    return;
  }
  *budget -= 1;
  match val {
    LogValue::String(s) => {
      h.write_u64(1);
      h.write_bytes(s.as_bytes());
    }
    LogValue::Int(i) => {
      h.write_u64(2);
      h.write_u64(*i as u64);
    }
    LogValue::Uint(u) => {
      h.write_u64(3);
      h.write_u64(*u);
    }
    LogValue::Float(f) => {
      h.write_u64(4);
      h.write_u64(if *f == 0.0 { 0 } else { f.to_bits() });
    }
    LogValue::Bool(b) => h.write_u64(5 | (u64::from(*b) << 8)),
    LogValue::Null => h.write_u64(6),
    LogValue::Array(items) => {
      h.write_u64(7);
      h.write_u64(items.len() as u64);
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
      h.write_u64(8);
      h.write_u64(map.len() as u64);
      if depth < MAX_HASH_DEPTH {
        for (k, v) in map {
          if *budget == 0 {
            break;
          }
          h.write_bytes(k.as_bytes());
          hash_log_value(h, v, depth + 1, budget);
        }
      }
    }
  }
}
