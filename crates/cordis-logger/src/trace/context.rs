use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;
use std::sync::{
  LazyLock,
  atomic::{AtomicU64, Ordering},
};

use cordis_integrity::codec::{decode_hex_array, encode_hex_lower};

use super::CURRENT_SPAN;

pub const TRACE_FLAG_SAMPLED: u8 = 0x01;

#[inline(always)]
fn mix_nonzero_u64(seed: u64, seq: u64) -> u64 {
  let mut x = seed.wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  (x ^ (x >> 31)).max(1)
}

fn id_seed() -> u64 {
  static SEED: LazyLock<u64> = LazyLock::new(|| {
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    let now = cordis_core::now_epoch_ms();
    RandomState::new().hash_one(now) ^ now.rotate_left(17)
  });
  *SEED
}

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_nonzero_u64() -> u64 {
  mix_nonzero_u64(id_seed(), ID_COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Compact W3C / OpenTelemetry trace context carried on log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanContext {
  pub(super) trace_id: [u8; 16],
  pub(super) span_id: [u8; 8],
  pub(super) parent_span_id: [u8; 8],
  pub(super) trace_flags: u8,
}
const _: () = assert!(!std::mem::needs_drop::<SpanContext>());

impl SpanContext {
  pub(super) const EMPTY: Self = Self { trace_id: [0; 16], span_id: [0; 8], parent_span_id: [0; 8], trace_flags: 0 };

  pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
    Self { trace_id, span_id, parent_span_id: [0; 8], trace_flags }
  }

  pub const fn with_parent_span_id(mut self, parent_span_id: Option<[u8; 8]>) -> Self {
    self.parent_span_id = match parent_span_id {
      Some(pid) => pid,
      None => [0; 8],
    };
    self
  }

  pub fn generate() -> Self {
    let seed = id_seed();
    let seq = ID_COUNTER.fetch_add(3, Ordering::Relaxed);
    let hi = mix_nonzero_u64(seed, seq);
    let lo = mix_nonzero_u64(seed, seq.wrapping_add(1));
    let sid = mix_nonzero_u64(seed, seq.wrapping_add(2));
    Self { trace_id: ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes(), span_id: sid.to_be_bytes(), parent_span_id: [0; 8], trace_flags: TRACE_FLAG_SAMPLED }
  }

  pub fn current() -> Option<Self> {
    CURRENT_SPAN.try_with(|s| (s.state.get() != 0).then(|| s.ctx.get())).ok().flatten()
  }

  pub fn from_traceparent(header: &str) -> Option<Self> {
    let trimmed = header.trim_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' || bytes[..55].iter().any(|b| !b.is_ascii() || b.is_ascii_uppercase()) {
      return None;
    }
    let [version] = decode_hex_array::<1>(&trimmed[..2]).ok()?;
    if version == 0xff {
      return None;
    }
    if version == 0x00 {
      if bytes.len() != 55 {
        return None;
      }
    } else if bytes.len() != 55 && (bytes.len() <= 56 || bytes[55] != b'-') {
      return None;
    }
    let trace_id = decode_hex_array::<16>(&trimmed[3..35]).ok()?;
    let span_id = decode_hex_array::<8>(&trimmed[36..52]).ok()?;
    let [trace_flags] = decode_hex_array::<1>(&trimmed[53..55]).ok()?;
    let ctx = Self { trace_id, span_id, parent_span_id: [0; 8], trace_flags };
    ctx.is_valid().then_some(ctx)
  }

  pub fn to_traceparent(&self) -> Option<String> {
    self.is_valid().then(|| format!("00-{}-{}-{}", encode_hex_lower(&self.trace_id), encode_hex_lower(&self.span_id), encode_hex_lower(&[self.trace_flags])))
  }

  pub fn child(&self) -> Self {
    if !self.is_valid() {
      return Self::generate();
    }
    let sid = next_nonzero_u64().to_be_bytes();
    Self { trace_id: self.trace_id, span_id: if sid == self.span_id { next_nonzero_u64().to_be_bytes() } else { sid }, parent_span_id: self.span_id, trace_flags: self.trace_flags }
  }

  pub const fn trace_id(&self) -> [u8; 16] {
    self.trace_id
  }

  pub const fn span_id(&self) -> [u8; 8] {
    self.span_id
  }

  pub const fn parent_span_id(&self) -> Option<[u8; 8]> {
    if u64::from_ne_bytes(self.parent_span_id) == 0 { None } else { Some(self.parent_span_id) }
  }

  pub const fn trace_flags(&self) -> u8 {
    self.trace_flags
  }

  pub const fn is_valid(&self) -> bool {
    u128::from_ne_bytes(self.trace_id) != 0 && u64::from_ne_bytes(self.span_id) != 0
  }

  pub const fn is_sampled(&self) -> bool {
    (self.trace_flags & TRACE_FLAG_SAMPLED) != 0
  }
}
