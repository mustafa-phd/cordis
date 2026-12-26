//! `#![no_std]`-compatible non-cryptographic FxHash implementation and one-shot hash helpers.

use core::hash::{BuildHasher, Hash, Hasher};

/// Canonical 64-bit FxHash mixing multiplier.
pub const FX_K: u64 = 0x517c_c1b7_2722_0a95;

/// Mixes a 64-bit word into an FxHash accumulator.
#[inline]
pub const fn fx_mix(hash: u64, word: u64) -> u64 {
  (hash.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

/// Fast non-cryptographic 64-bit hasher compatible with `#![no_std]` and `wasm32`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FxHasher {
  hash: u64,
}

impl FxHasher {
  #[inline]
  pub const fn new() -> Self {
    Self { hash: 0 }
  }
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self { hash: seed }
  }
  #[inline]
  pub fn write_word(&mut self, word: u64) {
    self.hash = fx_mix(self.hash, word);
  }
  #[inline]
  pub const fn finish_avalanching(&self) -> u64 {
    self.hash ^ (self.hash >> 32)
  }
}

macro_rules! impl_write_int {
  ($($m:ident($t:ty => $w:expr)),* $(,)?) => {
    $(#[inline] fn $m(&mut self, i: $t) { self.write_word($w(i)); })*
  };
}

impl Hasher for FxHasher {
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let (chunks, mut rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      self.write_word(u64::from_ne_bytes(*chunk));
    }
    if rem.len() >= 4 {
      self.write_word(u64::from(u32::from_ne_bytes([rem[0], rem[1], rem[2], rem[3]])));
      rem = &rem[4..];
    }
    if rem.len() >= 2 {
      self.write_word(u64::from(u16::from_ne_bytes([rem[0], rem[1]])));
      rem = &rem[2..];
    }
    if let Some(&last) = rem.first() {
      self.write_word(u64::from(last));
    }
  }
  impl_write_int!(
    write_u8(u8 => u64::from), write_u16(u16 => u64::from), write_u32(u32 => u64::from),
    write_u64(u64 => |x| x), write_usize(usize => |x| x as u64),
    write_i8(i8 => |x| u64::from(x as u8)), write_i16(i16 => |x| u64::from(x as u16)),
    write_i32(i32 => |x| u64::from(x as u32)), write_i64(i64 => |x| x as u64), write_isize(isize => |x| x as u64),
  );
  #[inline]
  fn write_u128(&mut self, i: u128) {
    self.write_word(i as u64);
    self.write_word((i >> 64) as u64);
  }
  #[inline]
  fn write_i128(&mut self, i: i128) {
    self.write_u128(i as u128);
  }
  #[inline]
  fn finish(&self) -> u64 {
    self.hash
  }
}

#[cfg(feature = "std")]
#[inline]
fn random_seed() -> u64 {
  let seed = std::collections::hash_map::RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64);
  if seed == 0 { FX_K } else { seed }
}

/// Returns a process-randomized FxHash seed initialized once per process.
#[inline]
pub fn fx_process_seed() -> u64 {
  #[cfg(feature = "std")]
  {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(random_seed)
  }
  #[cfg(not(feature = "std"))]
  {
    let anchor = 0u64;
    let seed = fx_mix(0x9e37_79b9_7f4a_7c15_u64, (&anchor as *const u64) as usize as u64);
    if seed == 0 { FX_K } else { seed }
  }
}

/// [`BuildHasher`] producing [`FxHasher`] instances seeded per process by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxBuildHasher {
  seed: u64,
}
impl Default for FxBuildHasher {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}
impl FxBuildHasher {
  #[inline]
  pub fn new() -> Self {
    Self { seed: fx_process_seed() }
  }
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self { seed }
  }
  #[inline]
  pub const fn seed(&self) -> u64 {
    self.seed
  }
  #[cfg(feature = "std")]
  #[inline]
  pub fn randomized() -> Self {
    Self { seed: random_seed() }
  }
}
impl BuildHasher for FxBuildHasher {
  type Hasher = FxHasher;
  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FxHasher::with_seed(self.seed)
  }
}

#[inline]
pub fn fx_hash_one<T: Hash + ?Sized>(value: &T) -> u64 {
  let mut h = FxHasher::new();
  value.hash(&mut h);
  h.finish()
}
#[inline]
pub fn fx_hash_bytes(bytes: &[u8]) -> u64 {
  let mut h = FxHasher::new();
  h.write(bytes);
  h.write_word(bytes.len() as u64);
  h.finish_avalanching()
}
#[inline]
pub fn fx_hash_str(s: &str) -> u64 {
  fx_hash_bytes(s.as_bytes())
}
#[inline]
pub fn fx_hash_str_pair(a: &str, b: &str) -> u64 {
  let mut h = FxHasher::new();
  h.write(a.as_bytes());
  h.write_word(a.len() as u64);
  h.write(b.as_bytes());
  h.write_word(b.len() as u64);
  h.finish_avalanching()
}
#[inline]
pub fn fx_hash_ascii_lowercase(s: &str) -> u64 {
  s.bytes().fold(0u64, |h, b| fx_mix(h, u64::from(b.to_ascii_lowercase())))
}

#[cfg(feature = "std")]
pub type FxHashMap<K, V> = std::collections::HashMap<K, V, FxBuildHasher>;
#[cfg(feature = "std")]
pub type FxHashSet<K> = std::collections::HashSet<K, FxBuildHasher>;
