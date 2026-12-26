//! `#![no_std]`-compatible non-cryptographic FxHash implementation and one-shot hash helpers.
//!
//! Intended for fast internal hash tables and dispatch indices where cryptographic
//! collision resistance is not required.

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
  /// Creates a new [`FxHasher`] initialized with seed `0`.
  #[inline]
  pub const fn new() -> Self {
    Self { hash: 0 }
  }

  /// Creates a new [`FxHasher`] initialized with an explicit `seed`.
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self { hash: seed }
  }

  /// Mixes a single 64-bit word directly into the hasher state.
  #[inline]
  pub fn write_word(&mut self, word: u64) {
    self.hash = fx_mix(self.hash, word);
  }

  /// Returns the current hash with high-bit entropy folded into the lower 32 bits,
  /// improving slot distribution for power-of-two open-addressing tables.
  #[inline]
  pub const fn finish_avalanching(&self) -> u64 {
    self.hash ^ (self.hash >> 32)
  }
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

  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.write_word(u64::from(i));
  }

  #[inline]
  fn write_u16(&mut self, i: u16) {
    self.write_word(u64::from(i));
  }

  #[inline]
  fn write_u32(&mut self, i: u32) {
    self.write_word(u64::from(i));
  }

  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.write_word(i);
  }

  #[inline]
  fn write_u128(&mut self, i: u128) {
    self.write_word(i as u64);
    self.write_word((i >> 64) as u64);
  }

  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_word(i as u64);
  }

  #[inline]
  fn write_i8(&mut self, i: i8) {
    self.write_word(u64::from(i as u8));
  }

  #[inline]
  fn write_i16(&mut self, i: i16) {
    self.write_word(u64::from(i as u16));
  }

  #[inline]
  fn write_i32(&mut self, i: i32) {
    self.write_word(u64::from(i as u32));
  }

  #[inline]
  fn write_i64(&mut self, i: i64) {
    self.write_word(i as u64);
  }

  #[inline]
  fn write_i128(&mut self, i: i128) {
    self.write_u128(i as u128);
  }

  #[inline]
  fn write_isize(&mut self, i: isize) {
    self.write_word(i as u64);
  }

  #[inline]
  fn finish(&self) -> u64 {
    self.hash
  }
}

/// Returns a process-randomized FxHash seed initialized once per process.
///
/// Under `std`, derives entropy from [`std::collections::hash_map::RandomState`] via `OnceLock`.
/// Under `#![no_std]`, falls back to mixing a stack address with a fixed non-zero constant.
#[inline]
pub fn fx_process_seed() -> u64 {
  #[cfg(feature = "std")]
  {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
      let seed = std::collections::hash_map::RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64);
      if seed == 0 { FX_K } else { seed }
    })
  }
  #[cfg(not(feature = "std"))]
  {
    let anchor = 0u64;
    let addr = (&anchor as *const u64) as usize as u64;
    let seed = fx_mix(0x9e37_79b9_7f4a_7c15_u64, addr);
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
  /// Creates an [`FxBuildHasher`] initialized with the process-randomized seed.
  #[inline]
  pub fn new() -> Self {
    Self { seed: fx_process_seed() }
  }

  /// Creates a deterministic [`FxBuildHasher`] initialized with an explicit `seed`.
  #[inline]
  pub const fn with_seed(seed: u64) -> Self {
    Self { seed }
  }

  /// Returns the seed used by this hasher builder.
  #[inline]
  pub const fn seed(&self) -> u64 {
    self.seed
  }

  /// Creates an [`FxBuildHasher`] freshly seeded from `std`'s [`RandomState`](std::collections::hash_map::RandomState).
  #[cfg(feature = "std")]
  #[inline]
  pub fn randomized() -> Self {
    let seed = std::collections::hash_map::RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64);
    Self { seed: if seed == 0 { FX_K } else { seed } }
  }
}

impl BuildHasher for FxBuildHasher {
  type Hasher = FxHasher;

  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FxHasher::with_seed(self.seed)
  }
}

/// Computes a one-shot FxHash for any [`Hash`] value using [`FxHasher::new`].
#[inline]
pub fn fx_hash_one<T: Hash + ?Sized>(value: &T) -> u64 {
  let mut hasher = FxHasher::new();
  value.hash(&mut hasher);
  hasher.finish()
}

/// Computes a length-delimited, avalanched FxHash over a byte slice.
#[inline]
pub fn fx_hash_bytes(bytes: &[u8]) -> u64 {
  let mut hasher = FxHasher::new();
  hasher.write(bytes);
  hasher.write_word(bytes.len() as u64);
  hasher.finish_avalanching()
}

/// Computes a length-delimited, avalanched FxHash over a string slice.
#[inline]
pub fn fx_hash_str(s: &str) -> u64 {
  fx_hash_bytes(s.as_bytes())
}

/// Computes a boundary-safe, avalanched FxHash over a pair of string slices `(a, b)`.
#[inline]
pub fn fx_hash_str_pair(a: &str, b: &str) -> u64 {
  let mut hasher = FxHasher::new();
  hasher.write(a.as_bytes());
  hasher.write_word(a.len() as u64);
  hasher.write(b.as_bytes());
  hasher.write_word(b.len() as u64);
  hasher.finish_avalanching()
}

/// Computes an ASCII case-insensitive FxHash over a string slice.
#[inline]
pub fn fx_hash_ascii_lowercase(s: &str) -> u64 {
  let mut h = 0u64;
  for &b in s.as_bytes() {
    h = fx_mix(h, u64::from(b.to_ascii_lowercase()));
  }
  h
}

/// Convenience `HashMap` alias using [`FxBuildHasher`].
#[cfg(feature = "std")]
pub type FxHashMap<K, V> = std::collections::HashMap<K, V, FxBuildHasher>;

/// Convenience `HashSet` alias using [`FxBuildHasher`].
#[cfg(feature = "std")]
pub type FxHashSet<K> = std::collections::HashSet<K, FxBuildHasher>;
