use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

const K: u64 = 0x517cc1b727220a95;

#[derive(Default, Clone, Copy)]
pub(crate) struct FxHasher {
  hash: u64,
}

impl FxHasher {
  #[inline]
  fn add_word(&mut self, i: u64) {
    self.hash = (self.hash.rotate_left(5) ^ i).wrapping_mul(K);
  }
}

impl Hasher for FxHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.hash
  }

  #[inline]
  fn write(&mut self, mut bytes: &[u8]) {
    while bytes.len() >= 8 {
      let (chunk, rest) = bytes.split_at(8);
      self.add_word(u64::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]));
      bytes = rest;
    }
    if bytes.len() >= 4 {
      let (chunk, rest) = bytes.split_at(4);
      self.add_word(u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64);
      bytes = rest;
    }
    if bytes.len() >= 2 {
      let (chunk, rest) = bytes.split_at(2);
      self.add_word(u16::from_ne_bytes([chunk[0], chunk[1]]) as u64);
      bytes = rest;
    }
    if let Some(&b) = bytes.first() {
      self.add_word(b as u64);
    }
  }

  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.add_word(i as u64);
  }
  #[inline]
  fn write_u16(&mut self, i: u16) {
    self.add_word(i as u64);
  }
  #[inline]
  fn write_u32(&mut self, i: u32) {
    self.add_word(i as u64);
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.add_word(i);
  }
  #[inline]
  fn write_u128(&mut self, i: u128) {
    self.add_word(i as u64);
    self.add_word((i >> 64) as u64);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.add_word(i as u64);
  }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
  type Hasher = FxHasher;
  #[inline]
  fn build_hasher(&self) -> Self::Hasher {
    FxHasher::default()
  }
}

pub(crate) type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
pub(crate) type FxHashSet<K> = HashSet<K, FxBuildHasher>;
