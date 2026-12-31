/// Deterministic zero-dependency SplitMix64 PRNG for seeded differential tests.
#[derive(Debug, Clone)]
pub(crate) struct SplitMix64 {
  state: u64,
}

#[allow(dead_code)]
impl SplitMix64 {
  pub(crate) const fn new(seed: u64) -> Self {
    Self { state: seed }
  }

  pub(crate) fn next_u64(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  pub(crate) fn next_usize(&mut self, bound: usize) -> usize {
    assert!(bound > 0, "SplitMix64::next_usize requires bound > 0");
    (self.next_u64() as usize) % bound
  }

  pub(crate) fn next_bool(&mut self) -> bool {
    (self.next_u64() & 1) == 1
  }

  pub(crate) fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
    assert!(!items.is_empty(), "SplitMix64::choose requires non-empty slice");
    &items[self.next_usize(items.len())]
  }

  pub(crate) fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
    let len = self.next_usize(max_len + 1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
      out.push((self.next_u64() & 0xff) as u8);
    }
    out
  }
}
