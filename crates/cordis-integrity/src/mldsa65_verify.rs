//! Pure-safe-Rust FIPS 204 Algorithm 3 / Algorithm 8 (`ML-DSA-65.Verify`) verifier with
//! per-public-key precomputed `ExpandA(ρ)`, `NTT(t1 · 2^d)`, and `tr = SHAKE256(pk, 64)`.

use crate::pqc::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};

const Q: i32 = 8_380_417;
const Q_I64: i64 = Q as i64;
const QINV: i32 = 58_728_449;
const ZETA: i64 = 1753;
const D: u32 = 13;
const K: usize = 6;
const L: usize = 5;
const TAU: usize = 49;
const C_TILDE_LEN: usize = 48;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const BETA: i32 = (TAU as i32) * 4;
const OMEGA: usize = 55;
const Z_POLY_BYTES: usize = 640;
const W1_POLY_BYTES: usize = 128;
const W1_LEN: usize = K * W1_POLY_BYTES;
const F_MONT: i64 = ((8_347_681_i128 << 32) % (Q as i128)) as i64;
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

const fn gen_zeta_table_mont() -> [i32; 256] {
  let mut result = [0i32; 256];
  let mut x = 1i64;
  let mut i = 0u32;
  while i < 256 {
    result[(i as u8).reverse_bits() as usize] = ((x << 32) % Q_I64) as i32;
    x = (x * ZETA) % Q_I64;
    i += 1;
  }
  result
}

const ZETA_TABLE_MONT: [i32; 256] = gen_zeta_table_mont();

const KECCAKF_RC_PAIRS: [(u64, u64); 12] = [
  (0x0000_0000_0000_0001, 0x0000_0000_0000_8082),
  (0x8000_0000_0000_808A, 0x8000_0000_8000_8000),
  (0x0000_0000_0000_808B, 0x0000_0000_8000_0001),
  (0x8000_0000_8000_8081, 0x8000_0000_0000_8009),
  (0x0000_0000_0000_008A, 0x0000_0000_0000_0088),
  (0x0000_0000_8000_8009, 0x0000_0000_8000_000A),
  (0x0000_0000_8000_808B, 0x8000_0000_0000_008B),
  (0x8000_0000_0000_8089, 0x8000_0000_0000_8003),
  (0x8000_0000_0000_8002, 0x8000_0000_0000_0080),
  (0x0000_0000_0000_800A, 0x8000_0000_8000_000A),
  (0x8000_0000_8000_8081, 0x8000_0000_0000_8080),
  (0x0000_0000_8000_0001, 0x8000_0000_8000_8008),
];

#[inline(always)]
fn keccak_round(src: &[u64; 25], dst: &mut [u64; 25], rc: u64) {
  let c0 = src[0] ^ src[5] ^ src[10] ^ src[15] ^ src[20];
  let c1 = src[1] ^ src[6] ^ src[11] ^ src[16] ^ src[21];
  let c2 = src[2] ^ src[7] ^ src[12] ^ src[17] ^ src[22];
  let c3 = src[3] ^ src[8] ^ src[13] ^ src[18] ^ src[23];
  let c4 = src[4] ^ src[9] ^ src[14] ^ src[19] ^ src[24];

  let d0 = c4 ^ c1.rotate_left(1);
  let d1 = c0 ^ c2.rotate_left(1);
  let d2 = c1 ^ c3.rotate_left(1);
  let d3 = c2 ^ c4.rotate_left(1);
  let d4 = c3 ^ c0.rotate_left(1);

  // Row 0
  let b0 = src[0] ^ d0;
  let b1 = (src[6] ^ d1).rotate_left(44);
  let b2 = (src[12] ^ d2).rotate_left(43);
  let b3 = (src[18] ^ d3).rotate_left(21);
  let b4 = (src[24] ^ d4).rotate_left(14);
  dst[0] = b0 ^ ((!b1) & b2) ^ rc;
  dst[1] = b1 ^ ((!b2) & b3);
  dst[2] = b2 ^ ((!b3) & b4);
  dst[3] = b3 ^ ((!b4) & b0);
  dst[4] = b4 ^ ((!b0) & b1);

  // Row 1
  let b0 = (src[3] ^ d3).rotate_left(28);
  let b1 = (src[9] ^ d4).rotate_left(20);
  let b2 = (src[10] ^ d0).rotate_left(3);
  let b3 = (src[16] ^ d1).rotate_left(45);
  let b4 = (src[22] ^ d2).rotate_left(61);
  dst[5] = b0 ^ ((!b1) & b2);
  dst[6] = b1 ^ ((!b2) & b3);
  dst[7] = b2 ^ ((!b3) & b4);
  dst[8] = b3 ^ ((!b4) & b0);
  dst[9] = b4 ^ ((!b0) & b1);

  // Row 2
  let b0 = (src[1] ^ d1).rotate_left(1);
  let b1 = (src[7] ^ d2).rotate_left(6);
  let b2 = (src[13] ^ d3).rotate_left(25);
  let b3 = (src[19] ^ d4).rotate_left(8);
  let b4 = (src[20] ^ d0).rotate_left(18);
  dst[10] = b0 ^ ((!b1) & b2);
  dst[11] = b1 ^ ((!b2) & b3);
  dst[12] = b2 ^ ((!b3) & b4);
  dst[13] = b3 ^ ((!b4) & b0);
  dst[14] = b4 ^ ((!b0) & b1);

  // Row 3
  let b0 = (src[4] ^ d4).rotate_left(27);
  let b1 = (src[5] ^ d0).rotate_left(36);
  let b2 = (src[11] ^ d1).rotate_left(10);
  let b3 = (src[17] ^ d2).rotate_left(15);
  let b4 = (src[23] ^ d3).rotate_left(56);
  dst[15] = b0 ^ ((!b1) & b2);
  dst[16] = b1 ^ ((!b2) & b3);
  dst[17] = b2 ^ ((!b3) & b4);
  dst[18] = b3 ^ ((!b4) & b0);
  dst[19] = b4 ^ ((!b0) & b1);

  // Row 4
  let b0 = (src[2] ^ d2).rotate_left(62);
  let b1 = (src[8] ^ d3).rotate_left(55);
  let b2 = (src[14] ^ d4).rotate_left(39);
  let b3 = (src[15] ^ d0).rotate_left(41);
  let b4 = (src[21] ^ d1).rotate_left(2);
  dst[20] = b0 ^ ((!b1) & b2);
  dst[21] = b1 ^ ((!b2) & b3);
  dst[22] = b2 ^ ((!b3) & b4);
  dst[23] = b3 ^ ((!b4) & b0);
  dst[24] = b4 ^ ((!b0) & b1);
}

#[inline(never)]
fn keccak_f1600(st: &mut [u64; 25]) {
  let mut tmp = [0u64; 25];
  for &(rc0, rc1) in &KECCAKF_RC_PAIRS {
    keccak_round(st, &mut tmp, rc0);
    keccak_round(&tmp, st, rc1);
  }
}

struct Shake256 {
  st: [u64; 25],
  pos: usize,
}

impl Shake256 {
  #[inline]
  fn new() -> Self {
    Self { st: [0u64; 25], pos: 0 }
  }

  #[inline]
  fn from_tr_words(tr: &[u64; 8]) -> Self {
    let mut st = [0u64; 25];
    st[..8].copy_from_slice(tr);
    Self { st, pos: 64 }
  }

  #[inline]
  fn absorb(&mut self, mut data: &[u8]) {
    if self.pos > 0 {
      let need = SHAKE256_RATE - self.pos;
      if data.len() < need {
        xor_partial(&mut self.st, self.pos, data);
        self.pos += data.len();
        return;
      }
      let (head, tail) = data.split_at(need);
      xor_partial(&mut self.st, self.pos, head);
      keccak_f1600(&mut self.st);
      self.pos = 0;
      data = tail;
    }
    let (blocks, rem) = data.as_chunks::<SHAKE256_RATE>();
    for block in blocks {
      let (words, _) = block.as_chunks::<8>();
      for (slot, word) in self.st[..17].iter_mut().zip(words) {
        *slot ^= u64::from_le_bytes(*word);
      }
      keccak_f1600(&mut self.st);
    }
    if !rem.is_empty() {
      xor_partial(&mut self.st, 0, rem);
      self.pos = rem.len();
    }
  }

  #[inline]
  fn finalize_xof(&mut self) {
    self.st[self.pos >> 3] ^= 0x1Fu64 << ((self.pos & 7) << 3);
    self.st[16] ^= 0x8000_0000_0000_0000;
    keccak_f1600(&mut self.st);
    self.pos = 0;
  }

  #[inline]
  fn squeeze_into_64(&mut self) -> [u8; 64] {
    self.finalize_xof();
    let mut out = [0u8; 64];
    for (dst, &w) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.st[..8]) {
      *dst = w.to_le_bytes();
    }
    out
  }

  #[inline]
  fn squeeze_into_48(&mut self) -> [u8; 48] {
    self.finalize_xof();
    let mut out = [0u8; 48];
    for (dst, &w) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.st[..6]) {
      *dst = w.to_le_bytes();
    }
    out
  }
}

#[inline]
fn xor_partial(st: &mut [u64; 25], mut pos: usize, mut data: &[u8]) {
  let mis = pos & 7;
  if mis != 0 {
    let take = (8 - mis).min(data.len());
    let mut tmp = [0u8; 8];
    tmp[mis..mis + take].copy_from_slice(&data[..take]);
    st[pos >> 3] ^= u64::from_le_bytes(tmp);
    pos += take;
    data = &data[take..];
  }
  let (words, rem) = data.as_chunks::<8>();
  let mut widx = pos >> 3;
  for word in words {
    st[widx] ^= u64::from_le_bytes(*word);
    widx += 1;
  }
  if !rem.is_empty() {
    let mut tmp = [0u8; 8];
    tmp[..rem.len()].copy_from_slice(rem);
    st[widx] ^= u64::from_le_bytes(tmp);
  }
}

#[inline(always)]
const fn mont_reduce(a: i64) -> i32 {
  let t = (a as i32).wrapping_mul(QINV);
  ((a - (t as i64).wrapping_mul(Q_I64)) >> 32) as i32
}

#[inline]
const fn to_centered_mont(x: i32) -> i32 {
  let mut m = (((x as i128) << 32).rem_euclid(Q as i128)) as i32;
  if m > Q / 2 {
    m -= Q;
  }
  m
}

#[inline(always)]
fn ntt_layer<const LEN: usize, const DOUBLE: usize>(a: &mut [i32; 256], m: &mut usize) {
  for chunk in a.as_chunks_mut::<DOUBLE>().0 {
    *m += 1;
    let zeta = i64::from(ZETA_TABLE_MONT[*m]);
    let (lo, hi) = chunk.split_at_mut(LEN);
    for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
      let t = mont_reduce(zeta * i64::from(*y));
      *y = *x - t;
      *x += t;
    }
  }
}

fn ntt_inplace(a: &mut [i32; 256]) {
  let mut m = 0usize;
  ntt_layer::<128, 256>(a, &mut m);
  ntt_layer::<64, 128>(a, &mut m);
  ntt_layer::<32, 64>(a, &mut m);
  ntt_layer::<16, 32>(a, &mut m);
  ntt_layer::<8, 16>(a, &mut m);
  ntt_layer::<4, 8>(a, &mut m);
  ntt_layer::<2, 4>(a, &mut m);
  for pair in a.as_chunks_mut::<2>().0 {
    m += 1;
    let zeta = i64::from(ZETA_TABLE_MONT[m]);
    let t = mont_reduce(zeta * i64::from(pair[1]));
    pair[1] = pair[0] - t;
    pair[0] += t;
  }
}

#[inline(always)]
fn inv_ntt_layer<const LEN: usize, const DOUBLE: usize>(a: &mut [i32; 256], m: &mut usize) {
  for chunk in a.as_chunks_mut::<DOUBLE>().0 {
    *m -= 1;
    let zeta = i64::from(-ZETA_TABLE_MONT[*m]);
    let (lo, hi) = chunk.split_at_mut(LEN);
    for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
      let t = *x;
      *x = t + *y;
      *y = mont_reduce(zeta * i64::from(t - *y));
    }
  }
}

fn inv_ntt_inplace(a: &mut [i32; 256]) {
  let mut m = 256usize;
  for pair in a.as_chunks_mut::<2>().0 {
    m -= 1;
    let zeta = i64::from(-ZETA_TABLE_MONT[m]);
    let t = pair[0];
    pair[0] = t + pair[1];
    pair[1] = mont_reduce(zeta * i64::from(t - pair[1]));
  }
  inv_ntt_layer::<2, 4>(a, &mut m);
  inv_ntt_layer::<4, 8>(a, &mut m);
  inv_ntt_layer::<8, 16>(a, &mut m);
  inv_ntt_layer::<16, 32>(a, &mut m);
  inv_ntt_layer::<32, 64>(a, &mut m);
  inv_ntt_layer::<64, 128>(a, &mut m);
  inv_ntt_layer::<128, 256>(a, &mut m);
  for coeff in a.iter_mut() {
    *coeff = mont_reduce(F_MONT * i64::from(*coeff));
  }
}

fn expand_a_poly_mont(rho: &[u8; 32], s: u8, r: u8) -> [i32; 256] {
  let mut st = [0u64; 25];
  for (slot, word) in st[..4].iter_mut().zip(rho.as_chunks::<8>().0) {
    *slot = u64::from_le_bytes(*word);
  }
  st[4] = u64::from(s) | (u64::from(r) << 8) | (0x1Fu64 << 16);
  st[20] ^= 0x8000_0000_0000_0000;

  let mut out = [0i32; 256];
  let mut j = 0usize;
  let mut block = [0u8; SHAKE128_RATE];
  while j < 256 {
    keccak_f1600(&mut st);
    for (dst, &w) in block.as_chunks_mut::<8>().0.iter_mut().zip(&st[..21]) {
      *dst = w.to_le_bytes();
    }
    for &[b0, b1, b2] in block.as_chunks::<3>().0 {
      let z = (i32::from(b2 & 0x7F) << 16) | (i32::from(b1) << 8) | i32::from(b0);
      if z < Q {
        out[j] = to_centered_mont(z);
        j += 1;
        if j == 256 {
          break;
        }
      }
    }
  }
  out
}

fn sample_in_ball(c_tilde: &[u8]) -> [i32; 256] {
  let mut xof = Shake256::new();
  xof.absorb(c_tilde);
  xof.finalize_xof();

  let mut block = [0u8; SHAKE256_RATE];
  for (dst, &w) in block.as_chunks_mut::<8>().0.iter_mut().zip(&xof.st[..17]) {
    *dst = w.to_le_bytes();
  }
  let mut signs = xof.st[0];
  let mut pos = 8usize;
  let mut c = [0i32; 256];
  for i in (256 - TAU)..256 {
    let j = loop {
      if pos == SHAKE256_RATE {
        keccak_f1600(&mut xof.st);
        for (dst, &w) in block.as_chunks_mut::<8>().0.iter_mut().zip(&xof.st[..17]) {
          *dst = w.to_le_bytes();
        }
        pos = 0;
      }
      let b = usize::from(block[pos]);
      pos += 1;
      if b <= i {
        break b;
      }
    };
    c[i] = c[j];
    c[j] = 1 - 2 * ((signs & 1) as i32);
    signs >>= 1;
  }
  c
}

#[inline]
fn validate_hints(y: &[u8]) -> Option<[usize; K]> {
  let mut ends = [0usize; K];
  let mut prev = 0usize;
  for (k, slot) in ends.iter_mut().enumerate() {
    let end = usize::from(*y.get(OMEGA + k)?);
    if end < prev || end > OMEGA {
      return None;
    }
    let mut j = prev + 1;
    while j < end {
      if y[j - 1] >= y[j] {
        return None;
      }
      j += 1;
    }
    *slot = end;
    prev = end;
  }
  for &b in y.get(prev..OMEGA)? {
    if b != 0 {
      return None;
    }
  }
  Some(ends)
}

#[inline]
fn unpack_z_and_check_norm(z_bytes: &[u8]) -> Option<[[i32; 256]; L]> {
  const MAX_RANGE: u32 = (2 * GAMMA1 - 2 * BETA - 1) as u32;
  let mut z = [[0i32; 256]; L];
  let mut bad = 0u32;
  for (poly, chunk) in z.iter_mut().zip(z_bytes.as_chunks::<Z_POLY_BYTES>().0) {
    let mut idx = 0usize;
    for &[b0, b1, b2, b3, b4] in chunk.as_chunks::<5>().0 {
      let t0 = i32::from(b0) | (i32::from(b1) << 8) | (i32::from(b2 & 0x0F) << 16);
      let t1 = i32::from(b2 >> 4) | (i32::from(b3) << 4) | (i32::from(b4) << 12);
      bad |= u32::from((t0.wrapping_sub(BETA + 1) as u32) >= MAX_RANGE);
      bad |= u32::from((t1.wrapping_sub(BETA + 1) as u32) >= MAX_RANGE);
      poly[idx] = GAMMA1 - t0;
      poly[idx + 1] = GAMMA1 - t1;
      idx += 2;
    }
  }
  (bad == 0).then_some(z)
}

pub(crate) struct ExpandedVerifyKey {
  tr_words: [u64; 8],
  a_hat_mont: [[[i32; 256]; L]; K],
  t1_d2_hat_mont: [[i32; 256]; K],
}

impl ExpandedVerifyKey {
  pub(crate) fn from_pk_bytes(pk: &[u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Self {
    let mut tr_xof = Shake256::new();
    tr_xof.absorb(pk);
    tr_xof.finalize_xof();
    let mut tr_words = [0u64; 8];
    tr_words.copy_from_slice(&tr_xof.st[..8]);

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let mut a_hat_mont = [[[0i32; 256]; L]; K];
    for (r, row) in a_hat_mont.iter_mut().enumerate() {
      for (s, poly) in row.iter_mut().enumerate() {
        *poly = expand_a_poly_mont(&rho, s as u8, r as u8);
      }
    }

    let mut t1_d2_hat_mont = [[0i32; 256]; K];
    for (poly, chunk) in t1_d2_hat_mont.iter_mut().zip(pk[32..].as_chunks::<320>().0) {
      let mut idx = 0usize;
      for &[b0, b1, b2, b3, b4] in chunk.as_chunks::<5>().0 {
        poly[idx] = i32::from(b0) | (i32::from(b1 & 0x03) << 8);
        poly[idx + 1] = i32::from(b1 >> 2) | (i32::from(b2 & 0x0F) << 6);
        poly[idx + 2] = i32::from(b2 >> 4) | (i32::from(b3 & 0x3F) << 4);
        poly[idx + 3] = i32::from(b3 >> 6) | (i32::from(b4) << 2);
        idx += 4;
      }
      ntt_inplace(poly);
      for coeff in poly.iter_mut() {
        let mut m = (((i128::from(*coeff)) << (D + 32)).rem_euclid(Q as i128)) as i32;
        if m > Q / 2 {
          m -= Q;
        }
        *coeff = m;
      }
    }

    Self { tr_words, a_hat_mont, t1_d2_hat_mont }
  }

  pub(crate) fn verify(&self, msg: &[u8], sig: &[u8; ML_DSA_65_SIGNATURE_LEN], ctx: &[u8]) -> bool {
    if ctx.len() > 255 {
      return false;
    }

    let hint_raw = &sig[C_TILDE_LEN + L * Z_POLY_BYTES..];
    let Some(hint_ends) = validate_hints(hint_raw) else {
      return false;
    };

    let Some(mut z_hat) = unpack_z_and_check_norm(&sig[C_TILDE_LEN..C_TILDE_LEN + L * Z_POLY_BYTES]) else {
      return false;
    };
    for poly in &mut z_hat {
      ntt_inplace(poly);
    }

    let c_tilde = &sig[..C_TILDE_LEN];
    let mut c_hat = sample_in_ball(c_tilde);
    ntt_inplace(&mut c_hat);

    let mut mu_xof = Shake256::from_tr_words(&self.tr_words);
    mu_xof.absorb(&[0u8, ctx.len() as u8]);
    mu_xof.absorb(ctx);
    mu_xof.absorb(msg);
    let mu = mu_xof.squeeze_into_64();

    let mut w = [0i32; 256];
    let mut w1 = [0u8; 256];
    let mut w1_tilde = [0u8; W1_LEN];
    let mut hint_start = 0usize;

    for k in 0..K {
      let a_row = &self.a_hat_mont[k];
      let t1_row = &self.t1_d2_hat_mont[k];
      for n in 0..256 {
        let acc = i64::from(a_row[0][n]) * i64::from(z_hat[0][n])
          + i64::from(a_row[1][n]) * i64::from(z_hat[1][n])
          + i64::from(a_row[2][n]) * i64::from(z_hat[2][n])
          + i64::from(a_row[3][n]) * i64::from(z_hat[3][n])
          + i64::from(a_row[4][n]) * i64::from(z_hat[4][n])
          - i64::from(t1_row[n]) * i64::from(c_hat[n]);
        w[n] = mont_reduce(acc);
      }

      inv_ntt_inplace(&mut w);

      for n in 0..256 {
        let r = w[n];
        let rp = r + ((r >> 31) & Q);
        w[n] = rp;
        let r1 = ((((rp + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15;
        w1[n] = r1 as u8;
      }

      let hint_end = hint_ends[k];
      for &h_idx in &hint_raw[hint_start..hint_end] {
        let idx = usize::from(h_idx);
        let rp = w[idx];
        let r1 = i32::from(w1[idx]);
        let mut r0 = rp - r1 * (2 * GAMMA2);
        if r0 > (Q - 1) / 2 {
          r0 -= Q;
        }
        w1[idx] = if r0 > 0 { ((r1 + 1) & 15) as u8 } else { ((r1 - 1) & 15) as u8 };
      }
      hint_start = hint_end;

      let out = &mut w1_tilde[k * W1_POLY_BYTES..(k + 1) * W1_POLY_BYTES];
      for (dst, &[lo, hi]) in out.iter_mut().zip(w1.as_chunks::<2>().0) {
        *dst = lo | (hi << 4);
      }
    }

    let mut c_xof = Shake256::new();
    c_xof.absorb(&mu);
    c_xof.absorb(&w1_tilde);
    c_xof.squeeze_into_48() == c_tilde
  }
}
