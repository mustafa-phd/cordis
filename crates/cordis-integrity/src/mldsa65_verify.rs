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
const F_MONT: i64 = to_centered_mont(8_347_681) as i64;
const F_ZETA1_MONT: i64 = mont_reduce(F_MONT * (-ZETA_TABLE_MONT[1] as i64)) as i64;
const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

const ZETA_TABLE_MONT: [i32; 256] = {
  let (mut result, mut x, mut i) = ([0i32; 256], 1i64, 0u32);
  while i < 256 {
    result[(i as u8).reverse_bits() as usize] = to_centered_mont(x as i32);
    x = (x * ZETA) % Q_I64;
    i += 1;
  }
  result
};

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

macro_rules! keccak_lc_row {
  ($src:ident, $dst:ident, $d:ident, $base:expr, ($i0:expr, $r0:expr, $d0:expr), ($i1:expr, $r1:expr, $d1:expr), ($i2:expr, $r2:expr, $d2:expr), ($i3:expr, $r3:expr, $d3:expr), ($i4:expr, $r4:expr, $d4:expr) => |$b0:ident, $b1:ident, $b2:ident, $b3:ident, $b4:ident| [$e0:expr, $e1:expr, $e2:expr, $e3:expr, $e4:expr]) => {{
    let ($b0, $b1, $b2, $b3, $b4) = (
      ($src[$i0] ^ $d[$d0]).rotate_left($r0),
      ($src[$i1] ^ $d[$d1]).rotate_left($r1),
      ($src[$i2] ^ $d[$d2]).rotate_left($r2),
      ($src[$i3] ^ $d[$d3]).rotate_left($r3),
      ($src[$i4] ^ $d[$d4]).rotate_left($r4),
    );
    ($dst[$base], $dst[$base + 1], $dst[$base + 2], $dst[$base + 3], $dst[$base + 4]) = ($e0, $e1, $e2, $e3, $e4);
  }};
}

#[inline(always)]
fn keccak_round_lc(src: &[u64; 25], dst: &mut [u64; 25], rc: u64) {
  let c = core::array::from_fn::<u64, 5, _>(|x| src[x] ^ src[x + 5] ^ src[x + 10] ^ src[x + 15] ^ src[x + 20]);
  let d = [c[4] ^ c[1].rotate_left(1), c[0] ^ c[2].rotate_left(1), c[1] ^ c[3].rotate_left(1), c[2] ^ c[4].rotate_left(1), c[3] ^ c[0].rotate_left(1)];
  keccak_lc_row!(src, dst, d, 0, (0, 0, 0), (6, 44, 1), (12, 43, 2), (18, 21, 3), (24, 14, 4) => |b0, b1, b2, b3, b4| [b0 ^ (b1 | b2) ^ rc, b1 ^ ((!b2) | b3), b2 ^ (b3 & b4), b3 ^ (b4 | b0), b4 ^ (b0 & b1)]);
  keccak_lc_row!(src, dst, d, 5, (3, 28, 3), (9, 20, 4), (10, 3, 0), (16, 45, 1), (22, 61, 2) => |b0, b1, b2, b3, b4| [b0 ^ (b1 | b2), b1 ^ (b2 & b3), b2 ^ (b3 | (!b4)), b3 ^ (b4 | b0), b4 ^ (b0 & b1)]);
  keccak_lc_row!(src, dst, d, 10, (1, 1, 1), (7, 6, 2), (13, 25, 3), (19, 8, 4), (20, 18, 0) => |b0, b1, b2, b3, b4| [b0 ^ (b1 | b2), b1 ^ (b2 & b3), b2 ^ ((!b3) & b4), b3 ^ (!(b4 | b0)), b4 ^ (b0 & b1)]);
  keccak_lc_row!(src, dst, d, 15, (4, 27, 4), (5, 36, 0), (11, 10, 1), (17, 15, 2), (23, 56, 3) => |b0, b1, b2, b3, b4| [b0 ^ (b1 & b2), b1 ^ (b2 | b3), b2 ^ ((!b3) | b4), !(b3 ^ (b4 & b0)), b4 ^ (b0 | b1)]);
  keccak_lc_row!(src, dst, d, 20, (2, 62, 2), (8, 55, 3), (14, 39, 4), (15, 41, 0), (21, 2, 1) => |b0, b1, b2, b3, b4| [b0 ^ ((!b1) & b2), b1 ^ (!(b2 | b3)), b2 ^ (b3 & b4), b3 ^ (b4 | b0), b4 ^ (b0 & b1)]);
}

#[inline(never)]
fn keccak_f1600(st: &mut [u64; 25]) {
  let toggle = |s: &mut [u64; 25]| [1, 2, 8, 12, 17, 20].into_iter().for_each(|i| s[i] = !s[i]);
  toggle(st);
  let mut tmp = [0u64; 25];
  for &(rc0, rc1) in &KECCAKF_RC_PAIRS {
    keccak_round_lc(st, &mut tmp, rc0);
    keccak_round_lc(&tmp, st, rc1);
  }
  toggle(st);
}

#[inline]
fn words_to_le_bytes<const B: usize>(words: &[u64], out: &mut [u8; B]) {
  for (dst, &w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
    *dst = w.to_le_bytes();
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
      for (slot, word) in self.st[..17].iter_mut().zip(block.as_chunks::<8>().0) {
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
  ntt_layer::<1, 2>(a, &mut m);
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
  inv_ntt_layer::<1, 2>(a, &mut m);
  inv_ntt_layer::<2, 4>(a, &mut m);
  inv_ntt_layer::<4, 8>(a, &mut m);
  inv_ntt_layer::<8, 16>(a, &mut m);
  inv_ntt_layer::<16, 32>(a, &mut m);
  inv_ntt_layer::<32, 64>(a, &mut m);
  inv_ntt_layer::<64, 128>(a, &mut m);
  let (lo, hi) = a.split_at_mut(128);
  for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
    let (xv, yv) = (*x, *y);
    *x = mont_reduce(F_MONT * i64::from(xv + yv));
    *y = mont_reduce(F_ZETA1_MONT * i64::from(xv - yv));
  }
}

fn expand_a_poly_mont(rho: &[u8; 32], s: u8, r: u8) -> [i32; 256] {
  let mut st = [0u64; 25];
  for (slot, word) in st[..4].iter_mut().zip(rho.as_chunks::<8>().0) {
    *slot = u64::from_le_bytes(*word);
  }
  st[4] = u64::from(s) | (u64::from(r) << 8) | (0x1Fu64 << 16);
  st[20] ^= 0x8000_0000_0000_0000;
  let (mut out, mut j, mut block) = ([0i32; 256], 0usize, [0u8; SHAKE128_RATE]);
  while j < 256 {
    keccak_f1600(&mut st);
    words_to_le_bytes(&st[..21], &mut block);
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
  let (mut signs, mut pos, mut c) = (xof.st[0], 8usize, [0i32; 256]);
  for i in (256 - TAU)..256 {
    let j = loop {
      if pos == SHAKE256_RATE {
        keccak_f1600(&mut xof.st);
        pos = 0;
      }
      let b = ((xof.st[pos >> 3] >> ((pos & 7) << 3)) & 0xFF) as usize;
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
  let (mut ends, mut prev) = ([0usize; K], 0usize);
  for (k, slot) in ends.iter_mut().enumerate() {
    let end = usize::from(*y.get(OMEGA + k)?);
    if end < prev || end > OMEGA || (prev + 1..end).any(|j| y[j - 1] >= y[j]) {
      return None;
    }
    *slot = end;
    prev = end;
  }
  y.get(prev..OMEGA)?.iter().all(|&b| b == 0).then_some(ends)
}

#[inline]
fn unpack_z_and_check_norm(z_bytes: &[u8]) -> Option<[[i32; 256]; L]> {
  const MAX_RANGE: u32 = (2 * GAMMA1 - 2 * BETA - 1) as u32;
  let (mut z, mut bad) = ([[0i32; 256]; L], 0u32);
  for (poly, chunk) in z.iter_mut().zip(z_bytes.as_chunks::<Z_POLY_BYTES>().0) {
    for (pair, &[b0, b1, b2, b3, b4]) in poly.as_chunks_mut::<2>().0.iter_mut().zip(chunk.as_chunks::<5>().0) {
      let t0 = i32::from(b0) | (i32::from(b1) << 8) | (i32::from(b2 & 0x0F) << 16);
      let t1 = i32::from(b2 >> 4) | (i32::from(b3) << 4) | (i32::from(b4) << 12);
      bad |= u32::from((t0.wrapping_sub(BETA + 1) as u32) >= MAX_RANGE) | u32::from((t1.wrapping_sub(BETA + 1) as u32) >= MAX_RANGE);
      *pair = [GAMMA1 - t0, GAMMA1 - t1];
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
    let a_hat_mont = core::array::from_fn(|r| core::array::from_fn(|s| expand_a_poly_mont(&rho, s as u8, r as u8)));

    let mut t1_d2_hat_mont = [[0i32; 256]; K];
    for (poly, chunk) in t1_d2_hat_mont.iter_mut().zip(pk[32..].as_chunks::<320>().0) {
      for (quad, &[b0, b1, b2, b3, b4]) in poly.as_chunks_mut::<4>().0.iter_mut().zip(chunk.as_chunks::<5>().0) {
        *quad =
          [i32::from(b0) | (i32::from(b1 & 0x03) << 8), i32::from(b1 >> 2) | (i32::from(b2 & 0x0F) << 6), i32::from(b2 >> 4) | (i32::from(b3 & 0x3F) << 4), i32::from(b3 >> 6) | (i32::from(b4) << 2)];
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
    let (Some(hint_ends), Some(mut z_hat)) = (validate_hints(hint_raw), unpack_z_and_check_norm(&sig[C_TILDE_LEN..C_TILDE_LEN + L * Z_POLY_BYTES])) else {
      return false;
    };
    z_hat.iter_mut().for_each(ntt_inplace);
    let c_tilde = &sig[..C_TILDE_LEN];
    let mut c_hat = sample_in_ball(c_tilde);
    ntt_inplace(&mut c_hat);

    let mut mu_xof = Shake256::from_tr_words(&self.tr_words);
    mu_xof.absorb(&[0u8, ctx.len() as u8]);
    mu_xof.absorb(ctx);
    mu_xof.absorb(msg);
    mu_xof.finalize_xof();

    let mut c_xof = Shake256::from_tr_words(&core::array::from_fn(|i| mu_xof.st[i]));
    let (mut w, mut w1, mut w1_tilde, mut hint_start) = ([0i32; 256], [0u8; 256], [0u8; W1_LEN], 0usize);
    for k in 0..K {
      let (a_row, t1_row) = (&self.a_hat_mont[k], &self.t1_d2_hat_mont[k]);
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
        let rp = w[n] + ((w[n] >> 31) & Q);
        w[n] = rp;
        w1[n] = (((((rp + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15) as u8;
      }
      let hint_end = hint_ends[k];
      for &h_idx in &hint_raw[hint_start..hint_end] {
        let idx = usize::from(h_idx);
        let r1 = i32::from(w1[idx]);
        let mut r0 = w[idx] - r1 * (2 * GAMMA2);
        if r0 > (Q - 1) / 2 {
          r0 -= Q;
        }
        w1[idx] = if r0 > 0 { ((r1 + 1) & 15) as u8 } else { ((r1 - 1) & 15) as u8 };
      }
      hint_start = hint_end;
      for (dst, &[lo, hi]) in w1_tilde[k * W1_POLY_BYTES..(k + 1) * W1_POLY_BYTES].iter_mut().zip(w1.as_chunks::<2>().0) {
        *dst = lo | (hi << 4);
      }
    }
    c_xof.absorb(&w1_tilde);
    c_xof.finalize_xof();
    c_xof.st[..6].iter().zip(c_tilde.as_chunks::<8>().0).all(|(&w, c)| w == u64::from_le_bytes(*c))
  }
}
