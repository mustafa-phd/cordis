use std::io::{self, Read, Write};

const CHUNK_SIZE: usize = 64 * 1024;
const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_DIST: usize = 32_768;
const MAX_MATCH: usize = 258;
const MAX_CHAIN: usize = 16;

const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

const CRC32_TABLE: [u32; 256] = {
  let mut table = [0u32; 256];
  let mut i = 0;
  while i < 256 {
    let mut c = i as u32;
    let mut k = 0;
    while k < 8 {
      c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
      k += 1;
    }
    table[i] = c;
    i += 1;
  }
  table
};

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
  crc = !crc;
  for &b in data {
    crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
  }
  !crc
}

#[inline]
fn reverse_bits(v: u32, n: u8) -> u32 {
  v.reverse_bits() >> (32 - u32::from(n))
}

struct BitWriter<'a, W: Write> {
  out: &'a mut W,
  buf: Vec<u8>,
  bits: u64,
  nbits: u8,
  written: u64,
}

impl<'a, W: Write> BitWriter<'a, W> {
  fn new(out: &'a mut W) -> Self {
    Self { out, buf: Vec::with_capacity(8192), bits: 0, nbits: 0, written: 0 }
  }
  fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
    self.flush_buf()?;
    self.out.write_all(bytes)?;
    self.written = self.written.saturating_add(bytes.len() as u64);
    Ok(())
  }
  #[inline]
  fn write_bits(&mut self, val: u32, count: u8) -> io::Result<()> {
    self.bits |= u64::from(val) << self.nbits;
    self.nbits += count;
    while self.nbits >= 8 {
      self.buf.push(self.bits as u8);
      self.bits >>= 8;
      self.nbits -= 8;
    }
    if self.buf.len() >= 8192 {
      self.flush_buf()?;
    }
    Ok(())
  }
  #[inline]
  fn write_fixed_litlen(&mut self, sym: u16) -> io::Result<()> {
    let (code, len) = match sym {
      0..=143 => (0x30 + u32::from(sym), 8),
      144..=255 => (0x190 + u32::from(sym - 144), 9),
      256..=279 => (u32::from(sym - 256), 7),
      _ => (0xc0 + u32::from(sym - 280), 8),
    };
    self.write_bits(reverse_bits(code, len), len)
  }
  #[inline]
  fn write_match(&mut self, len: usize, dist: usize) -> io::Result<()> {
    let (li, l_extra) = if len == MAX_MATCH {
      (28usize, 0u16)
    } else {
      let mut idx = 27;
      while usize::from(LEN_BASE[idx]) > len {
        idx -= 1;
      }
      (idx, (len as u16) - LEN_BASE[idx])
    };
    self.write_fixed_litlen(257 + li as u16)?;
    if LEN_EXTRA[li] > 0 {
      self.write_bits(u32::from(l_extra), LEN_EXTRA[li])?;
    }
    let mut di = 29;
    while usize::from(DIST_BASE[di]) > dist {
      di -= 1;
    }
    self.write_bits(reverse_bits(di as u32, 5), 5)?;
    if DIST_EXTRA[di] > 0 {
      self.write_bits(u32::from((dist as u16) - DIST_BASE[di]), DIST_EXTRA[di])?;
    }
    Ok(())
  }
  fn finish_bits(&mut self) -> io::Result<()> {
    if self.nbits > 0 {
      self.buf.push(self.bits as u8);
      self.bits = 0;
      self.nbits = 0;
    }
    self.flush_buf()
  }
  fn flush_buf(&mut self) -> io::Result<()> {
    if !self.buf.is_empty() {
      self.out.write_all(&self.buf)?;
      self.written = self.written.saturating_add(self.buf.len() as u64);
      self.buf.clear();
    }
    Ok(())
  }
}

#[inline]
fn hash3(b: &[u8], i: usize) -> usize {
  let v = (u32::from(b[i]) << 16) | (u32::from(b[i + 1]) << 8) | u32::from(b[i + 2]);
  ((v.wrapping_mul(0x1e35_a7bd)) >> (32 - HASH_BITS)) as usize & HASH_MASK
}

fn deflate_block<W: Write>(bw: &mut BitWriter<'_, W>, data: &[u8], is_final: bool, head: &mut [u32], prev: &mut [u32]) -> io::Result<()> {
  bw.write_bits(if is_final { 0b011 } else { 0b010 }, 3)?;
  head.fill(u32::MAX);
  let len = data.len();
  let mut i = 0;
  while i < len {
    let mut best_len = 0usize;
    let mut best_dist = 0usize;
    if i + 3 <= len {
      let h = hash3(data, i);
      let mut cur = head[h];
      prev[i] = cur;
      head[h] = i as u32;
      let max_len = (len - i).min(MAX_MATCH);
      let mut steps = 0;
      while cur != u32::MAX && steps < MAX_CHAIN {
        let p = cur as usize;
        let dist = i - p;
        if dist > MAX_DIST {
          break;
        }
        if data[p + best_len] == data[i + best_len] && data[p] == data[i] && data[p + 1] == data[i + 1] && data[p + 2] == data[i + 2] {
          let mut m = 3;
          while m < max_len && data[p + m] == data[i + m] {
            m += 1;
          }
          if m > best_len {
            best_len = m;
            best_dist = dist;
            if best_len == max_len {
              break;
            }
          }
        }
        cur = prev[p];
        steps += 1;
      }
    }
    if best_len >= 3 {
      bw.write_match(best_len, best_dist)?;
      for k in 1..best_len {
        let pos = i + k;
        if pos + 3 <= len {
          let h = hash3(data, pos);
          prev[pos] = head[h];
          head[h] = pos as u32;
        }
      }
      i += best_len;
    } else {
      bw.write_fixed_litlen(u16::from(data[i]))?;
      i += 1;
    }
  }
  bw.write_fixed_litlen(256)
}

/// Streams `src` into `dst` as a valid RFC 1952 gzip member using bounded O(1) memory,
/// returning the total compressed byte count written to `dst`.
pub(super) fn compress_to_gzip<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<u64> {
  const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];
  let mut bw = BitWriter::new(dst);
  bw.write_raw(&GZIP_HEADER)?;
  let mut buf = vec![0u8; CHUNK_SIZE];
  let mut head = vec![u32::MAX; HASH_SIZE];
  let mut prev = vec![u32::MAX; CHUNK_SIZE];
  let mut crc = 0u32;
  let mut total_in = 0u32;
  let mut pending_len = read_full(src, &mut buf)?;
  loop {
    let chunk = &buf[..pending_len];
    crc = crc32_update(crc, chunk);
    total_in = total_in.wrapping_add(pending_len as u32);
    if pending_len < CHUNK_SIZE {
      deflate_block(&mut bw, chunk, true, &mut head, &mut prev)?;
      break;
    }
    let mut next_buf = vec![0u8; CHUNK_SIZE];
    let next_len = read_full(src, &mut next_buf)?;
    let is_final = next_len == 0;
    deflate_block(&mut bw, chunk, is_final, &mut head, &mut prev)?;
    if is_final {
      break;
    }
    buf = next_buf;
    pending_len = next_len;
  }
  bw.finish_bits()?;
  let mut trailer = [0u8; 8];
  trailer[..4].copy_from_slice(&crc.to_le_bytes());
  trailer[4..].copy_from_slice(&total_in.to_le_bytes());
  bw.write_raw(&trailer)?;
  Ok(bw.written)
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
  let mut total = 0;
  while total < buf.len() {
    match r.read(&mut buf[total..]) {
      Ok(0) => break,
      Ok(n) => total += n,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(e),
    }
  }
  Ok(total)
}
