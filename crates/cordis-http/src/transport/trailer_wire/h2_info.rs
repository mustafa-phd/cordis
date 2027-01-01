use super::{framing::MAX_HEAD_BYTES, status_text_for_1xx};
use crate::{
  body::HttpVersion,
  headers::HttpHeaders,
  settings::{InformationalHook, InformationalResponse},
};
use std::{collections::VecDeque, sync::OnceLock};

const DEFAULT_DYNAMIC_TABLE_SIZE: usize = 4096;
const MAX_DYNAMIC_TABLE_SIZE: usize = 65536;
const MAX_HEADER_COUNT: usize = 256;

const STATIC_TABLE: [(&str, &str); 61] = [
  (":authority", ""),
  (":method", "GET"),
  (":method", "POST"),
  (":path", "/"),
  (":path", "/index.html"),
  (":scheme", "http"),
  (":scheme", "https"),
  (":status", "200"),
  (":status", "204"),
  (":status", "206"),
  (":status", "304"),
  (":status", "400"),
  (":status", "404"),
  (":status", "500"),
  ("accept-charset", ""),
  ("accept-encoding", "gzip, deflate"),
  ("accept-language", ""),
  ("accept-ranges", ""),
  ("accept", ""),
  ("access-control-allow-origin", ""),
  ("age", ""),
  ("allow", ""),
  ("authorization", ""),
  ("cache-control", ""),
  ("content-disposition", ""),
  ("content-encoding", ""),
  ("content-language", ""),
  ("content-length", ""),
  ("content-location", ""),
  ("content-range", ""),
  ("content-type", ""),
  ("cookie", ""),
  ("date", ""),
  ("etag", ""),
  ("expect", ""),
  ("expires", ""),
  ("from", ""),
  ("host", ""),
  ("if-match", ""),
  ("if-modified-since", ""),
  ("if-none-match", ""),
  ("if-range", ""),
  ("if-unmodified-since", ""),
  ("last-modified", ""),
  ("link", ""),
  ("location", ""),
  ("max-forwards", ""),
  ("proxy-authenticate", ""),
  ("proxy-authorization", ""),
  ("range", ""),
  ("referer", ""),
  ("refresh", ""),
  ("retry-after", ""),
  ("server", ""),
  ("set-cookie", ""),
  ("strict-transport-security", ""),
  ("transfer-encoding", ""),
  ("user-agent", ""),
  ("vary", ""),
  ("via", ""),
  ("www-authenticate", ""),
];

const HUFFMAN_CODES: [(u8, u32); 256] = [
  (13, 0x1ff8),
  (23, 0x7fffd8),
  (28, 0xfffffe2),
  (28, 0xfffffe3),
  (28, 0xfffffe4),
  (28, 0xfffffe5),
  (28, 0xfffffe6),
  (28, 0xfffffe7),
  (28, 0xfffffe8),
  (24, 0xffffea),
  (30, 0x3ffffffc),
  (28, 0xfffffe9),
  (28, 0xfffffea),
  (30, 0x3ffffffd),
  (28, 0xfffffeb),
  (28, 0xfffffec),
  (28, 0xfffffed),
  (28, 0xfffffee),
  (28, 0xfffffef),
  (28, 0xffffff0),
  (28, 0xffffff1),
  (28, 0xffffff2),
  (30, 0x3ffffffe),
  (28, 0xffffff3),
  (28, 0xffffff4),
  (28, 0xffffff5),
  (28, 0xffffff6),
  (28, 0xffffff7),
  (28, 0xffffff8),
  (28, 0xffffff9),
  (28, 0xffffffa),
  (28, 0xffffffb),
  (6, 0x14),
  (10, 0x3f8),
  (10, 0x3f9),
  (12, 0xffa),
  (13, 0x1ff9),
  (6, 0x15),
  (8, 0xf8),
  (11, 0x7fa),
  (10, 0x3fa),
  (10, 0x3fb),
  (8, 0xf9),
  (11, 0x7fb),
  (8, 0xfa),
  (6, 0x16),
  (6, 0x17),
  (6, 0x18),
  (5, 0x0),
  (5, 0x1),
  (5, 0x2),
  (6, 0x19),
  (6, 0x1a),
  (6, 0x1b),
  (6, 0x1c),
  (6, 0x1d),
  (6, 0x1e),
  (6, 0x1f),
  (7, 0x5c),
  (8, 0xfb),
  (15, 0x7ffc),
  (6, 0x20),
  (12, 0xffb),
  (10, 0x3fc),
  (13, 0x1ffa),
  (6, 0x21),
  (7, 0x5d),
  (7, 0x5e),
  (7, 0x5f),
  (7, 0x60),
  (7, 0x61),
  (7, 0x62),
  (7, 0x63),
  (7, 0x64),
  (7, 0x65),
  (7, 0x66),
  (7, 0x67),
  (7, 0x68),
  (7, 0x69),
  (7, 0x6a),
  (7, 0x6b),
  (7, 0x6c),
  (7, 0x6d),
  (7, 0x6e),
  (7, 0x6f),
  (7, 0x70),
  (7, 0x71),
  (7, 0x72),
  (8, 0xfc),
  (7, 0x73),
  (8, 0xfd),
  (13, 0x1ffb),
  (19, 0x7fff0),
  (13, 0x1ffc),
  (14, 0x3ffc),
  (6, 0x22),
  (15, 0x7ffd),
  (5, 0x3),
  (6, 0x23),
  (5, 0x4),
  (6, 0x24),
  (5, 0x5),
  (6, 0x25),
  (6, 0x26),
  (6, 0x27),
  (5, 0x6),
  (7, 0x74),
  (7, 0x75),
  (6, 0x28),
  (6, 0x29),
  (6, 0x2a),
  (5, 0x7),
  (6, 0x2b),
  (7, 0x76),
  (6, 0x2c),
  (5, 0x8),
  (5, 0x9),
  (6, 0x2d),
  (7, 0x77),
  (7, 0x78),
  (7, 0x79),
  (7, 0x7a),
  (7, 0x7b),
  (15, 0x7ffe),
  (11, 0x7fc),
  (14, 0x3ffd),
  (13, 0x1ffd),
  (28, 0xffffffc),
  (20, 0xfffe6),
  (22, 0x3fffd2),
  (20, 0xfffe7),
  (20, 0xfffe8),
  (22, 0x3fffd3),
  (22, 0x3fffd4),
  (22, 0x3fffd5),
  (23, 0x7fffd9),
  (22, 0x3fffd6),
  (23, 0x7fffda),
  (23, 0x7fffdb),
  (23, 0x7fffdc),
  (23, 0x7fffdd),
  (23, 0x7fffde),
  (24, 0xffffeb),
  (23, 0x7fffdf),
  (24, 0xffffec),
  (24, 0xffffed),
  (22, 0x3fffd7),
  (23, 0x7fffe0),
  (24, 0xffffee),
  (23, 0x7fffe1),
  (23, 0x7fffe2),
  (23, 0x7fffe3),
  (23, 0x7fffe4),
  (21, 0x1fffdc),
  (22, 0x3fffd8),
  (23, 0x7fffe5),
  (22, 0x3fffd9),
  (23, 0x7fffe6),
  (23, 0x7fffe7),
  (24, 0xffffef),
  (22, 0x3fffda),
  (21, 0x1fffdd),
  (20, 0xfffe9),
  (22, 0x3fffdb),
  (22, 0x3fffdc),
  (23, 0x7fffe8),
  (23, 0x7fffe9),
  (21, 0x1fffde),
  (23, 0x7fffea),
  (22, 0x3fffdd),
  (22, 0x3fffde),
  (24, 0xfffff0),
  (21, 0x1fffdf),
  (22, 0x3fffdf),
  (23, 0x7fffeb),
  (23, 0x7fffec),
  (21, 0x1fffe0),
  (21, 0x1fffe1),
  (22, 0x3fffe0),
  (21, 0x1fffe2),
  (23, 0x7fffed),
  (22, 0x3fffe1),
  (23, 0x7fffee),
  (23, 0x7fffef),
  (20, 0xfffea),
  (22, 0x3fffe2),
  (22, 0x3fffe3),
  (22, 0x3fffe4),
  (23, 0x7ffff0),
  (22, 0x3fffe5),
  (22, 0x3fffe6),
  (23, 0x7ffff1),
  (26, 0x3ffffe0),
  (26, 0x3ffffe1),
  (20, 0xfffeb),
  (19, 0x7fff1),
  (22, 0x3fffe7),
  (23, 0x7ffff2),
  (22, 0x3fffe8),
  (25, 0x1ffffec),
  (26, 0x3ffffe2),
  (26, 0x3ffffe3),
  (26, 0x3ffffe4),
  (27, 0x7ffffde),
  (27, 0x7ffffdf),
  (26, 0x3ffffe5),
  (24, 0xfffff1),
  (25, 0x1ffffed),
  (19, 0x7fff2),
  (21, 0x1fffe3),
  (26, 0x3ffffe6),
  (27, 0x7ffffe0),
  (27, 0x7ffffe1),
  (26, 0x3ffffe7),
  (27, 0x7ffffe2),
  (24, 0xfffff2),
  (21, 0x1fffe4),
  (21, 0x1fffe5),
  (26, 0x3ffffe8),
  (26, 0x3ffffe9),
  (28, 0xffffffd),
  (27, 0x7ffffe3),
  (27, 0x7ffffe4),
  (27, 0x7ffffe5),
  (20, 0xfffec),
  (24, 0xfffff3),
  (20, 0xfffed),
  (21, 0x1fffe6),
  (22, 0x3fffe9),
  (21, 0x1fffe7),
  (21, 0x1fffe8),
  (23, 0x7ffff3),
  (22, 0x3fffea),
  (22, 0x3fffeb),
  (25, 0x1ffffee),
  (25, 0x1ffffef),
  (24, 0xfffff4),
  (24, 0xfffff5),
  (26, 0x3ffffea),
  (23, 0x7ffff4),
  (26, 0x3ffffeb),
  (27, 0x7ffffe6),
  (26, 0x3ffffec),
  (26, 0x3ffffed),
  (27, 0x7ffffe7),
  (27, 0x7ffffe8),
  (27, 0x7ffffe9),
  (27, 0x7ffffea),
  (27, 0x7ffffeb),
  (28, 0xffffffe),
  (27, 0x7ffffec),
  (27, 0x7ffffed),
  (27, 0x7ffffee),
  (27, 0x7ffffef),
  (27, 0x7fffff0),
  (26, 0x3ffffee),
];

const LEAF_FLAG: u16 = 0x8000;
const INVALID_NODE: u16 = 0xFFFF;

fn huffman_trie() -> &'static [[u16; 2]] {
  static TRIE: OnceLock<Vec<[u16; 2]>> = OnceLock::new();
  TRIE.get_or_init(|| {
    let mut nodes = vec![[INVALID_NODE; 2]];
    for (sym, &(bits, code)) in HUFFMAN_CODES.iter().enumerate() {
      let mut cur = 0usize;
      for shift in (0..bits).rev() {
        let bit = ((code >> shift) & 1) as usize;
        if shift == 0 {
          nodes[cur][bit] = LEAF_FLAG | (sym as u16);
        } else {
          if nodes[cur][bit] == INVALID_NODE {
            let next = nodes.len() as u16;
            nodes.push([INVALID_NODE; 2]);
            nodes[cur][bit] = next;
          }
          cur = nodes[cur][bit] as usize;
        }
      }
    }
    nodes
  })
}

fn decode_huffman(src: &[u8]) -> Option<Vec<u8>> {
  let trie = huffman_trie();
  let mut out = Vec::with_capacity(src.len().saturating_mul(2));
  let mut cur = 0usize;
  let mut depth = 0u8;
  let mut all_ones = true;
  for &byte in src {
    for shift in (0..8).rev() {
      let bit = ((byte >> shift) & 1) as usize;
      if cur == 0 {
        all_ones = bit == 1;
        depth = 1;
      } else {
        all_ones &= bit == 1;
        depth = depth.saturating_add(1);
      }
      let next = trie[cur][bit];
      if next == INVALID_NODE {
        return None;
      }
      if (next & LEAF_FLAG) != 0 {
        out.push((next & 0xFF) as u8);
        cur = 0;
        depth = 0;
        all_ones = true;
      } else {
        cur = next as usize;
      }
    }
  }
  if cur != 0 && (!all_ones || depth > 7) {
    return None;
  }
  Some(out)
}

fn decode_int(src: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
  let first = *src.get(*pos)?;
  *pos += 1;
  let mask = (1u8 << prefix_bits) - 1;
  let mut val = usize::from(first & mask);
  if val < usize::from(mask) {
    return Some(val);
  }
  let mut shift = 0u32;
  loop {
    let b = *src.get(*pos)?;
    *pos += 1;
    let inc = usize::from(b & 0x7F).checked_shl(shift)?;
    val = val.checked_add(inc)?;
    if (b & 0x80) == 0 {
      return Some(val);
    }
    shift = shift.checked_add(7)?;
    if shift >= usize::BITS {
      return None;
    }
  }
}

fn decode_string(src: &[u8], pos: &mut usize) -> Option<String> {
  let first = *src.get(*pos)?;
  let huffman = (first & 0x80) != 0;
  let len = decode_int(src, pos, 7)?;
  let end = pos.checked_add(len)?;
  let raw = src.get(*pos..end)?;
  *pos = end;
  let bytes = if huffman { decode_huffman(raw)? } else { raw.to_vec() };
  String::from_utf8(bytes).ok()
}

struct HpackDecoder {
  dynamic: VecDeque<(String, String)>,
  size: usize,
  max_size: usize,
}

impl HpackDecoder {
  fn new() -> Self {
    Self { dynamic: VecDeque::new(), size: 0, max_size: DEFAULT_DYNAMIC_TABLE_SIZE }
  }

  fn evict(&mut self) {
    while self.size > self.max_size {
      let Some((k, v)) = self.dynamic.pop_back() else {
        self.size = 0;
        break;
      };
      self.size = self.size.saturating_sub(k.len() + v.len() + 32);
    }
  }

  fn insert(&mut self, name: String, value: String) {
    let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
    if entry_size > self.max_size {
      self.dynamic.clear();
      self.size = 0;
      return;
    }
    while self.size.saturating_add(entry_size) > self.max_size {
      let Some((k, v)) = self.dynamic.pop_back() else {
        self.size = 0;
        break;
      };
      self.size = self.size.saturating_sub(k.len() + v.len() + 32);
    }
    self.size += entry_size;
    self.dynamic.push_front((name, value));
  }

  fn get(&self, idx: usize) -> Option<(&str, &str)> {
    if idx == 0 {
      return None;
    }
    if idx <= STATIC_TABLE.len() {
      return Some(STATIC_TABLE[idx - 1]);
    }
    let dyn_idx = idx - STATIC_TABLE.len() - 1;
    self.dynamic.get(dyn_idx).map(|(k, v)| (k.as_str(), v.as_str()))
  }

  fn decode_block(&mut self, src: &[u8]) -> Option<Vec<(String, String)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < src.len() {
      let b = src[pos];
      if (b & 0x80) != 0 {
        let idx = decode_int(src, &mut pos, 7)?;
        let (k, v) = self.get(idx)?;
        if out.len() < MAX_HEADER_COUNT {
          out.push((k.to_owned(), v.to_owned()));
        }
      } else if (b & 0x40) != 0 {
        let idx = decode_int(src, &mut pos, 6)?;
        let name = if idx == 0 { decode_string(src, &mut pos)? } else { self.get(idx)?.0.to_owned() };
        let value = decode_string(src, &mut pos)?;
        self.insert(name.clone(), value.clone());
        if out.len() < MAX_HEADER_COUNT {
          out.push((name, value));
        }
      } else if (b & 0x20) != 0 {
        let new_max = decode_int(src, &mut pos, 5)?;
        if new_max > MAX_DYNAMIC_TABLE_SIZE {
          return None;
        }
        self.max_size = new_max;
        self.evict();
      } else {
        let idx = decode_int(src, &mut pos, 4)?;
        let name = if idx == 0 { decode_string(src, &mut pos)? } else { self.get(idx)?.0.to_owned() };
        let value = decode_string(src, &mut pos)?;
        if out.len() < MAX_HEADER_COUNT {
          out.push((name, value));
        }
      }
    }
    Some(out)
  }
}

enum FrameAction {
  Skip,
  Headers { pad_len_pending: bool, priority_rem: usize, pad_rem: usize, end_headers: bool },
  Continuation { end_headers: bool },
}

pub(super) struct H2InfoReader {
  hdr: [u8; 9],
  hdr_len: usize,
  payload_rem: usize,
  action: FrameAction,
  active_stream_id: Option<u32>,
  active_end_stream: bool,
  header_block: Vec<u8>,
  hpack: HpackDecoder,
  failed: bool,
}

impl H2InfoReader {
  pub(super) fn new() -> Self {
    Self { hdr: [0; 9], hdr_len: 0, payload_rem: 0, action: FrameAction::Skip, active_stream_id: None, active_end_stream: false, header_block: Vec::new(), hpack: HpackDecoder::new(), failed: false }
  }

  pub(super) fn observe(&mut self, mut data: &[u8], hook: &InformationalHook) {
    if self.failed || data.is_empty() {
      return;
    }
    while !data.is_empty() && !self.failed {
      if self.payload_rem == 0 {
        let take = data.len().min(9 - self.hdr_len);
        self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&data[..take]);
        self.hdr_len += take;
        data = &data[take..];
        if self.hdr_len < 9 {
          break;
        }
        let len = ((self.hdr[0] as usize) << 16) | ((self.hdr[1] as usize) << 8) | (self.hdr[2] as usize);
        let ftype = self.hdr[3];
        let flags = self.hdr[4];
        let stream_id = u32::from_be_bytes([self.hdr[5] & 0x7F, self.hdr[6], self.hdr[7], self.hdr[8]]);
        self.hdr_len = 0;
        self.payload_rem = len;
        self.action = match ftype {
          0x01 if stream_id != 0 => {
            if self.active_stream_id.is_some() {
              self.failed = true;
              break;
            }
            self.active_stream_id = Some(stream_id);
            self.active_end_stream = (flags & 0x01) != 0;
            self.header_block.clear();
            FrameAction::Headers { pad_len_pending: (flags & 0x08) != 0, priority_rem: if (flags & 0x20) != 0 { 5 } else { 0 }, pad_rem: 0, end_headers: (flags & 0x04) != 0 }
          }
          0x09 if stream_id != 0 && self.active_stream_id == Some(stream_id) => FrameAction::Continuation { end_headers: (flags & 0x04) != 0 },
          _ => {
            if self.active_stream_id.is_some() {
              self.failed = true;
              break;
            }
            FrameAction::Skip
          }
        };
        if self.payload_rem == 0 {
          self.finish_frame(hook);
        }
        continue;
      }

      let take = data.len().min(self.payload_rem);
      let chunk = &data[..take];
      data = &data[take..];
      self.payload_rem -= take;
      self.consume_payload(chunk);
      if self.payload_rem == 0 && !self.failed {
        self.finish_frame(hook);
      }
    }
  }

  fn consume_payload(&mut self, mut chunk: &[u8]) {
    match &mut self.action {
      FrameAction::Skip => {}
      FrameAction::Headers { pad_len_pending, priority_rem, pad_rem, .. } => {
        if *pad_len_pending && !chunk.is_empty() {
          *pad_rem = usize::from(chunk[0]);
          *pad_len_pending = false;
          chunk = &chunk[1..];
        }
        if *priority_rem > 0 && !chunk.is_empty() {
          let skip = chunk.len().min(*priority_rem);
          *priority_rem -= skip;
          chunk = &chunk[skip..];
        }
        if chunk.is_empty() {
          return;
        }
        let body_len = if self.payload_rem < *pad_rem {
          let trim = (*pad_rem - self.payload_rem).min(chunk.len());
          chunk.len() - trim
        } else {
          chunk.len()
        };
        if self.header_block.len().saturating_add(body_len) > MAX_HEAD_BYTES {
          self.failed = true;
          return;
        }
        self.header_block.extend_from_slice(&chunk[..body_len]);
      }
      FrameAction::Continuation { .. } => {
        if self.header_block.len().saturating_add(chunk.len()) > MAX_HEAD_BYTES {
          self.failed = true;
          return;
        }
        self.header_block.extend_from_slice(chunk);
      }
    }
  }

  fn finish_frame(&mut self, hook: &InformationalHook) {
    let end_headers = match self.action {
      FrameAction::Headers { pad_len_pending, priority_rem, end_headers, .. } => {
        if pad_len_pending || priority_rem > 0 {
          self.failed = true;
          return;
        }
        end_headers
      }
      FrameAction::Continuation { end_headers } => end_headers,
      FrameAction::Skip => false,
    };
    self.action = FrameAction::Skip;
    if !end_headers {
      return;
    }
    let end_stream = self.active_end_stream;
    self.active_stream_id = None;
    self.active_end_stream = false;
    let Some(decoded) = self.hpack.decode_block(&self.header_block) else {
      self.failed = true;
      return;
    };
    self.header_block.clear();
    if end_stream {
      return;
    }
    let mut status: Option<u16> = None;
    for (k, v) in &decoded {
      if k == ":status" {
        status = v.parse::<u16>().ok();
        break;
      }
    }
    let Some(code) = status else { return };
    if !(100..=199).contains(&code) || code == 101 {
      return;
    }
    let mut headers = HttpHeaders::new();
    for (k, v) in decoded {
      if !k.starts_with(':') {
        headers.append_str(&k, &v);
      }
    }
    hook(&InformationalResponse { status: code, status_text: status_text_for_1xx(code, &[]), version: HttpVersion::Http2, headers });
  }
}
