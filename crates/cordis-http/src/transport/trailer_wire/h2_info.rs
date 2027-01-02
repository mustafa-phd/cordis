use super::{
  ExpectContinueGate, InfoHookDispatch,
  framing::{MAX_HEAD_BYTES, parse_h2_frame_header},
  status_text_for_1xx,
};
use crate::{body::HttpVersion, headers::HttpHeaders, settings::InformationalResponse};
use std::{collections::VecDeque, sync::OnceLock};

const DEFAULT_DYNAMIC_TABLE_SIZE: usize = 4096;
const MAX_DYNAMIC_TABLE_SIZE: usize = 65536;
const MAX_HEADER_COUNT: usize = 256;

const STATIC_TABLE: [&str; 61] = [
  ":authority", ":method=GET", ":method=POST", ":path=/", ":path=/index.html", ":scheme=http", ":scheme=https", ":status=200", ":status=204", ":status=206", ":status=304", ":status=400",
  ":status=404", ":status=500", "accept-charset", "accept-encoding=gzip, deflate", "accept-language", "accept-ranges", "accept", "access-control-allow-origin", "age", "allow", "authorization",
  "cache-control", "content-disposition", "content-encoding", "content-language", "content-length", "content-location", "content-range", "content-type", "cookie", "date", "etag", "expect", "expires",
  "from", "host", "if-match", "if-modified-since", "if-none-match", "if-range", "if-unmodified-since", "last-modified", "link", "location", "max-forwards", "proxy-authenticate",
  "proxy-authorization", "range", "referer", "refresh", "retry-after", "server", "set-cookie", "strict-transport-security", "transfer-encoding", "user-agent", "vary", "via", "www-authenticate",
];

// Packed (bits << 32) | code entries from RFC 7541 Appendix B.
const HUFFMAN_CODES: [u64; 256] = [
  0xd00001ff8, 0x17007fffd8, 0x1c0fffffe2, 0x1c0fffffe3, 0x1c0fffffe4, 0x1c0fffffe5, 0x1c0fffffe6, 0x1c0fffffe7, 0x1c0fffffe8, 0x1800ffffea, 0x1e3ffffffc, 0x1c0fffffe9, 0x1c0fffffea, 0x1e3ffffffd,
  0x1c0fffffeb, 0x1c0fffffec, 0x1c0fffffed, 0x1c0fffffee, 0x1c0fffffef, 0x1c0ffffff0, 0x1c0ffffff1, 0x1c0ffffff2, 0x1e3ffffffe, 0x1c0ffffff3, 0x1c0ffffff4, 0x1c0ffffff5, 0x1c0ffffff6, 0x1c0ffffff7,
  0x1c0ffffff8, 0x1c0ffffff9, 0x1c0ffffffa, 0x1c0ffffffb, 0x600000014, 0xa000003f8, 0xa000003f9, 0xc00000ffa, 0xd00001ff9, 0x600000015, 0x8000000f8, 0xb000007fa, 0xa000003fa, 0xa000003fb,
  0x8000000f9, 0xb000007fb, 0x8000000fa, 0x600000016, 0x600000017, 0x600000018, 0x500000000, 0x500000001, 0x500000002, 0x600000019, 0x60000001a, 0x60000001b, 0x60000001c, 0x60000001d, 0x60000001e,
  0x60000001f, 0x70000005c, 0x8000000fb, 0xf00007ffc, 0x600000020, 0xc00000ffb, 0xa000003fc, 0xd00001ffa, 0x600000021, 0x70000005d, 0x70000005e, 0x70000005f, 0x700000060, 0x700000061, 0x700000062,
  0x700000063, 0x700000064, 0x700000065, 0x700000066, 0x700000067, 0x700000068, 0x700000069, 0x70000006a, 0x70000006b, 0x70000006c, 0x70000006d, 0x70000006e, 0x70000006f, 0x700000070, 0x700000071,
  0x700000072, 0x8000000fc, 0x700000073, 0x8000000fd, 0xd00001ffb, 0x130007fff0, 0xd00001ffc, 0xe00003ffc, 0x600000022, 0xf00007ffd, 0x500000003, 0x600000023, 0x500000004, 0x600000024, 0x500000005,
  0x600000025, 0x600000026, 0x600000027, 0x500000006, 0x700000074, 0x700000075, 0x600000028, 0x600000029, 0x60000002a, 0x500000007, 0x60000002b, 0x700000076, 0x60000002c, 0x500000008, 0x500000009,
  0x60000002d, 0x700000077, 0x700000078, 0x700000079, 0x70000007a, 0x70000007b, 0xf00007ffe, 0xb000007fc, 0xe00003ffd, 0xd00001ffd, 0x1c0ffffffc, 0x14000fffe6, 0x16003fffd2, 0x14000fffe7,
  0x14000fffe8, 0x16003fffd3, 0x16003fffd4, 0x16003fffd5, 0x17007fffd9, 0x16003fffd6, 0x17007fffda, 0x17007fffdb, 0x17007fffdc, 0x17007fffdd, 0x17007fffde, 0x1800ffffeb, 0x17007fffdf, 0x1800ffffec,
  0x1800ffffed, 0x16003fffd7, 0x17007fffe0, 0x1800ffffee, 0x17007fffe1, 0x17007fffe2, 0x17007fffe3, 0x17007fffe4, 0x15001fffdc, 0x16003fffd8, 0x17007fffe5, 0x16003fffd9, 0x17007fffe6, 0x17007fffe7,
  0x1800ffffef, 0x16003fffda, 0x15001fffdd, 0x14000fffe9, 0x16003fffdb, 0x16003fffdc, 0x17007fffe8, 0x17007fffe9, 0x15001fffde, 0x17007fffea, 0x16003fffdd, 0x16003fffde, 0x1800fffff0, 0x15001fffdf,
  0x16003fffdf, 0x17007fffeb, 0x17007fffec, 0x15001fffe0, 0x15001fffe1, 0x16003fffe0, 0x15001fffe2, 0x17007fffed, 0x16003fffe1, 0x17007fffee, 0x17007fffef, 0x14000fffea, 0x16003fffe2, 0x16003fffe3,
  0x16003fffe4, 0x17007ffff0, 0x16003fffe5, 0x16003fffe6, 0x17007ffff1, 0x1a03ffffe0, 0x1a03ffffe1, 0x14000fffeb, 0x130007fff1, 0x16003fffe7, 0x17007ffff2, 0x16003fffe8, 0x1901ffffec, 0x1a03ffffe2,
  0x1a03ffffe3, 0x1a03ffffe4, 0x1b07ffffde, 0x1b07ffffdf, 0x1a03ffffe5, 0x1800fffff1, 0x1901ffffed, 0x130007fff2, 0x15001fffe3, 0x1a03ffffe6, 0x1b07ffffe0, 0x1b07ffffe1, 0x1a03ffffe7, 0x1b07ffffe2,
  0x1800fffff2, 0x15001fffe4, 0x15001fffe5, 0x1a03ffffe8, 0x1a03ffffe9, 0x1c0ffffffd, 0x1b07ffffe3, 0x1b07ffffe4, 0x1b07ffffe5, 0x14000fffec, 0x1800fffff3, 0x14000fffed, 0x15001fffe6, 0x16003fffe9,
  0x15001fffe7, 0x15001fffe8, 0x17007ffff3, 0x16003fffea, 0x16003fffeb, 0x1901ffffee, 0x1901ffffef, 0x1800fffff4, 0x1800fffff5, 0x1a03ffffea, 0x17007ffff4, 0x1a03ffffeb, 0x1b07ffffe6, 0x1a03ffffec,
  0x1a03ffffed, 0x1b07ffffe7, 0x1b07ffffe8, 0x1b07ffffe9, 0x1b07ffffea, 0x1b07ffffeb, 0x1c0ffffffe, 0x1b07ffffec, 0x1b07ffffed, 0x1b07ffffee, 0x1b07ffffef, 0x1b07fffff0, 0x1a03ffffee,
];

const LEAF_FLAG: u16 = 0x8000;
const INVALID_NODE: u16 = 0xFFFF;

fn huffman_trie() -> &'static [[u16; 2]] {
  static TRIE: OnceLock<Vec<[u16; 2]>> = OnceLock::new();
  TRIE.get_or_init(|| {
    let mut nodes = vec![[INVALID_NODE; 2]];
    for (sym, &packed) in HUFFMAN_CODES.iter().enumerate() {
      let (bits, code) = ((packed >> 32) as u8, packed as u32);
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

fn decode_bytes(src: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
  let first = *src.get(*pos)?;
  let huffman = (first & 0x80) != 0;
  let len = decode_int(src, pos, 7)?;
  let end = pos.checked_add(len)?;
  let raw = src.get(*pos..end)?;
  *pos = end;
  if huffman { decode_huffman(raw) } else { Some(raw.to_vec()) }
}

fn decode_name(src: &[u8], pos: &mut usize) -> Option<String> {
  String::from_utf8(decode_bytes(src, pos)?).ok()
}

struct HpackDecoder {
  dynamic: VecDeque<(String, Vec<u8>)>,
  size: usize,
  max_size: usize,
  settings_max_size: usize,
}

impl HpackDecoder {
  fn new() -> Self {
    Self { dynamic: VecDeque::new(), size: 0, max_size: DEFAULT_DYNAMIC_TABLE_SIZE, settings_max_size: MAX_DYNAMIC_TABLE_SIZE }
  }

  fn apply_settings_table_size(&mut self, new_limit: usize) {
    let clamped = new_limit.min(MAX_DYNAMIC_TABLE_SIZE);
    self.settings_max_size = clamped;
    if self.max_size > clamped {
      self.max_size = clamped;
      self.evict(clamped);
    }
  }

  fn evict(&mut self, target_size: usize) {
    while self.size > target_size {
      let Some((k, v)) = self.dynamic.pop_back() else {
        self.size = 0;
        break;
      };
      self.size = self.size.saturating_sub(k.len() + v.len() + 32);
    }
  }

  fn insert(&mut self, name: String, value: Vec<u8>) {
    let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
    if entry_size > self.max_size {
      self.dynamic.clear();
      self.size = 0;
      return;
    }
    self.evict(self.max_size - entry_size);
    self.size += entry_size;
    self.dynamic.push_front((name, value));
  }

  fn get(&self, idx: usize) -> Option<(&str, &[u8])> {
    if idx == 0 {
      return None;
    }
    if idx <= STATIC_TABLE.len() {
      let entry = STATIC_TABLE[idx - 1];
      let (k, v) = entry.split_once('=').unwrap_or((entry, ""));
      return Some((k, v.as_bytes()));
    }
    let dyn_idx = idx - STATIC_TABLE.len() - 1;
    self.dynamic.get(dyn_idx).map(|(k, v)| (k.as_str(), v.as_slice()))
  }

  fn decode_block(&mut self, src: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < src.len() {
      let b = src[pos];
      if (b & 0x80) != 0 {
        let idx = decode_int(src, &mut pos, 7)?;
        let (k, v) = self.get(idx)?;
        if out.len() < MAX_HEADER_COUNT {
          out.push((k.to_owned(), v.to_vec()));
        }
      } else if (b & 0xE0) == 0x20 {
        let new_max = decode_int(src, &mut pos, 5)?;
        if new_max > self.settings_max_size.max(MAX_DYNAMIC_TABLE_SIZE) {
          return None;
        }
        self.max_size = new_max;
        self.evict(new_max);
      } else {
        let indexed = (b & 0x40) != 0;
        let idx = decode_int(src, &mut pos, if indexed { 6 } else { 4 })?;
        let name = if idx == 0 { decode_name(src, &mut pos)? } else { self.get(idx)?.0.to_owned() };
        let value = decode_bytes(src, &mut pos)?;
        if indexed {
          self.insert(name.clone(), value.clone());
        }
        if out.len() < MAX_HEADER_COUNT {
          out.push((name, value));
        }
      }
    }
    Some(out)
  }
}

const MAX_SETTINGS_BYTES: usize = 64 * 6;

enum FrameAction {
  Skip,
  Settings,
  Headers { pad_len_pending: bool, skip_rem: usize, pad_rem: usize, end_headers: bool },
  Continuation { end_headers: bool },
}

pub(super) struct H2InfoReader {
  hdr: [u8; 9],
  hdr_len: usize,
  payload_rem: usize,
  action: FrameAction,
  active_stream_id: Option<u32>,
  active_end_stream: bool,
  active_is_push_promise: bool,
  header_block: Vec<u8>,
  settings_buf: Vec<u8>,
  hpack: HpackDecoder,
  failed: bool,
}

impl H2InfoReader {
  pub(super) fn new() -> Self {
    Self {
      hdr: [0; 9],
      hdr_len: 0,
      payload_rem: 0,
      action: FrameAction::Skip,
      active_stream_id: None,
      active_end_stream: false,
      active_is_push_promise: false,
      header_block: Vec::new(),
      settings_buf: Vec::new(),
      hpack: HpackDecoder::new(),
      failed: false,
    }
  }

  pub(super) fn observe(&mut self, mut data: &[u8], info_dispatch: Option<&InfoHookDispatch>, expect_gate: Option<&ExpectContinueGate>) {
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
        let super::framing::H2FrameHeader { len, ftype, flags, stream_id } = parse_h2_frame_header(&self.hdr);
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
            self.active_is_push_promise = false;
            self.header_block.clear();
            FrameAction::Headers { pad_len_pending: (flags & 0x08) != 0, skip_rem: if (flags & 0x20) != 0 { 5 } else { 0 }, pad_rem: 0, end_headers: (flags & 0x04) != 0 }
          }
          0x05 if stream_id != 0 => {
            if self.active_stream_id.is_some() {
              self.failed = true;
              break;
            }
            self.active_stream_id = Some(stream_id);
            self.active_end_stream = false;
            self.active_is_push_promise = true;
            self.header_block.clear();
            FrameAction::Headers { pad_len_pending: (flags & 0x08) != 0, skip_rem: 4, pad_rem: 0, end_headers: (flags & 0x04) != 0 }
          }
          0x04 if stream_id == 0 && (flags & 0x01) == 0 && len.is_multiple_of(6) => {
            if self.active_stream_id.is_some() {
              self.failed = true;
              break;
            }
            self.settings_buf.clear();
            if len <= MAX_SETTINGS_BYTES { FrameAction::Settings } else { FrameAction::Skip }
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
          self.finish_frame(info_dispatch, expect_gate);
        }
        continue;
      }

      let take = data.len().min(self.payload_rem);
      let chunk = &data[..take];
      data = &data[take..];
      self.payload_rem -= take;
      self.consume_payload(chunk);
      if self.payload_rem == 0 && !self.failed {
        self.finish_frame(info_dispatch, expect_gate);
      }
    }
  }

  fn consume_payload(&mut self, mut chunk: &[u8]) {
    let slice = match &mut self.action {
      FrameAction::Skip => return,
      FrameAction::Settings => {
        if self.settings_buf.len().saturating_add(chunk.len()) <= MAX_SETTINGS_BYTES {
          self.settings_buf.extend_from_slice(chunk);
        }
        return;
      }
      FrameAction::Headers { pad_len_pending, skip_rem, pad_rem, .. } => {
        if *pad_len_pending && !chunk.is_empty() {
          *pad_rem = usize::from(chunk[0]);
          *pad_len_pending = false;
          chunk = &chunk[1..];
        }
        if *skip_rem > 0 && !chunk.is_empty() {
          let skip = chunk.len().min(*skip_rem);
          *skip_rem -= skip;
          chunk = &chunk[skip..];
        }
        if chunk.is_empty() {
          return;
        }
        let body_len = if self.payload_rem < *pad_rem { chunk.len() - (*pad_rem - self.payload_rem).min(chunk.len()) } else { chunk.len() };
        &chunk[..body_len]
      }
      FrameAction::Continuation { .. } => chunk,
    };
    if self.header_block.len().saturating_add(slice.len()) > MAX_HEAD_BYTES {
      self.failed = true;
      return;
    }
    self.header_block.extend_from_slice(slice);
  }

  fn finish_frame(&mut self, info_dispatch: Option<&InfoHookDispatch>, expect_gate: Option<&ExpectContinueGate>) {
    let end_headers = match self.action {
      FrameAction::Settings => {
        for entry in self.settings_buf.as_chunks::<6>().0 {
          let id = u16::from_be_bytes([entry[0], entry[1]]);
          let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
          if id == 0x01 {
            self.hpack.apply_settings_table_size(val as usize);
          }
        }
        self.settings_buf.clear();
        self.action = FrameAction::Skip;
        return;
      }
      FrameAction::Headers { pad_len_pending, skip_rem, end_headers, .. } => {
        if pad_len_pending || skip_rem > 0 {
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
    let is_push_promise = self.active_is_push_promise;
    self.active_stream_id = None;
    self.active_end_stream = false;
    self.active_is_push_promise = false;
    let Some(decoded) = self.hpack.decode_block(&self.header_block) else {
      self.failed = true;
      return;
    };
    self.header_block.clear();
    if is_push_promise {
      return;
    }
    let mut status: Option<u16> = None;
    for (k, v) in &decoded {
      if k == ":status" {
        status = std::str::from_utf8(v).ok().and_then(|s| s.parse::<u16>().ok());
        break;
      }
    }
    let Some(code) = status else { return };
    if code == 100
      && let Some(gate) = expect_gate
    {
      gate.allow_continue();
    } else if code >= 200
      && let Some(gate) = expect_gate
    {
      gate.early_response();
    }
    if end_stream || !(100..=199).contains(&code) || code == 101 {
      return;
    }
    if let Some(dispatch) = info_dispatch
      && dispatch.has_hook()
    {
      let mut headers = HttpHeaders::new();
      for (k, v) in decoded {
        if !k.starts_with(':') {
          headers.append_bytes(&k, &v);
        }
      }
      dispatch.invoke(&InformationalResponse { status: code, status_text: status_text_for_1xx(code, &[]), version: HttpVersion::Http2, headers });
    }
  }
}
