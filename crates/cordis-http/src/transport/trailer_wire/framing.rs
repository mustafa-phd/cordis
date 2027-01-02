use crate::headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token};
use ntex::util::BytesMut as NtexBytesMut;

pub(in crate::transport) const INTERNAL_TRAILER_ID_HEADER: &str = "x-cordis-internal-trailer-id";
pub(in crate::transport) const INTERNAL_CONNECT_ID_HEADER: &str = "x-cordis-internal-connect-id";
pub(super) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(super) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(super) const MAX_TRAILER_HEADERS: usize = 256;
pub(super) const MAX_TRAILER_SECTION_BYTES: usize = 64 * 1024;
const H2_MAX_FRAME_SIZE: usize = 16_384;

#[derive(Debug, Clone, Copy)]
pub(super) struct H2FrameHeader {
  pub(super) len: usize,
  pub(super) ftype: u8,
  pub(super) flags: u8,
  pub(super) stream_id: u32,
}

#[inline]
pub(super) fn parse_h2_frame_header(hdr: &[u8; 9]) -> H2FrameHeader {
  let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
  H2FrameHeader { len, ftype: hdr[3], flags: hdr[4], stream_id: u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]) }
}

pub(in crate::transport) fn parse_trailer_id(raw: &str) -> Option<u128> {
  let s = raw.trim();
  if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  u128::from_str_radix(s, 16).ok().filter(|&id| id != 0)
}

fn encode_hpack_len(out: &mut Vec<u8>, len: usize) {
  if len < 127 {
    out.push(len as u8);
  } else {
    out.push(127);
    let mut rem = len - 127;
    while rem >= 128 {
      out.push(((rem & 0x7F) as u8) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

pub(super) fn encode_h2_trailers_block(trailers: &HttpHeaders) -> Vec<u8> {
  let mut block = Vec::with_capacity(trailers.len().saturating_mul(32));
  for (name, value) in trailers.iter() {
    if !is_valid_http_token(name) || !is_valid_http_field_value(value) {
      continue;
    }
    // RFC 7541 §6.2.2: Literal Header Field without Indexing — New Name (does not mutate dynamic table).
    block.push(0x00);
    encode_hpack_len(&mut block, name.len());
    block.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
    encode_hpack_len(&mut block, value.len());
    block.extend_from_slice(value.as_bytes());
  }
  block
}

pub(super) fn write_h2_trailer_frames(dst: &mut ntex::util::BytePages, stream_id: u32, block: &[u8]) {
  let sid = stream_id & 0x7FFF_FFFF;
  let total_chunks = block.len().div_ceil(H2_MAX_FRAME_SIZE).max(1);
  for (idx, chunk) in block.chunks(H2_MAX_FRAME_SIZE).enumerate() {
    let is_first = idx == 0;
    let is_last = idx + 1 == total_chunks;
    let ftype: u8 = if is_first { 0x01 } else { 0x09 }; // HEADERS or CONTINUATION
    let mut flags: u8 = 0;
    if is_first {
      flags |= 0x01; // END_STREAM
    }
    if is_last {
      flags |= 0x04; // END_HEADERS
    }
    let len = chunk.len();
    let hdr =
      [((len >> 16) & 0xFF) as u8, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8, ftype, flags, ((sid >> 24) & 0x7F) as u8, ((sid >> 16) & 0xFF) as u8, ((sid >> 8) & 0xFF) as u8, (sid & 0xFF) as u8];
    dst.put_slices(&[&hdr, chunk]);
  }
}

pub(super) fn write_h1_trailers(dst: &mut ntex::util::BytePages, trailers: &HttpHeaders) {
  for (name, value) in trailers.iter() {
    if !is_valid_http_token(name) || !is_valid_http_field_value(value) {
      continue;
    }
    dst.put_slices(&[name.as_bytes(), b": ", value.as_bytes(), b"\r\n"]);
  }
}

fn append_internal_id_line(dst: &mut NtexBytesMut, name: &str, mut id: u128) {
  let mut hex = [0u8; 32];
  for i in (0..32).rev() {
    hex[i] = cordis_integrity::HEX_LOWER[(id & 0xf) as usize];
    id >>= 4;
  }
  dst.extend_from_slice(name.as_bytes());
  dst.extend_from_slice(b": ");
  dst.extend_from_slice(&hex);
  dst.extend_from_slice(b"\r\n");
}

pub(super) fn write_head_with_internal_ids(dst: &mut NtexBytesMut, head: &[u8], trailer_id: Option<u128>, connect_id: Option<u128>, has_spoof: bool) {
  let Some(end) = head.len().checked_sub(2) else {
    dst.extend_from_slice(head);
    return;
  };
  if !has_spoof {
    dst.extend_from_slice(&head[..end]);
  } else {
    let trailer_needle = INTERNAL_TRAILER_ID_HEADER.as_bytes();
    let connect_needle = INTERNAL_CONNECT_ID_HEADER.as_bytes();
    let mut pos = 0usize;
    if let Some(first_lf) = memchr::memchr(b'\n', &head[..end]) {
      dst.extend_from_slice(&head[..=first_lf]);
      pos = first_lf + 1;
    }
    while pos < end {
      let line_end = memchr::memchr(b'\n', &head[pos..end]).map_or(end, |i| pos + i + 1);
      let line = &head[pos..line_end];
      let is_spoof = (line.len() > trailer_needle.len() && line[..trailer_needle.len()].eq_ignore_ascii_case(trailer_needle) && line[trailer_needle.len()] == b':')
        || (line.len() > connect_needle.len() && line[..connect_needle.len()].eq_ignore_ascii_case(connect_needle) && line[connect_needle.len()] == b':');
      if !is_spoof {
        dst.extend_from_slice(line);
      }
      pos = line_end;
    }
  }
  if let Some(id) = trailer_id {
    append_internal_id_line(dst, INTERNAL_TRAILER_ID_HEADER, id);
  }
  if let Some(id) = connect_id {
    append_internal_id_line(dst, INTERNAL_CONNECT_ID_HEADER, id);
  }
  dst.extend_from_slice(b"\r\n");
}
