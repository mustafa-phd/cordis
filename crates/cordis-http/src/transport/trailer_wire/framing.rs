use crate::headers::{HttpHeaders, is_valid_http_field_value, is_valid_http_token};
use ntex::util::BytesMut as NtexBytesMut;

pub(in crate::transport) const INTERNAL_TRAILER_ID_HEADER: &str = "x-cordis-internal-trailer-id";
pub(super) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(super) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(super) const MAX_TRAILER_HEADERS: usize = 256;
pub(super) const MAX_TRAILER_SECTION_BYTES: usize = 64 * 1024;
const H2_MAX_FRAME_SIZE: usize = 16_384;

pub(in crate::transport) fn parse_trailer_id(raw: &str) -> Option<u128> {
  let s = raw.trim();
  if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  u128::from_str_radix(s, 16).ok().filter(|&id| id != 0)
}

fn parse_content_length(value: &[u8]) -> Option<u64> {
  cordis_integrity::parse_ascii_u64(std::str::from_utf8(value).ok()?.trim().as_bytes())
}

pub(super) fn parse_headers_grow<'a, T>(mut run: impl for<'b> FnMut(&'b mut [httparse::Header<'a>]) -> Result<httparse::Status<T>, httparse::Error>) -> Result<httparse::Status<T>, httparse::Error> {
  let mut stack = [httparse::EMPTY_HEADER; 64];
  let res = run(&mut stack);
  bail_if!(!matches!(res, Err(httparse::Error::TooManyHeaders)), res);
  let mut cap = 128usize;
  loop {
    let mut heap = vec![httparse::EMPTY_HEADER; cap];
    match run(&mut heap) {
      Err(httparse::Error::TooManyHeaders) if cap < 1024 => cap = (cap * 2).min(1024),
      res => return res,
    }
  }
}

pub(super) fn scan_h1_framing(headers: &[httparse::Header<'_>]) -> Result<(Option<u64>, bool), ()> {
  let (mut cl, mut chunked) = (None::<u64>, false);
  for h in headers {
    if h.name.eq_ignore_ascii_case("content-length") {
      let n = parse_content_length(h.value).ok_or(())?;
      if cl.replace(n).is_some() || chunked {
        return Err(());
      }
    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
      let v = std::str::from_utf8(h.value).map_err(|_| ())?.trim();
      if chunked || !v.eq_ignore_ascii_case("chunked") || cl.is_some() {
        return Err(());
      }
      chunked = true;
    }
  }
  Ok((cl, chunked))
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

fn format_trailer_id_line(mut id: u128, buf: &mut [u8; INTERNAL_TRAILER_ID_HEADER.len() + 36]) -> &[u8] {
  const PREFIX_LEN: usize = INTERNAL_TRAILER_ID_HEADER.len() + 2;
  buf[..INTERNAL_TRAILER_ID_HEADER.len()].copy_from_slice(INTERNAL_TRAILER_ID_HEADER.as_bytes());
  buf[INTERNAL_TRAILER_ID_HEADER.len()..PREFIX_LEN].copy_from_slice(b": ");
  for i in (PREFIX_LEN..PREFIX_LEN + 32).rev() {
    buf[i] = cordis_integrity::HEX_LOWER[(id & 0xf) as usize];
    id >>= 4;
  }
  buf[PREFIX_LEN + 32..PREFIX_LEN + 34].copy_from_slice(b"\r\n");
  buf
}

pub(super) fn write_head_with_trailer_id(dst: &mut NtexBytesMut, head: &[u8], id: u128) {
  let Some(end) = head.len().checked_sub(2) else {
    dst.extend_from_slice(head);
    return;
  };
  let mut id_buf = [0u8; INTERNAL_TRAILER_ID_HEADER.len() + 36];
  let id_line = format_trailer_id_line(id, &mut id_buf);
  let needle = INTERNAL_TRAILER_ID_HEADER.as_bytes();
  let has_spoof = head[..end].windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle));
  if !has_spoof {
    dst.extend_from_slice(&head[..end]);
    dst.extend_from_slice(id_line);
    dst.extend_from_slice(b"\r\n");
    return;
  }
  let mut pos = 0usize;
  if let Some(first_lf) = memchr::memchr(b'\n', &head[..end]) {
    dst.extend_from_slice(&head[..=first_lf]);
    pos = first_lf + 1;
  }
  while pos < end {
    let line_end = memchr::memchr(b'\n', &head[pos..end]).map_or(end, |i| pos + i + 1);
    let line = &head[pos..line_end];
    let is_spoof = line.len() > needle.len() && line[..needle.len()].eq_ignore_ascii_case(needle) && line[needle.len()] == b':';
    if !is_spoof {
      dst.extend_from_slice(line);
    }
    pos = line_end;
  }
  dst.extend_from_slice(id_line);
  dst.extend_from_slice(b"\r\n");
}

pub(super) fn append_read_slice(dst: &mut NtexBytesMut, data: &[u8]) {
  if !data.is_empty() {
    dst.extend_from_slice(data);
  }
}

pub(super) fn move_read_bytes(src: NtexBytesMut, dst: &mut NtexBytesMut) {
  if src.is_empty() {
    return;
  }
  if dst.is_empty() {
    *dst = src;
  } else {
    dst.extend_from_slice(&src);
  }
}
