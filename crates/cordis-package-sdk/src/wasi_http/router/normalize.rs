use super::super::Request;
use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

pub(in super::super) fn percent_decode(input: &str, plus_as_space: bool) -> String {
  let bytes = input.as_bytes();
  if !bytes.iter().any(|&b| b == b'%' || (plus_as_space && b == b'+')) {
    return String::from(input);
  }
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'+' if plus_as_space => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < bytes.len() => {
        if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn push_canonical_segment(out: &mut String, seg: &str) {
  if !seg.as_bytes().iter().any(|&b| matches!(b, b'%' | b'?' | b'#')) {
    out.push_str(seg);
    return;
  }
  for ch in seg.chars() {
    match ch {
      '%' => out.push_str("%25"),
      '?' => out.push_str("%3F"),
      '#' => out.push_str("%23"),
      _ => out.push(ch),
    }
  }
}

pub(super) fn canonical_segment(seg: &str) -> Cow<'_, str> {
  if !seg.as_bytes().iter().any(|&b| matches!(b, b'%' | b'?' | b'#')) {
    return Cow::Borrowed(seg);
  }
  let mut out = String::with_capacity(seg.len() + 2);
  push_canonical_segment(&mut out, seg);
  Cow::Owned(out)
}

pub(super) fn canonical_static_path(segs: &[&str]) -> Box<str> {
  if segs.is_empty() {
    return Box::from("/");
  }
  let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
  let mut out = String::with_capacity(cap);
  for seg in segs {
    out.push('/');
    push_canonical_segment(&mut out, seg);
  }
  out.into_boxed_str()
}

#[inline]
fn is_clean_path(path: &str) -> bool {
  let bytes = path.as_bytes();
  if bytes.is_empty() || bytes[0] != b'/' {
    return false;
  }
  if bytes.len() == 1 {
    return true;
  }
  if bytes[bytes.len() - 1] == b'/' {
    return false;
  }
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'%' | 0 | b'\\' => return false,
      b'/' => {
        let next = i + 1;
        if next < bytes.len() {
          if bytes[next] == b'/' {
            return false;
          }
          if bytes[next] == b'.' {
            let after_dot = next + 1;
            if after_dot == bytes.len() || bytes[after_dot] == b'/' {
              return false;
            }
            if bytes[after_dot] == b'.' && (after_dot + 1 == bytes.len() || bytes[after_dot + 1] == b'/') {
              return false;
            }
          }
        }
      }
      _ => {}
    }
    i += 1;
  }
  true
}

fn decode_path_segment(raw: &str) -> Result<Cow<'_, str>, ()> {
  let bytes = raw.as_bytes();
  if !bytes.contains(&b'%') {
    if bytes.iter().any(|&b| b == 0 || b == b'\\') {
      return Err(());
    }
    return Ok(Cow::Borrowed(raw));
  }
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      0 | b'\\' => return Err(()),
      b'%' => {
        if i + 2 >= bytes.len() {
          return Err(());
        }
        let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
          return Err(());
        };
        let decoded = (hi << 4) | lo;
        match decoded {
          0 | b'/' | b'\\' => return Err(()),
          b'?' => out.extend_from_slice(b"%3F"),
          b'#' => out.extend_from_slice(b"%23"),
          b'%' => out.extend_from_slice(b"%25"),
          _ => out.push(decoded),
        }
        i += 3;
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8(out).map(Cow::Owned).map_err(|_| ())
}

#[cold]
fn normalize_path_slow(path: &str) -> Result<String, ()> {
  let mut segs: Vec<Cow<'_, str>> = Vec::new();
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let decoded = decode_path_segment(raw)?;
    match decoded.as_ref() {
      "." => {}
      ".." => {
        if segs.pop().is_none() {
          return Err(());
        }
      }
      _ => segs.push(decoded),
    }
  }
  if segs.is_empty() {
    return Ok(String::from("/"));
  }
  let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
  let mut out = String::with_capacity(cap);
  for seg in &segs {
    out.push('/');
    out.push_str(seg);
  }
  Ok(out)
}

#[inline]
pub(super) fn normalize_request_in_place<B>(req: &mut Request<B>) -> Result<(), ()> {
  let raw_path = req.path();
  if is_clean_path(raw_path) {
    return Ok(());
  }
  let raw_len = raw_path.len();
  let mut normalized = normalize_path_slow(raw_path)?;
  if raw_len < req.path_with_query.len() {
    normalized.push_str(&req.path_with_query[raw_len..]);
  }
  req.path_with_query = normalized;
  Ok(())
}
