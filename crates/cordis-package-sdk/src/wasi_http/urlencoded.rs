use alloc::{borrow::Cow, string::String, vec::Vec};
use cordis_integrity::HEX_NIBBLE_LUT;
#[cfg(feature = "std")]
use {super::HttpError, alloc::format};

pub const MAX_URLENCODED_BYTES: usize = 256 * 1024;
pub const MAX_URLENCODED_PAIRS: usize = 1_024;
const URLENCODED_HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(super) fn decode_urlencoded_component(input: &[u8]) -> Cow<'_, str> {
  if !input.iter().any(|&b| b == b'+' || b == b'%') {
    return match core::str::from_utf8(input) {
      Ok(s) => Cow::Borrowed(s),
      Err(_) => String::from_utf8_lossy(input),
    };
  }
  let (mut out, mut i) = (Vec::with_capacity(input.len()), 0usize);
  while i < input.len() {
    match input[i] {
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < input.len() => {
        let (hi, lo) = (HEX_NIBBLE_LUT[input[i + 1] as usize], HEX_NIBBLE_LUT[input[i + 2] as usize]);
        if (hi | lo) < 16 {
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
  match String::from_utf8(out) {
    Ok(s) => Cow::Owned(s),
    Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
  }
}

pub(super) fn parse_urlencoded_pairs(input: &[u8]) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
  let bounded = &input[..input.len().min(MAX_URLENCODED_BYTES)];
  bounded.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).take(MAX_URLENCODED_PAIRS).map(|seg| match seg.iter().position(|&b| b == b'=') {
    Some(eq) => (decode_urlencoded_component(&seg[..eq]), decode_urlencoded_component(&seg[eq + 1..])),
    None => (decode_urlencoded_component(seg), Cow::Borrowed("")),
  })
}

fn encode_urlencoded_component(s: &str, out: &mut String) {
  for &b in s.as_bytes() {
    match b {
      b' ' => out.push('+'),
      b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => out.push(b as char),
      _ => {
        out.push('%');
        out.push(URLENCODED_HEX_UPPER[(b >> 4) as usize] as char);
        out.push(URLENCODED_HEX_UPPER[(b & 0x0F) as usize] as char);
      }
    }
  }
}

pub(super) fn encode_urlencoded_pairs<I, K, V>(pairs: I) -> String
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut out = String::new();
  for (k, v) in pairs {
    if !out.is_empty() {
      out.push('&');
    }
    encode_urlencoded_component(k.as_ref(), &mut out);
    out.push('=');
    encode_urlencoded_component(v.as_ref(), &mut out);
  }
  out
}

#[cfg(feature = "std")]
pub(super) fn validate_urlencoded_input(bytes: &[u8]) -> Result<(), HttpError> {
  if bytes.len() > MAX_URLENCODED_BYTES {
    return Err(HttpError::UrlEncoded(format!("URL-encoded payload ({} bytes) exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)", bytes.len())));
  }
  let pairs = bytes.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).take(MAX_URLENCODED_PAIRS + 1).count();
  if pairs > MAX_URLENCODED_PAIRS {
    return Err(HttpError::UrlEncoded(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
  }
  Ok(())
}
