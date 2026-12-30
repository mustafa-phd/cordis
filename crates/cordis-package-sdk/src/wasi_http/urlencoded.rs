use super::HttpError;
use alloc::{borrow::Cow, format, string::String};

pub const MAX_URLENCODED_BYTES: usize = 256 * 1024;
pub const MAX_URLENCODED_PAIRS: usize = 1_024;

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

pub(super) fn parse_urlencoded_pairs(input: &[u8]) -> Result<impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>, HttpError> {
  validate_urlencoded_input(input)?;
  Ok(form_urlencoded::parse(input))
}

pub(super) fn encode_urlencoded_pairs<I, K, V>(pairs: I) -> Result<String, HttpError>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut ser = form_urlencoded::Serializer::new(String::new());
  let (mut count, mut min_bytes) = (0usize, 0usize);
  for (k, v) in pairs {
    let (k, v) = (k.as_ref(), v.as_ref());
    count += 1;
    if count > MAX_URLENCODED_PAIRS {
      return Err(HttpError::UrlEncoded(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
    }
    min_bytes = min_bytes.saturating_add(k.len()).saturating_add(v.len()).saturating_add(1 + usize::from(count > 1));
    if min_bytes > MAX_URLENCODED_BYTES {
      return Err(HttpError::UrlEncoded(format!("URL-encoded payload exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)")));
    }
    ser.append_pair(k, v);
  }
  let encoded = ser.finish();
  validate_urlencoded_input(encoded.as_bytes())?;
  Ok(encoded)
}
