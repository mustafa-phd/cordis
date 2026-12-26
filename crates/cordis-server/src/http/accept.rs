use super::{scan_lut_or, trim_http_ows};
use std::borrow::Cow;

const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

// 0 = tchar (non-wildcard), 1 = '*', 2 = invalid
const TCHAR_WC_LUT: [u8; 256] = {
  let mut t = [2u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = if b == b'*' {
      1
    } else if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
      0
    } else {
      2
    };
    i += 1;
  }
  t
};

type MediaParam<'a> = (Cow<'a, str>, Cow<'a, str>);
struct MediaRange<'a> {
  ty: &'a str,
  sub: &'a str,
  params: Option<Box<[MediaParam<'a>]>>,
  q: u16,
}

#[inline]
fn validate_token_and_wc(s: &str) -> Option<bool> {
  (!s.is_empty())
    .then(|| {
      let acc = scan_lut_or(s.as_bytes(), &TCHAR_WC_LUT);
      ((acc & 2) == 0).then_some((acc & 1) != 0)
    })
    .flatten()
}

#[inline]
fn parse_type_subtype(s: &str, allow_wc: bool) -> Option<(&str, &str)> {
  let (ty, sub) = s.split_once('/')?;
  let ty_wc = validate_token_and_wc(ty)?;
  let sub_wc = validate_token_and_wc(sub)?;
  (!(ty_wc || sub_wc) || (allow_wc && (!ty_wc || (ty == "*" && sub == "*")) && (!sub_wc || sub == "*"))).then_some((ty, sub))
}

#[inline]
fn lower_ascii_cow(s: &str) -> Cow<'_, str> {
  if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) }
}

#[inline(always)]
fn media_specificity(r_ty: &str, r_sub: &str, c_ty: &str, c_sub: &str) -> Option<u8> {
  if r_ty.as_bytes() == b"*" {
    Some(0)
  } else if r_ty.len() == c_ty.len() && r_ty.eq_ignore_ascii_case(c_ty) {
    if r_sub.as_bytes() == b"*" {
      Some(1)
    } else if r_sub.len() == c_sub.len() && r_sub.eq_ignore_ascii_case(c_sub) {
      Some(2)
    } else {
      None
    }
  } else {
    None
  }
}

#[inline]
fn parse_qvalue(s: &str) -> Option<u16> {
  match s.as_bytes() {
    b"0" | b"0." => Some(0),
    b"1" | b"1." => Some(1000),
    [b'0', b'.', a] if a.is_ascii_digit() => Some((a - b'0') as u16 * 100),
    [b'0', b'.', a, b] if a.is_ascii_digit() && b.is_ascii_digit() => Some((a - b'0') as u16 * 100 + (b - b'0') as u16 * 10),
    [b'0', b'.', a, b, c] if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() => Some((a - b'0') as u16 * 100 + (b - b'0') as u16 * 10 + (c - b'0') as u16),
    [b'1', b'.', rest @ ..] if rest.len() <= 3 && rest.iter().all(|&b| b == b'0') => Some(1000),
    _ => None,
  }
}

fn split_unquoted(s: &str, delim: u8) -> impl Iterator<Item = &str> {
  let bytes = s.as_bytes();
  let mut pos = 0usize;
  let mut done = false;
  std::iter::from_fn(move || {
    if done {
      return None;
    }
    let start = pos;
    let mut in_q = false;
    let mut esc = false;
    while pos < bytes.len() {
      match (in_q, esc, bytes[pos]) {
        (true, true, _) => esc = false,
        (true, false, b'\\') => esc = true,
        (true, false, b'"') => in_q = false,
        (false, _, b'"') => in_q = true,
        (false, _, b) if b == delim => {
          let part = &s[start..pos];
          pos += 1;
          return Some(part);
        }
        _ => {}
      }
      pos += 1;
    }
    done = true;
    Some(&s[start..])
  })
}

#[inline]
fn try_parse_simple_range(item: &str) -> Option<Option<(&str, &str, u16)>> {
  let Some((head, rest)) = item.split_once(';') else {
    return Some(parse_type_subtype(trim_http_ows(item), true).map(|(ty, sub)| (ty, sub, 1000)));
  };
  if rest.as_bytes().contains(&b';') {
    return None;
  }
  let (pk, pv) = trim_http_ows(rest).split_once('=')?;
  if !trim_http_ows(pk).eq_ignore_ascii_case("q") {
    return None;
  }
  Some(parse_type_subtype(trim_http_ows(head), true).and_then(|(ty, sub)| parse_qvalue(trim_http_ows(pv)).map(|q| (ty, sub, q))))
}

fn params_subset_sorted(need: &[MediaParam<'_>], have: &[MediaParam<'_>]) -> bool {
  let mut j = 0usize;
  for (rk, rv) in need {
    while j < have.len() && have[j].0.as_ref() < rk.as_ref() {
      j += 1;
    }
    if j >= have.len() || have[j].0.as_ref() != rk.as_ref() || have[j].1.as_ref() != rv.as_ref() {
      return false;
    }
    j += 1;
  }
  true
}

fn unquote_param(v: &str) -> Option<Cow<'_, str>> {
  let Some(rest) = v.strip_prefix('"') else {
    return cordis_http::is_valid_http_token(v).then_some(Cow::Borrowed(v));
  };
  if !cordis_http::is_valid_http_field_value(v) {
    return None;
  }
  let mut out = String::with_capacity(rest.len());
  let mut chars = rest.chars();
  while let Some(c) = chars.next() {
    match c {
      '\\' => out.push(chars.next()?),
      '"' => return chars.next().is_none().then_some(Cow::Owned(out)),
      _ => out.push(c),
    }
  }
  None
}

fn parse_media_type_full(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  let mut parts = split_unquoted(item, b';');
  let (ty, sub) = parse_type_subtype(trim_http_ows(parts.next()?), allow_wc)?;
  let mut params = Vec::<MediaParam<'_>>::new();
  let mut q = 1000u16;
  for part in parts.map(trim_http_ows).filter(|p| !p.is_empty()) {
    let (pk, pv) = part.split_once('=')?;
    let pk = trim_http_ows(pk);
    let pv = trim_http_ows(pv);
    if pk.is_empty() || pv.is_empty() || !cordis_http::is_valid_http_token(pk) {
      return None;
    }
    if allow_wc && pk.eq_ignore_ascii_case("q") {
      q = parse_qvalue(pv)?;
      break;
    }
    let key = lower_ascii_cow(pk);
    let val = unquote_param(pv)?;
    if let Some((_, ex)) = params.iter_mut().find(|(ek, _)| ek.as_ref() == key.as_ref()) {
      *ex = val;
    } else if params.len() < MAX_MEDIA_PARAMS {
      params.push((key, val));
    } else {
      return None;
    }
  }
  let params = (!params.is_empty()).then(|| {
    if params.len() > 1 {
      params.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
    }
    params.into_boxed_slice()
  });
  Some(MediaRange { ty, sub, params, q })
}

#[inline]
fn match_simple_ranges<'a>(ranges: &[(&str, &str, u16)], offered: &'a [&'a str]) -> Option<&'a str> {
  let mut best: Option<(&'a str, u16, u8)> = None;
  for &cand in offered {
    let (c_ty, c_sub) = if cand.as_bytes().contains(&b';') {
      let Some(c) = parse_media_type_full(cand, false) else { continue };
      (c.ty, c.sub)
    } else {
      let Some(pair) = parse_type_subtype(trim_http_ows(cand), false) else { continue };
      pair
    };
    let mut matched: Option<(u8, u16)> = None;
    for &(r_ty, r_sub, r_q) in ranges {
      let Some(base) = media_specificity(r_ty, r_sub, c_ty, c_sub) else { continue };
      if matched.is_none_or(|(ms, mq)| base > ms || (base == ms && r_q > mq)) {
        matched = Some((base, r_q));
        if base == 2 && r_q == 1000 {
          return Some(cand);
        }
      }
    }
    if let Some((spec, q)) = matched
      && q > 0
      && best.is_none_or(|(_, bq, bs)| q > bq || (q == bq && spec > bs))
    {
      best = Some((cand, q, spec));
    }
  }
  best.map(|(c, _, _)| c)
}

#[cold]
fn negotiate_media_type_full<'a, 'b>(trimmed: &'b str, first: &'a str, offered: &'a [&'a str]) -> Option<&'a str> {
  let mut saw_non_empty = false;
  let mut max_r_params = 0usize;
  let mut ranges = Vec::<MediaRange<'b>>::with_capacity(8);
  let push_item = |t: &'b str| {
    let t = trim_http_ows(t);
    if !t.is_empty() {
      saw_non_empty = true;
      if ranges.len() < MAX_ACCEPT_RANGES
        && let Some(r) = parse_media_type_full(t, true)
      {
        if let Some(ref ps) = r.params {
          max_r_params = max_r_params.max(ps.len());
        }
        ranges.push(r);
      }
    }
  };
  if trimmed.as_bytes().contains(&b'"') {
    split_unquoted(trimmed, b',').for_each(push_item);
  } else {
    trimmed.split(',').for_each(push_item);
  }
  if !saw_non_empty {
    return Some(first);
  }
  let mut best: Option<(&'a str, u16, (u8, usize))> = None;
  for &cand in offered {
    let Some(c) = parse_media_type_full(cand, false) else { continue };
    let c_params = c.params.as_deref().unwrap_or(&[]);
    let mut matched = None::<((u8, usize), u16)>;
    for r in &ranges {
      let Some(base) = media_specificity(r.ty, r.sub, c.ty, c.sub) else { continue };
      let r_params = r.params.as_deref().unwrap_or(&[]);
      if matched.is_some_and(|((ms, _), _)| ms > base) || (!r_params.is_empty() && !params_subset_sorted(r_params, c_params)) {
        continue;
      }
      let spec = (base, r_params.len());
      if matched.is_none_or(|(ms, mq)| spec > ms || (spec == ms && r.q > mq)) {
        matched = Some((spec, r.q));
        if max_r_params == 0 && base == 2 && r.q == 1000 {
          break;
        }
      }
    }
    if let Some((spec, q)) = matched
      && q > 0
      && best.is_none_or(|(_, bq, bs)| q > bq || (q == bq && spec > bs))
    {
      if max_r_params == 0 && q == 1000 && spec.0 == 2 {
        return Some(cand);
      }
      best = Some((cand, q, spec));
    }
  }
  best.map(|(cand, _, _)| cand)
}

pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str> {
  let first = *offered.first()?;
  let trimmed = match header.map(trim_http_ows) {
    None | Some("") => return Some(first),
    Some("*/*") => {
      return offered.iter().copied().find(|&c| if c.as_bytes().contains(&b';') { parse_media_type_full(c, false).is_some() } else { parse_type_subtype(trim_http_ows(c), false).is_some() });
    }
    Some(t) => t,
  };
  let tb = trimmed.as_bytes();
  if !tb.contains(&b',') && !tb.contains(&b';') && !tb.contains(&b'"') {
    let (r_ty, r_sub) = parse_type_subtype(trimmed, true)?;
    return match_simple_ranges(&[(r_ty, r_sub, 1000)], offered);
  }
  if !tb.contains(&b'"') {
    let mut buf = [("", "", 0u16); 16];
    let mut len = 0usize;
    let mut saw_non_empty = false;
    let mut simple = true;
    for t in trimmed.split(',').map(trim_http_ows).filter(|t| !t.is_empty()) {
      saw_non_empty = true;
      match (len < buf.len()).then(|| try_parse_simple_range(t)).flatten() {
        Some(Some(r)) => {
          buf[len] = r;
          len += 1;
        }
        Some(None) => {}
        None => {
          simple = false;
          break;
        }
      }
    }
    if simple {
      return if !saw_non_empty { Some(first) } else { match_simple_ranges(&buf[..len], offered) };
    }
  }
  negotiate_media_type_full(trimmed, first, offered)
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn parse_encoding_q(r: &str) -> Option<u16> {
  if r.is_empty() {
    Some(1000)
  } else {
    r.split(';').find_map(|p| trim_http_ows(p).split_once('=').filter(|(pk, _)| trim_http_ows(pk).eq_ignore_ascii_case("q")).map(|(_, pv)| parse_qvalue(trim_http_ows(pv)))).unwrap_or(Some(1000))
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline(always)]
fn encoding_token_index(k: &str) -> Option<usize> {
  match k.as_bytes() {
    b if b.len() == 2 && (b == b"br" || b.eq_ignore_ascii_case(b"br")) => Some(1),
    b if b.len() == 4 && (b == b"zstd" || b.eq_ignore_ascii_case(b"zstd")) => Some(0),
    b if b.len() == 4 && (b == b"gzip" || b.eq_ignore_ascii_case(b"gzip")) => Some(2),
    b if b.len() == 6 && (b == b"x-gzip" || b.eq_ignore_ascii_case(b"x-gzip")) => Some(2),
    b if b.len() == 7 && (b == b"deflate" || b.eq_ignore_ascii_case(b"deflate")) => Some(3),
    _ => None,
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn score_known_encodings(header: &str) -> ([Option<u16>; 4], u16) {
  let mut scores = [None::<u16>; 4];
  let mut wc = 0u16;
  for item in header.split(',') {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = trim_http_ows(k);
    if k.is_empty() {
      continue;
    }
    let Some(q) = parse_encoding_q(r) else { continue };
    if k == "*" {
      wc = wc.max(q);
    } else if let Some(idx) = encoding_token_index(k) {
      scores[idx] = Some(scores[idx].map_or(q, |m| m.max(q)));
    }
  }
  (scores, wc)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub(super) fn negotiate_compression_encoding(header: Option<&str>, offered: &[crate::protocol::CompressionEncoding]) -> Option<crate::protocol::CompressionEncoding> {
  use crate::protocol::CompressionEncoding::*;
  let idx = |enc| match enc {
    Zstd => 0,
    Br => 1,
    Gzip => 2,
    Deflate => 3,
  };
  let raw = header.filter(|_| !offered.is_empty())?;
  if !raw.as_bytes().contains(&b';') {
    let mask = raw.split(',').fold(0u8, |m, item| match trim_http_ows(item) {
      "*" => m | 0b1111,
      k => encoding_token_index(k).map_or(m, |i| m | (1 << i)),
    });
    return (mask != 0).then(|| offered.iter().copied().find(|&enc| (mask & (1 << idx(enc))) != 0)).flatten();
  }
  let (scores, wc) = score_known_encodings(raw);
  offered
    .iter()
    .copied()
    .filter_map(|enc| {
      let q = scores[idx(enc)].unwrap_or(wc);
      (q > 0).then_some((enc, q))
    })
    .fold(None, |best, (e, q)| if best.is_none_or(|(_, bq)| q > bq) { Some((e, q)) } else { best })
    .map(|x| x.0)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn encoding_q_triple(header: &str, a: &str, b: &str, c: &str) -> (u16, u16, u16) {
  let (scores, wc) = score_known_encodings(header);
  let q = |tok: &str| encoding_token_index(tok).and_then(|i| scores[i]).unwrap_or(wc);
  (q(a), q(b), q(c))
}
