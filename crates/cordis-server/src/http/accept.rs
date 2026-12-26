use super::{scan_lut_or, trim_http_ows};
use std::borrow::Cow;

const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

// 0 = tchar (non-wildcard), 1 = '*', 2 = invalid
const TCHAR_WC_LUT: [u8; 256] = {
  let (mut t, mut i) = ([2u8; 256], 0usize);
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

cordis_http::fwd_methods! {
  #[inline]
  fn validate_token_and_wc(s: &str) -> Option<bool> => (!s.is_empty()).then(|| { let acc = scan_lut_or(s.as_bytes(), &TCHAR_WC_LUT); ((acc & 2) == 0).then_some((acc & 1) != 0) }).flatten();
  #[inline]
  fn parse_type_subtype(s: &str, allow_wc: bool) -> Option<(&str, &str)> => {
    let (ty, sub) = s.split_once('/')?;
    let (ty_wc, sub_wc) = (validate_token_and_wc(ty)?, validate_token_and_wc(sub)?);
    (!(ty_wc || sub_wc) || (allow_wc && (!ty_wc || (ty == "*" && sub == "*")) && (!sub_wc || sub == "*"))).then_some((ty, sub))
  };
  #[inline]
  fn lower_ascii_cow(s: &str) -> Cow<'_, str> => if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) };
  #[inline(always)]
  fn media_specificity(r_ty: &str, r_sub: &str, c_ty: &str, c_sub: &str) -> Option<u8> => if r_ty == "*" { Some(0) } else if r_sub == "*" && r_ty.eq_ignore_ascii_case(c_ty) { Some(1) } else if r_ty.len() == c_ty.len() && r_sub.len() == c_sub.len() && r_ty.eq_ignore_ascii_case(c_ty) && r_sub.eq_ignore_ascii_case(c_sub) { Some(2) } else { None };
  #[inline]
  fn parse_qvalue(s: &str) -> Option<u16> => match s.as_bytes() {
    b"0" | b"0." => Some(0), b"1" | b"1." => Some(1000),
    [b'0', b'.', a] if a.is_ascii_digit() => Some((a - b'0') as u16 * 100),
    [b'0', b'.', a, b] if a.is_ascii_digit() && b.is_ascii_digit() => Some((a - b'0') as u16 * 100 + (b - b'0') as u16 * 10),
    [b'0', b'.', a, b, c] if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() => Some((a - b'0') as u16 * 100 + (b - b'0') as u16 * 10 + (c - b'0') as u16),
    [b'1', b'.', rest @ ..] if rest.len() <= 3 && rest.iter().all(|&b| b == b'0') => Some(1000),
    _ => None,
  };
}

fn split_unquoted(s: &str, delim: u8) -> impl Iterator<Item = &str> {
  let (bytes, mut pos, mut done) = (s.as_bytes(), 0usize, false);
  std::iter::from_fn(move || {
    if done {
      return None;
    }
    let (start, mut in_q, mut esc) = (pos, false, false);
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

fn unquote_param(v: &str) -> Option<Cow<'_, str>> {
  let Some(rest) = v.strip_prefix('"') else { return cordis_http::is_valid_http_token(v).then_some(Cow::Borrowed(v)) };
  if !cordis_http::is_valid_http_field_value(v) {
    return None;
  }
  let (mut out, mut chars) = (String::with_capacity(rest.len()), rest.chars());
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
  let (mut params, mut q) = (Vec::<MediaParam<'_>>::new(), 1000u16);
  for part in parts.map(trim_http_ows).filter(|p| !p.is_empty()) {
    let (pk, pv) = part.split_once('=')?;
    let (pk, pv) = (trim_http_ows(pk), trim_http_ows(pv));
    if pk.is_empty() || pv.is_empty() || !cordis_http::is_valid_http_token(pk) {
      return None;
    }
    if allow_wc && pk.eq_ignore_ascii_case("q") {
      q = parse_qvalue(pv)?;
      break;
    }
    let (key, val) = (lower_ascii_cow(pk), unquote_param(pv)?);
    if let Some((_, existing)) = params.iter_mut().find(|(ek, _)| ek.as_ref() == key.as_ref()) {
      *existing = val;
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
fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  let Some((head, rest)) = item.split_once(';') else {
    let (ty, sub) = parse_type_subtype(trim_http_ows(item), allow_wc)?;
    return Some(MediaRange { ty, sub, params: None, q: 1000 });
  };
  if allow_wc
    && !rest.as_bytes().contains(&b';')
    && let Some((pk, pv)) = trim_http_ows(rest).split_once('=')
    && trim_http_ows(pk).eq_ignore_ascii_case("q")
  {
    let (ty, sub) = parse_type_subtype(trim_http_ows(head), true)?;
    return Some(MediaRange { ty, sub, params: None, q: parse_qvalue(trim_http_ows(pv))? });
  }
  parse_media_type_full(item, allow_wc)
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

pub fn negotiate_media_type<'a, 'b>(header: Option<&'b str>, offered: &'a [&'a str]) -> Option<&'a str> {
  let first = *offered.first()?;
  let trimmed = match header.map(trim_http_ows) {
    None | Some("") => return Some(first),
    Some("*/*") => return offered.iter().copied().find(|&cand| parse_media_type(cand, false).is_some()),
    Some(t) => t,
  };
  if !trimmed.as_bytes().iter().any(|&b| matches!(b, b',' | b';' | b'"')) {
    let (r_ty, r_sub) = parse_type_subtype(trimmed, true)?;
    let mut best: Option<(&'a str, u8)> = None;
    for &cand in offered {
      let Some(c) = parse_media_type(cand, false) else { continue };
      let Some(base) = media_specificity(r_ty, r_sub, c.ty, c.sub) else { continue };
      if base == 2 {
        return Some(cand);
      }
      if best.is_none_or(|(_, bs)| base > bs) {
        best = Some((cand, base));
      }
    }
    return best.map(|(c, _)| c);
  }
  let (mut saw_non_empty, mut max_r_params, mut stack_ranges, mut stack_len, mut heap_ranges) = (false, 0usize, [const { None::<MediaRange<'_>> }; 8], 0usize, Vec::new());
  let mut feed = |mut it: &mut dyn Iterator<Item = &'b str>| {
    for t in (&mut it).map(trim_http_ows).filter(|t| !t.is_empty()) {
      saw_non_empty = true;
      if stack_len + heap_ranges.len() < MAX_ACCEPT_RANGES
        && let Some(r) = parse_media_type(t, true)
      {
        if let Some(ref ps) = r.params {
          max_r_params = max_r_params.max(ps.len());
        }
        if stack_len < stack_ranges.len() {
          stack_ranges[stack_len] = Some(r);
          stack_len += 1;
        } else {
          heap_ranges.push(r);
        }
      }
    }
  };
  if !trimmed.as_bytes().contains(&b'"') {
    feed(&mut trimmed.split(','));
  } else {
    feed(&mut split_unquoted(trimmed, b','));
  }
  if !saw_non_empty {
    return Some(first);
  }
  let mut best: Option<(&'a str, u16, (u8, usize))> = None;
  for &cand in offered {
    let Some(c) = parse_media_type(cand, false) else { continue };
    let (c_params, mut matched) = (c.params.as_deref().unwrap_or(&[]), None::<((u8, usize), u16)>);
    for r in stack_ranges[..stack_len].iter().flatten().chain(heap_ranges.iter()) {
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

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn parse_encoding_q(r: &str) -> Option<u16> {
  if r.is_empty() {
    return Some(1000);
  }
  r.split(';').find_map(|p| trim_http_ows(p).split_once('=').filter(|(pk, _)| trim_http_ows(pk).eq_ignore_ascii_case("q")).map(|(_, pv)| parse_qvalue(trim_http_ows(pv)))).unwrap_or(Some(1000))
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline(always)]
fn encoding_token_index(k: &str) -> Option<usize> {
  match k.as_bytes() {
    b"zstd" => Some(0),
    b"br" => Some(1),
    b"gzip" | b"x-gzip" => Some(2),
    b"deflate" => Some(3),
    _ if k.eq_ignore_ascii_case("zstd") => Some(0),
    _ if k.eq_ignore_ascii_case("br") => Some(1),
    _ if k.eq_ignore_ascii_case("gzip") || k.eq_ignore_ascii_case("x-gzip") => Some(2),
    _ if k.eq_ignore_ascii_case("deflate") => Some(3),
    _ => None,
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn score_known_encodings(header: &str) -> ([Option<u16>; 4], u16) {
  let (mut scores, mut wc) = ([None::<u16>; 4], 0u16);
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
