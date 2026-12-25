use super::trim_http_ows;
use std::borrow::Cow;

const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

// 0 = tchar (non-wildcard), 1 = '*', 2 = invalid
const TCHAR_WC_LUT: [u8; 256] = {
  let mut t = [2u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b == b'*' {
      t[i] = 1;
    } else if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
      t[i] = 0;
    }
    i += 1;
  }
  t
};

#[inline]
fn validate_token_and_wc(s: &str) -> Option<bool> {
  let bytes = s.as_bytes();
  if bytes.is_empty() {
    return None;
  }
  let mut acc = 0u8;
  let (chunks, rem) = bytes.as_chunks::<4>();
  for c in chunks {
    acc |= TCHAR_WC_LUT[c[0] as usize] | TCHAR_WC_LUT[c[1] as usize] | TCHAR_WC_LUT[c[2] as usize] | TCHAR_WC_LUT[c[3] as usize];
  }
  for &b in rem {
    acc |= TCHAR_WC_LUT[b as usize];
  }
  ((acc & 2) == 0).then_some((acc & 1) != 0)
}

#[inline]
fn parse_type_subtype(s: &str, allow_wc: bool) -> Option<(&str, &str)> {
  let (ty, sub) = s.split_once('/')?;
  let ty_has_wc = validate_token_and_wc(ty)?;
  let sub_has_wc = validate_token_and_wc(sub)?;
  if (ty_has_wc || sub_has_wc) && (!allow_wc || (ty_has_wc && (ty != "*" || sub != "*")) || (sub_has_wc && sub != "*")) {
    return None;
  }
  Some((ty, sub))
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

type MediaParam<'a> = (Cow<'a, str>, Cow<'a, str>);

struct MediaRange<'a> {
  ty: &'a str,
  sub: &'a str,
  params: Option<Box<[MediaParam<'a>]>>,
  q: u16,
}

#[inline]
fn lower_ascii_cow(s: &str) -> Cow<'_, str> {
  if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) }
}

fn parse_media_type_full(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  let mut parts = split_unquoted(item, b';');
  let (ty, sub) = parse_type_subtype(trim_http_ows(parts.next()?), allow_wc)?;
  let (mut params, mut q) = (Vec::<(Cow<'_, str>, Cow<'_, str>)>::new(), 1000u16);
  for part in parts.map(trim_http_ows).filter(|p| !p.is_empty()) {
    let (pk, pv) = part.split_once('=')?;
    let (pk, pv) = (trim_http_ows(pk), trim_http_ows(pv));
    if pk.is_empty() || pv.is_empty() || !cordis_http::is_valid_http_token(pk) {
      return None;
    }
    if allow_wc && pk.len() == 1 && pk.as_bytes()[0].eq_ignore_ascii_case(&b'q') {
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
  let params = if params.is_empty() {
    None
  } else {
    if params.len() > 1 {
      params.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
    }
    Some(params.into_boxed_slice())
  };
  Some(MediaRange { ty, sub, params, q })
}

#[inline]
fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  let Some((head, rest)) = item.split_once(';') else {
    let (ty, sub) = parse_type_subtype(trim_http_ows(item), allow_wc)?;
    return Some(MediaRange { ty, sub, params: None, q: 1000 });
  };
  if allow_wc && !rest.as_bytes().contains(&b';') {
    let r = trim_http_ows(rest);
    if let Some((pk, pv)) = r.split_once('=') {
      let pk = trim_http_ows(pk);
      if pk.len() == 1 && pk.as_bytes()[0].eq_ignore_ascii_case(&b'q') {
        let (ty, sub) = parse_type_subtype(trim_http_ows(head), true)?;
        let q = parse_qvalue(trim_http_ows(pv))?;
        return Some(MediaRange { ty, sub, params: None, q });
      }
    }
  }
  parse_media_type_full(item, allow_wc)
}

fn params_subset_sorted(need: &[(Cow<'_, str>, Cow<'_, str>)], have: &[(Cow<'_, str>, Cow<'_, str>)]) -> bool {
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

pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str> {
  let first = *offered.first()?;
  let Some(raw) = header else { return Some(first) };
  let trimmed = trim_http_ows(raw);
  if trimmed.is_empty() {
    return Some(first);
  }
  if trimmed == "*/*" {
    return offered.iter().copied().find(|&cand| parse_media_type(cand, false).is_some());
  }
  if !trimmed.as_bytes().iter().any(|&b| matches!(b, b',' | b';' | b'"')) {
    let (r_ty, r_sub) = parse_type_subtype(trimmed, true)?;
    let mut best: Option<(&'a str, u8)> = None;
    for &cand in offered {
      let Some(c) = parse_media_type(cand, false) else { continue };
      let base = if r_ty == "*" {
        0u8
      } else if r_sub == "*" && r_ty.eq_ignore_ascii_case(c.ty) {
        1u8
      } else if r_ty.len() == c.ty.len() && r_sub.len() == c.sub.len() && r_ty.eq_ignore_ascii_case(c.ty) && r_sub.eq_ignore_ascii_case(c.sub) {
        return Some(cand);
      } else {
        continue;
      };
      if best.is_none_or(|(_, bs)| base > bs) {
        best = Some((cand, base));
      }
    }
    return best.map(|(c, _)| c);
  }
  let (mut saw_non_empty, mut max_r_params, mut stack_ranges, mut stack_len, mut heap_ranges) = (false, 0usize, [const { None::<MediaRange<'_>> }; 8], 0usize, Vec::<MediaRange<'_>>::new());
  #[inline(always)]
  fn push_media_range<'h>(
    t: &'h str, saw_non_empty: &mut bool, max_r_params: &mut usize, stack_ranges: &mut [Option<MediaRange<'h>>; 8], stack_len: &mut usize, heap_ranges: &mut Vec<MediaRange<'h>>,
  ) {
    let t = trim_http_ows(t);
    if t.is_empty() {
      return;
    }
    *saw_non_empty = true;
    let total = *stack_len + heap_ranges.len();
    if total < MAX_ACCEPT_RANGES
      && let Some(r) = parse_media_type(t, true)
    {
      if let Some(ref ps) = r.params {
        *max_r_params = (*max_r_params).max(ps.len());
      }
      if *stack_len < stack_ranges.len() {
        stack_ranges[*stack_len] = Some(r);
        *stack_len += 1;
      } else {
        heap_ranges.push(r);
      }
    }
  }
  if !trimmed.as_bytes().contains(&b'"') {
    for t in trimmed.split(',') {
      push_media_range(t, &mut saw_non_empty, &mut max_r_params, &mut stack_ranges, &mut stack_len, &mut heap_ranges);
    }
  } else {
    for t in split_unquoted(trimmed, b',') {
      push_media_range(t, &mut saw_non_empty, &mut max_r_params, &mut stack_ranges, &mut stack_len, &mut heap_ranges);
    }
  }
  if !saw_non_empty {
    return Some(first);
  }
  let mut best: Option<(&'a str, u16, (u8, usize))> = None;
  for &cand in offered {
    let Some(c) = parse_media_type(cand, false) else { continue };
    let c_params = c.params.as_deref().unwrap_or(&[]);
    let mut matched: Option<((u8, usize), u16)> = None;
    for r in stack_ranges[..stack_len].iter().flatten().chain(heap_ranges.iter()) {
      let base = if r.ty == "*" {
        0u8
      } else if r.sub == "*" && r.ty.eq_ignore_ascii_case(c.ty) {
        1u8
      } else if r.ty.len() == c.ty.len() && r.sub.len() == c.sub.len() && r.ty.eq_ignore_ascii_case(c.ty) && r.sub.eq_ignore_ascii_case(c.sub) {
        2u8
      } else {
        continue;
      };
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

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn parse_encoding_q(r: &str) -> Option<u16> {
  if r.is_empty() {
    return Some(1000);
  }
  if !r.contains(';') {
    let (pk, pv) = match trim_http_ows(r).split_once('=') {
      Some(kv) => kv,
      None => return Some(1000),
    };
    let pk = trim_http_ows(pk);
    return if pk.len() == 1 && pk.as_bytes()[0].eq_ignore_ascii_case(&b'q') { parse_qvalue(trim_http_ows(pv)) } else { Some(1000) };
  }
  match r.split(';').find_map(|p| {
    let (pk, pv) = trim_http_ows(p).split_once('=')?;
    let pk = trim_http_ows(pk);
    (pk.len() == 1 && pk.as_bytes()[0].eq_ignore_ascii_case(&b'q')).then(|| parse_qvalue(trim_http_ows(pv)))
  }) {
    Some(Some(v)) => Some(v),
    Some(None) => None,
    None => Some(1000),
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
#[inline]
fn parse_accept_encoding_items(header: &str) -> impl Iterator<Item = (&str, u16)> {
  header.split(',').filter_map(|item| {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = trim_http_ows(k);
    if k.is_empty() {
      return None;
    }
    Some((k, parse_encoding_q(r)?))
  })
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub(super) fn negotiate_compression_encoding(header: Option<&str>, offered: &[crate::protocol::CompressionEncoding]) -> Option<crate::protocol::CompressionEncoding> {
  use crate::protocol::CompressionEncoding;
  let raw = header.filter(|_| !offered.is_empty())?;
  if !raw.as_bytes().contains(&b';') {
    let mut mask = 0u8;
    for item in raw.split(',') {
      let k = trim_http_ows(item);
      match k.as_bytes() {
        b"*" => mask |= 0b1111,
        b"zstd" => mask |= 1 << 0,
        b"br" => mask |= 1 << 1,
        b"gzip" | b"x-gzip" => mask |= 1 << 2,
        b"deflate" => mask |= 1 << 3,
        _ => match k.len() {
          4 if k.eq_ignore_ascii_case("zstd") => mask |= 1 << 0,
          2 if k.eq_ignore_ascii_case("br") => mask |= 1 << 1,
          4 if k.eq_ignore_ascii_case("gzip") => mask |= 1 << 2,
          6 if k.eq_ignore_ascii_case("x-gzip") => mask |= 1 << 2,
          7 if k.eq_ignore_ascii_case("deflate") => mask |= 1 << 3,
          _ => {}
        },
      }
    }
    if mask == 0 {
      return None;
    }
    for &enc in offered {
      let bit = match enc {
        CompressionEncoding::Zstd => 1 << 0,
        CompressionEncoding::Br => 1 << 1,
        CompressionEncoding::Gzip => 1 << 2,
        CompressionEncoding::Deflate => 1 << 3,
      };
      if (mask & bit) != 0 {
        return Some(enc);
      }
    }
    return None;
  }
  let (mut scores, mut wc) = ([None::<u16>; 4], 0u16);
  for (k, q) in parse_accept_encoding_items(raw) {
    let idx = match k.len() {
      1 if k == "*" => {
        wc = wc.max(q);
        continue;
      }
      4 if k.eq_ignore_ascii_case("zstd") => 0,
      2 if k.eq_ignore_ascii_case("br") => 1,
      4 if k.eq_ignore_ascii_case("gzip") => 2,
      6 if k.eq_ignore_ascii_case("x-gzip") => 2,
      7 if k.eq_ignore_ascii_case("deflate") => 3,
      _ => continue,
    };
    scores[idx] = Some(scores[idx].map_or(q, |m| m.max(q)));
  }
  let mut best: Option<(CompressionEncoding, u16)> = None;
  for &enc in offered {
    let idx = match enc {
      CompressionEncoding::Zstd => 0,
      CompressionEncoding::Br => 1,
      CompressionEncoding::Gzip => 2,
      CompressionEncoding::Deflate => 3,
    };
    let q = scores[idx].unwrap_or(wc);
    if q > 0 && best.is_none_or(|(_, bq)| q > bq) {
      best = Some((enc, q));
    }
  }
  best.map(|x| x.0)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
fn score_encodings(header: &str, targets: &[&str], scores: &mut [Option<u16>]) -> u16 {
  #[inline]
  fn norm(e: &str) -> &str {
    if e.len() == 6 && e.eq_ignore_ascii_case("x-gzip") { "gzip" } else { e }
  }
  let mut wc = 0u16;
  for (k, q) in parse_accept_encoding_items(header) {
    let k = norm(k);
    if k == "*" {
      wc = wc.max(q);
    } else {
      for (slot, &t) in scores.iter_mut().zip(targets) {
        if k.len() == t.len() && k.eq_ignore_ascii_case(t) {
          *slot = Some(slot.map_or(q, |m| m.max(q)));
        }
      }
    }
  }
  wc
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn encoding_q_triple(header: &str, a: &str, b: &str, c: &str) -> (u16, u16, u16) {
  let mut scores = [None; 3];
  let wc = score_encodings(header, &[a, b, c], &mut scores);
  (scores[0].unwrap_or(wc), scores[1].unwrap_or(wc), scores[2].unwrap_or(wc))
}
