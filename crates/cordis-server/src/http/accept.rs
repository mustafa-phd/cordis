use mime as _;
use std::borrow::Cow;

const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

// Matches mime::Mime restricted name characters plus '*' for wildcards.
const MIME_CHAR_LUT: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = 0usize;
  while b < 256 {
    t[b] = matches!(b as u8, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-' | b'*');
    b += 1;
  }
  t
};

#[inline]
fn is_valid_mime_part(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| MIME_CHAR_LUT[b as usize])
}

#[inline]
fn parse_type_subtype(s: &str, allow_wc: bool) -> Option<(&str, &str)> {
  let (ty, sub) = s.split_once('/')?;
  if !is_valid_mime_part(ty) || !is_valid_mime_part(sub) {
    return None;
  }
  if allow_wc {
    if ty == "*" && sub != "*" {
      return None;
    }
  } else if ty == "*" || sub == "*" {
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

struct MediaRange<'a> {
  ty: &'a str,
  sub: &'a str,
  params: Vec<(Cow<'a, str>, Cow<'a, str>)>,
  q: f32,
}

#[inline]
fn lower_ascii_cow(s: &str) -> Cow<'_, str> {
  if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) }
}

fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  if !item.as_bytes().contains(&b';') {
    let (ty, sub) = parse_type_subtype(item.trim(), allow_wc)?;
    return Some(MediaRange { ty, sub, params: Vec::new(), q: 1.0 });
  }
  let mut parts = split_unquoted(item, b';');
  let (ty, sub) = parse_type_subtype(parts.next()?.trim(), allow_wc)?;
  let (mut params, mut q) = (Vec::<(Cow<'_, str>, Cow<'_, str>)>::new(), 1.0f32);
  for part in parts.map(str::trim).filter(|p| !p.is_empty()) {
    let (pk, pv) = part.split_once('=')?;
    let (pk, pv) = (pk.trim(), pv.trim());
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
  if params.len() > 1 {
    params.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
  }
  Some(MediaRange { ty, sub, params, q })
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
  let (mut saw_non_empty, mut stack_ranges, mut stack_len, mut heap_ranges) = (false, [const { None::<MediaRange<'_>> }; 8], 0usize, Vec::<MediaRange<'_>>::new());
  for t in split_unquoted(raw, b',').map(str::trim).filter(|t| !t.is_empty()) {
    saw_non_empty = true;
    let total = stack_len + heap_ranges.len();
    if total < MAX_ACCEPT_RANGES
      && let Some(r) = parse_media_type(t, true)
    {
      if stack_len < stack_ranges.len() {
        stack_ranges[stack_len] = Some(r);
        stack_len += 1;
      } else {
        heap_ranges.push(r);
      }
    }
  }
  if !saw_non_empty {
    return Some(first);
  }
  let mut best: Option<(&'a str, f32, (u8, usize))> = None;
  for &cand in offered {
    let Some(c) = parse_media_type(cand, false) else { continue };
    let mut matched: Option<((u8, usize), f32)> = None;
    for r in stack_ranges[..stack_len].iter().flatten().chain(heap_ranges.iter()) {
      let base = if r.ty == "*" {
        0u8
      } else if r.sub == "*" && r.ty.eq_ignore_ascii_case(c.ty) {
        1u8
      } else if r.ty.eq_ignore_ascii_case(c.ty) && r.sub.eq_ignore_ascii_case(c.sub) {
        2u8
      } else {
        continue;
      };
      if matched.is_some_and(|((ms, _), _)| ms > base) || (!r.params.is_empty() && !params_subset_sorted(&r.params, &c.params)) {
        continue;
      }
      let spec = (base, r.params.len());
      if matched.is_none_or(|(ms, mq)| spec > ms || (spec == ms && r.q > mq)) {
        matched = Some((spec, r.q));
      }
    }
    if let Some((spec, q)) = matched
      && q > 0.0
      && best.is_none_or(|(_, bq, bs)| q > bq || (q == bq && spec > bs))
    {
      best = Some((cand, q, spec));
    }
  }
  best.map(|(cand, _, _)| cand)
}

#[inline]
fn parse_qvalue(s: &str) -> Option<f32> {
  match s.as_bytes() {
    b"0" => Some(0.0),
    b"1" => Some(1.0),
    [b'0', b'.', rest @ ..] if rest.len() <= 3 => {
      let mut n = 0u32;
      let mut scale = 1.0f32;
      for &b in rest {
        if !b.is_ascii_digit() {
          return None;
        }
        n = n * 10 + (b - b'0') as u32;
        scale *= 0.1;
      }
      Some(n as f32 * scale)
    }
    [b'1', b'.', rest @ ..] if rest.len() <= 3 && rest.iter().all(|&b| b == b'0') => Some(1.0),
    _ => None,
  }
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
fn score_encodings(header: &str, targets: &[&str], scores: &mut [Option<f32>]) -> f32 {
  #[inline]
  fn norm(e: &str) -> &str {
    if e.eq_ignore_ascii_case("x-gzip") { "gzip" } else { e }
  }
  let mut wc = 0.0f32;
  for item in header.split(',') {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = k.trim();
    if k.is_empty() {
      continue;
    }
    let q = if r.is_empty() {
      1.0
    } else {
      match r.split(';').find_map(|p| {
        let (pk, pv) = p.trim().split_once('=')?;
        pk.trim().eq_ignore_ascii_case("q").then(|| parse_qvalue(pv.trim()))
      }) {
        Some(Some(v)) => v,
        Some(None) => continue,
        None => 1.0,
      }
    };
    let k = norm(k);
    if k == "*" {
      wc = wc.max(q);
    } else {
      for (slot, &t) in scores.iter_mut().zip(targets) {
        if k.eq_ignore_ascii_case(norm(t)) {
          *slot = Some(slot.map_or(q, |m| m.max(q)));
        }
      }
    }
  }
  wc
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub(super) fn negotiate_encodings<'a>(header: Option<&str>, encodings: &'a [&'a str]) -> Option<&'a str> {
  let raw = header.filter(|_| !encodings.is_empty())?;
  let mut stack_scores = [None::<f32>; 8];
  let mut heap_scores;
  let scores: &mut [Option<f32>] = if encodings.len() <= stack_scores.len() {
    &mut stack_scores[..encodings.len()]
  } else {
    heap_scores = vec![None::<f32>; encodings.len()];
    &mut heap_scores
  };
  let wc = score_encodings(raw, encodings, scores);
  let mut best: Option<(&'a str, f32)> = None;
  for (&c, &m) in encodings.iter().zip(scores.iter()) {
    let q = m.unwrap_or(wc);
    if q > 0.0 && best.is_none_or(|(_, bq)| q > bq) {
      best = Some((c, q));
    }
  }
  best.map(|x| x.0)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn encoding_q_pair(header: &str, a: &str, b: &str) -> (f32, f32) {
  let mut scores = [None; 2];
  let wc = score_encodings(header, &[a, b], &mut scores);
  (scores[0].unwrap_or(wc), scores[1].unwrap_or(wc))
}
