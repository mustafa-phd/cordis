use cordis_http::is_valid_http_token;
use std::borrow::Cow;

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
  let Some(rest) = v.strip_prefix('"') else { return is_valid_http_token(v).then_some(Cow::Borrowed(v)) };
  if !cordis_http::is_valid_http_field_value(v) {
    return None;
  }
  let (mut buf, mut chars) = (String::new(), rest.char_indices());
  while let Some((i, ch)) = chars.next() {
    match ch {
      '\\' => {
        let (_, esc) = chars.next()?;
        if buf.is_empty() {
          buf.push_str(&rest[..i]);
        }
        buf.push(esc);
      }
      '"' => return chars.next().is_none().then(|| if buf.is_empty() { Cow::Borrowed(&rest[..i]) } else { Cow::Owned(buf) }),
      _ if !buf.is_empty() => buf.push(ch),
      _ => {}
    }
  }
  None
}
struct MediaRange<'a> {
  ty: Cow<'a, str>,
  sub: Cow<'a, str>,
  params: Vec<(Cow<'a, str>, Cow<'a, str>)>,
  q: f32,
}
const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

fn ascii_lower_cow(s: &str) -> Cow<'_, str> {
  if s.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(s.to_ascii_lowercase()) } else { Cow::Borrowed(s) }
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
fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange<'_>> {
  let mut parts = split_unquoted(item, b';');
  let (ty, sub) = parts.next()?.trim().split_once('/')?;
  if ty.is_empty() || sub.is_empty() || !is_valid_http_token(ty) || !is_valid_http_token(sub) || (allow_wc && ty == "*" && sub != "*") || (!allow_wc && (ty == "*" || sub == "*")) {
    return None;
  }
  let (mut params, mut q) = (Vec::<(Cow<'_, str>, Cow<'_, str>)>::new(), 1.0f32);
  for part in parts.map(str::trim).filter(|p| !p.is_empty()) {
    let (pk, pv) = part.split_once('=')?;
    let (pk, pv) = (pk.trim(), pv.trim());
    if pk.is_empty() || pv.is_empty() || !is_valid_http_token(pk) {
      return None;
    }
    if allow_wc && pk.eq_ignore_ascii_case("q") {
      q = parse_qvalue(pv)?;
      break;
    }
    let (key, val) = (ascii_lower_cow(pk), unquote_param(pv)?);
    if let Some((_, existing)) = params.iter_mut().find(|(k, _)| k.as_ref() == key.as_ref()) {
      *existing = val;
    } else if params.len() < MAX_MEDIA_PARAMS {
      params.push((key, val));
    } else {
      return None;
    }
  }
  params.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
  Some(MediaRange { ty: ascii_lower_cow(ty), sub: ascii_lower_cow(sub), params, q })
}
fn consider_range(r: &MediaRange<'_>, c: &MediaRange<'_>, base: u8, matched: &mut Option<((u8, usize), f32)>) {
  if matched.is_some_and(|((ms, _), _)| ms > base) || (!r.params.is_empty() && !params_subset_sorted(&r.params, &c.params)) {
    return;
  }
  let spec = (base, r.params.len());
  if matched.is_none_or(|(ms, mq)| spec > ms || (spec == ms && r.q > mq)) {
    *matched = Some((spec, r.q));
  }
}
pub fn negotiate_media_type<'a>(header: Option<&str>, offered: &'a [&'a str]) -> Option<&'a str> {
  let first = *offered.first()?;
  let Some(raw) = header else { return Some(first) };
  let (mut saw_non_empty, mut ranges) = (false, Vec::new());
  for t in split_unquoted(raw, b',').map(str::trim).filter(|t| !t.is_empty()) {
    saw_non_empty = true;
    if ranges.len() < MAX_ACCEPT_RANGES
      && let Some(r) = parse_media_type(t, true)
    {
      ranges.push(r);
    }
  }
  if !saw_non_empty {
    return Some(first);
  }
  let mut best: Option<(&'a str, f32, (u8, usize))> = None;
  for &cand in offered {
    let Some(c) = parse_media_type(cand, false) else { continue };
    let mut matched: Option<((u8, usize), f32)> = None;
    for r in &ranges {
      let base = match (r.ty.as_ref(), r.sub.as_ref()) {
        ("*", _) => 0u8,
        (ty, "*") if ty == c.ty.as_ref() => 1u8,
        (ty, sub) if ty == c.ty.as_ref() && sub == c.sub.as_ref() => 2u8,
        _ => continue,
      };
      consider_range(r, &c, base, &mut matched);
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
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub(super) fn negotiate_encodings<'a>(header: Option<&str>, encodings: &'a [&'a str]) -> Option<&'a str> {
  let raw = header.filter(|_| !encodings.is_empty())?;
  let mut matched = vec![None::<f32>; encodings.len()];
  let mut wc = 0.0f32;
  parse_encoding_items(raw, |k, q| {
    if k == "*" {
      wc = wc.max(q);
    } else {
      for (i, &c) in encodings.iter().enumerate() {
        if k.eq_ignore_ascii_case(norm_enc(c)) {
          matched[i] = Some(matched[i].map_or(q, |m| m.max(q)));
        }
      }
    }
  });
  encodings
    .iter()
    .copied()
    .zip(matched)
    .filter_map(|(c, m)| {
      let q = m.unwrap_or(wc);
      (q > 0.0).then_some((c, q))
    })
    .reduce(|a, b| if b.1 > a.1 { b } else { a })
    .map(|x| x.0)
}

fn parse_qvalue(s: &str) -> Option<f32> {
  match s {
    "0" => Some(0.0),
    "1" => Some(1.0),
    _ if let Some(f) = s.strip_prefix("0.") => (f.len() <= 3 && f.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten(),
    _ if let Some(f) = s.strip_prefix("1.") => (f.len() <= 3 && f.bytes().all(|b| b == b'0')).then_some(1.0),
    _ => None,
  }
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
fn norm_enc(e: &str) -> &str {
  if e.eq_ignore_ascii_case("x-gzip") { "gzip" } else { e }
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "compression", feature = "static-files")))]
fn parse_encoding_items(header: &str, mut on_item: impl FnMut(&str, f32)) {
  for item in header.split(',') {
    let (k, r) = item.split_once(';').unwrap_or((item, ""));
    let k = k.trim();
    if k.is_empty() {
      continue;
    }
    let q = match r.split(';').find_map(|p| {
      let (pk, pv) = p.trim().split_once('=')?;
      pk.trim().eq_ignore_ascii_case("q").then(|| parse_qvalue(pv.trim()))
    }) {
      Some(Some(v)) => v,
      Some(None) => continue,
      None => 1.0,
    };
    on_item(norm_enc(k), q);
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn encoding_q_pair(header: &str, a: &str, b: &str) -> (f32, f32) {
  let (mut qa, mut qb, mut wc) = (None::<f32>, None::<f32>, 0.0f32);
  parse_encoding_items(header, |k, q| {
    if k == "*" {
      wc = wc.max(q);
    } else if k.eq_ignore_ascii_case(a) {
      qa = Some(qa.map_or(q, |m| m.max(q)));
    } else if k.eq_ignore_ascii_case(b) {
      qb = Some(qb.map_or(q, |m| m.max(q)));
    }
  });
  (qa.unwrap_or(wc), qb.unwrap_or(wc))
}
