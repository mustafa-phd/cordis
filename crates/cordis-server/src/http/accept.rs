use mime::Mime;

const MAX_ACCEPT_RANGES: usize = 64;
const MAX_MEDIA_PARAMS: usize = 16;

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

fn unquote_param(v: &str) -> Option<String> {
  let Some(rest) = v.strip_prefix('"') else { return cordis_http::is_valid_http_token(v).then(|| v.to_owned()) };
  if !cordis_http::is_valid_http_field_value(v) {
    return None;
  }
  let (mut out, mut chars) = (String::with_capacity(rest.len()), rest.chars());
  while let Some(c) = chars.next() {
    match c {
      '\\' => out.push(chars.next()?),
      '"' => return chars.next().is_none().then_some(out),
      _ => out.push(c),
    }
  }
  None
}

struct MediaRange {
  mime: Mime,
  params: Vec<(String, String)>,
  q: f32,
}

fn parse_media_type(item: &str, allow_wc: bool) -> Option<MediaRange> {
  let mut parts = split_unquoted(item, b';');
  let mime: Mime = parts.next()?.trim().parse().ok()?;
  let (ty, sub) = (mime.type_().as_str(), mime.subtype().as_str());
  if (allow_wc && ty == "*" && sub != "*") || (!allow_wc && (ty == "*" || sub == "*")) {
    return None;
  }
  let (mut params, mut q) = (Vec::<(String, String)>::new(), 1.0f32);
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
    let (key, val) = (pk.to_ascii_lowercase(), unquote_param(pv)?);
    if let Some((_, existing)) = params.iter_mut().find(|(ek, _)| *ek == key) {
      *existing = val;
    } else if params.len() < MAX_MEDIA_PARAMS {
      params.push((key, val));
    } else {
      return None;
    }
  }
  params.sort_unstable_by(|a, b| a.0.cmp(&b.0));
  Some(MediaRange { mime, params, q })
}

fn params_subset_sorted(need: &[(String, String)], have: &[(String, String)]) -> bool {
  let mut j = 0usize;
  for (rk, rv) in need {
    while j < have.len() && have[j].0 < *rk {
      j += 1;
    }
    if j >= have.len() || have[j].0 != *rk || have[j].1 != *rv {
      return false;
    }
    j += 1;
  }
  true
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
      let base = match (r.mime.type_().as_str(), r.mime.subtype().as_str()) {
        ("*", _) => 0u8,
        (ty, "*") if ty == c.mime.type_().as_str() => 1u8,
        (ty, sub) if ty == c.mime.type_().as_str() && sub == c.mime.subtype().as_str() => 2u8,
        _ => continue,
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
fn score_encodings(header: &str, targets: &[&str], scores: &mut [Option<f32>]) -> f32 {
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
    let q = match r.split(';').find_map(|p| {
      let (pk, pv) = p.trim().split_once('=')?;
      pk.trim().eq_ignore_ascii_case("q").then(|| parse_qvalue(pv.trim()))
    }) {
      Some(Some(v)) => v,
      Some(None) => continue,
      None => 1.0,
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
  let mut scores = vec![None::<f32>; encodings.len()];
  let wc = score_encodings(raw, encodings, &mut scores);
  encodings
    .iter()
    .copied()
    .zip(scores)
    .filter_map(|(c, m)| {
      let q = m.unwrap_or(wc);
      (q > 0.0).then_some((c, q))
    })
    .reduce(|a, b| if b.1 > a.1 { b } else { a })
    .map(|x| x.0)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn encoding_q_pair(header: &str, a: &str, b: &str) -> (f32, f32) {
  let mut scores = [None; 2];
  let wc = score_encodings(header, &[a, b], &mut scores);
  (scores[0].unwrap_or(wc), scores[1].unwrap_or(wc))
}
