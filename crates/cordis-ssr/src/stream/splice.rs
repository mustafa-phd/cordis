use super::{
  AttrCollector, check_max_bytes, require_script_nonce, runtime_len,
  walk::{HeadShell, WalkBudget, write_one_elem_attr},
  write_runtime_body,
};
use crate::{
  error::SsrError,
  escape::{escape_attr, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_script_content},
  head::{AttrCollectorMap, DEFAULT_MAX_HEAD_ELEMENTS},
  http::{allowlisted_preload_params, is_same_origin_path, is_valid_http_field_value},
  response::{BootstrapScript, DEFAULT_MAX_OUTPUT_BYTES, NoncePolicy, RenderOptions, is_valid_base64_token},
  sanitize::{AttrKind, classify_attr},
  scan::{Html5Op, Html5Scanner, Html5State, decode_entities, find_doc_markers, for_each_html_attr},
};
#[cfg(feature = "json")]
use crate::{
  escape::{escaped_script_json_len, write_escaped_script_json},
  scan::{find_import_map_insert_pos, leading_charset_meta_end},
};
use cordis_integrity::ascii::push_u64;
use std::{borrow::Cow, prelude::v1::*};

#[inline]
fn non_empty_str(s: Option<&str>) -> Option<&str> {
  s.filter(|s| !s.is_empty())
}
#[cfg(feature = "json")]
#[inline]
fn non_empty_trimmed(s: Option<&str>) -> Option<&str> {
  s.map(str::trim).filter(|s| !s.is_empty())
}
#[inline]
fn canonical_crossorigin(co: &str) -> Option<&'static str> {
  allowlisted_preload_params(None, Some(co)).and_then(|(_, c)| c)
}
fn is_valid_sri_token(token: &str) -> bool {
  token.strip_prefix("sha256-").or_else(|| token.strip_prefix("sha384-")).or_else(|| token.strip_prefix("sha512-")).is_some_and(|b64| is_valid_base64_token(b64, true))
}
fn is_valid_sri_integrity(s: &str) -> bool {
  if s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
    return false;
  }
  let mut count = 0usize;
  for token in s.split_ascii_whitespace() {
    if !is_valid_sri_token(token) {
      return false;
    }
    count += 1;
  }
  count > 0
}
#[cfg(feature = "json")]
fn parse_hex4(b: &[u8]) -> Option<u16> {
  if b.len() < 4 {
    return None;
  }
  let mut v = 0u16;
  for &c in &b[..4] {
    let d = match c {
      b'0'..=b'9' => c - b'0',
      b'a'..=b'f' => c - b'a' + 10,
      b'A'..=b'F' => c - b'A' + 10,
      _ => return None,
    };
    v = (v << 4) | u16::from(d);
  }
  Some(v)
}
#[cfg(feature = "json")]
fn has_valid_json_depth_and_surrogates(s: &str) -> bool {
  let (b, mut i, mut depth, mut in_str) = (s.as_bytes(), 0usize, 0usize, false);
  while i < b.len() {
    if in_str {
      let Some(rel) = memchr::memchr2(b'"', b'\\', &b[i..]) else { return false };
      i += rel;
      if b[i] == b'"' {
        in_str = false;
        i += 1;
      } else if b.get(i + 1) == Some(&b'u') {
        let Some(hi) = parse_hex4(&b[i + 2..]) else { return false };
        if (0xD800..=0xDBFF).contains(&hi) {
          if b.get(i + 6..i + 8) != Some(b"\\u") || !parse_hex4(&b[i + 8..]).is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo)) {
            return false;
          }
          i += 12;
        } else if (0xDC00..=0xDFFF).contains(&hi) {
          return false;
        } else {
          i += 6;
        }
      } else {
        i = i.saturating_add(2);
      }
    } else {
      match b[i] {
        b'"' => in_str = true,
        b'{' | b'[' => {
          depth += 1;
          if depth > crate::value::DEFAULT_MAX_JSON_DEPTH {
            return false;
          }
        }
        b'}' | b']' => depth = depth.saturating_sub(1),
        _ => {}
      }
      i += 1;
    }
  }
  !in_str
}
#[cfg(feature = "json")]
fn is_valid_json_object(s: &str) -> bool {
  struct JsonObjectVisitor;
  impl<'de> serde::de::Visitor<'de> for JsonObjectVisitor {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str("a JSON object")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
      while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
      Ok(())
    }
  }
  let mut de = serde_json::Deserializer::from_str(s);
  serde::Deserializer::deserialize_map(&mut de, JsonObjectVisitor).is_ok() && de.end().is_ok() && has_valid_json_depth_and_surrogates(s)
}
pub(super) type ImportMapSpec<'a> = Option<(&'a str, Option<&'a str>)>;
pub(super) fn write_script(out: &mut String, nonce: Option<&str>, tail: &[&str]) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.extend(tail.iter().copied());
}
#[cfg(feature = "json")]
#[inline]
pub(super) fn resolve_import_map<'a>(opts: Option<&'a RenderOptions>, nonce: Option<&'a str>) -> ImportMapSpec<'a> {
  opts.and_then(|o| non_empty_trimmed(o.import_map.as_deref())).map(|m| (m, nonce))
}
#[cfg(feature = "json")]
#[inline]
pub(super) fn import_map_tag_len(map: &str, nonce: Option<&str>) -> usize {
  escaped_script_json_len(map).saturating_add(34).saturating_add(nonce.map_or(0, |n| n.len().saturating_add(9)))
}
#[cfg(feature = "json")]
pub(super) fn write_import_map_tag(out: &mut String, map: &str, nonce: Option<&str>) {
  write_script(out, nonce, &[" type=\"importmap\">"]);
  write_escaped_script_json(map, out);
  out.push_str("</script>");
}
pub(super) fn tail_scripts_extra(has_island: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>) -> usize {
  let nl = nonce.map_or(0, |n| n.len() + 9);
  let boot = bootstrap.map_or(0, |o| {
    let script_extra = |s: &BootstrapScript, base: usize| {
      s.src.len() + nl + base + s.integrity.as_deref().map_or(0, |i| i.len() + 13) + s.crossorigin.as_deref().map_or(0, |c| if c.trim().is_empty() { 12 } else { c.len() + 15 })
    };
    non_empty_str(o.bootstrap_script_content.as_deref()).map_or(0, |c| c.len() + 17 + nl)
      + o.bootstrap_scripts.iter().map(|s| script_extra(s, 30)).sum::<usize>()
      + o.bootstrap_modules.iter().map(|s| script_extra(s, 44)).sum::<usize>()
  });
  usize::from(has_island) * (runtime_len(true, true) + 17 + nl) + boot
}
pub(super) fn write_bootstrap_scripts(out: &mut String, nonce: Option<&str>, opts: &RenderOptions) {
  if let Some(code) = non_empty_str(opts.bootstrap_script_content.as_deref()) {
    write_script(out, nonce, &[">"]);
    write_escaped_script_content(code, out);
    out.push_str("</script>");
  }
  for (list, attr) in [(&opts.bootstrap_scripts, " src=\""), (&opts.bootstrap_modules, " type=\"module\" src=\"")] {
    for entry in list {
      write_script(out, nonce, &[attr, escape_attr(&entry.src).as_ref(), "\""]);
      if let Some(integrity) = entry.integrity.as_deref() {
        write_attr(out, "integrity", integrity.trim());
      }
      if let Some(co) = entry.crossorigin.as_deref().and_then(canonical_crossorigin) {
        if co.is_empty() {
          out.push_str(" crossorigin");
        } else {
          write_attr(out, "crossorigin", co);
        }
      }
      out.push_str(" async></script>");
    }
  }
}
fn find_closing_tail_start(s: &str, known_root_data: impl FnOnce(usize) -> Option<bool>) -> Option<usize> {
  find_closing_tail_start_with_head(s, None, known_root_data)
}
pub(super) fn find_closing_tail_start_with_head(s: &str, head_prefix: Option<(&HeadShell, &str)>, known_root_data: impl FnOnce(usize) -> Option<bool>) -> Option<usize> {
  let strip_tag = |b: &[u8], tag: &[u8]| {
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).filter(|&e| b[e] == b'>')?;
    let i = b[..end].iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
    let start = i.checked_sub(tag.len() + 2)?;
    (b[start..start + 2] == *b"</" && b[start + 2..i].eq_ignore_ascii_case(tag)).then_some(start)
  };
  let idx = strip_tag(&s.as_bytes()[..strip_tag(s.as_bytes(), b"html")?], b"body")?;
  if let Some(ok) = known_root_data(idx) {
    return ok.then_some(idx);
  }
  let mut scan = Html5Scanner::default();
  match head_prefix {
    Some(((Some(pre), close_tag), head_html)) => {
      scan.apply(Html5Op::FeedRaw(pre));
      scan.apply(Html5Op::FeedRaw(head_html));
      if let Some(tag) = close_tag {
        scan.apply(Html5Op::FeedRaw("</"));
        scan.apply(Html5Op::FeedRaw(tag));
        scan.apply(Html5Op::FeedRaw(">"));
      }
      scan.apply(Html5Op::FeedRaw(&s[..idx]));
    }
    Some(((None, _), head_html)) if !head_html.is_empty() => {
      let head_pos = find_doc_markers(&s[..idx], true, false, false, false).head_close.unwrap_or(0);
      scan.apply(Html5Op::FeedRaw(&s[..head_pos]));
      scan.apply(Html5Op::FeedRaw(head_html));
      scan.apply(Html5Op::FeedRaw(&s[head_pos..idx]));
    }
    _ => scan.apply(Html5Op::FeedRaw(&s[..idx])),
  }
  Html5State::from(&scan).is_root_data.then_some(idx)
}
pub(super) fn write_tpl_open(o: &mut String, id_prefix: &str, user_prefix: &str, id: u64, dup_attr: Option<&str>, suffix: &str) {
  o.reserve(48 + user_prefix.len() * 2 + suffix.len());
  o.extend(["<template id=\"", id_prefix, user_prefix]);
  push_u64(o, id);
  if let Some(attr) = dup_attr {
    o.extend(["\" ", attr, "=\"", user_prefix]);
    push_u64(o, id);
  }
  o.push_str(suffix);
}
pub(super) fn write_swap_rc_call(out: &mut String, id: u64, prefix: &str) {
  out.push_str("$cordisRC(");
  push_u64(out, id);
  if !prefix.is_empty() {
    out.extend([",\"", prefix, "\""]);
  }
  out.push_str(")</script>");
}
pub(super) fn merge_attrs(dst: &mut [AttrCollector; 2], src: [AttrCollector; 2]) {
  for (d, s) in dst.iter_mut().zip(src) {
    if d.entries.is_empty() {
      *d = s;
    } else if !s.entries.is_empty() {
      d.extend(s.entries);
    }
  }
}
const MAX_RAW_ROOT_ATTR_SCAN: usize = DEFAULT_MAX_HEAD_ELEMENTS * 4;
fn render_spliced_root_attrs(raw_span: &str, hoisted: &AttrCollector, base_bytes: usize, max_output_bytes: Option<usize>) -> Result<String, SsrError> {
  let (mut raw_entries, mut scanned) = (AttrCollectorMap::default(), 0usize);
  for_each_html_attr(raw_span, |n, v| {
    scanned += 1;
    if scanned > MAX_RAW_ROOT_ATTR_SCAN {
      return true;
    }
    raw_entries.extend([(Cow::Borrowed(n), Cow::Borrowed(v.unwrap_or("")))]);
    false
  });
  let (hs, mut budget) = (&hoisted.entries, WalkBudget::new(base_bytes, max_output_bytes, None));
  let (mut used, mut out) = (vec![false; hs.len()], String::with_capacity(raw_span.len().saturating_add(hs.iter().map(|(k, v)| k.len() + v.len() + 4).sum())));
  let write_pres = |out: &mut String, b: &mut WalkBudget, name: &str, rv: &str, extra: Option<&str>| {
    if !b.check_bytes(out.len().saturating_add(name.len()).saturating_add(rv.len()).saturating_add(extra.map_or(4, |e| e.len().saturating_add(5)))) {
      return;
    }
    out.extend([" ", name, "=\""]);
    write_escaped_attr_preserving_entities(rv, out);
    if let Some(hv) = extra {
      if !rv.is_empty() && !hv.is_empty() {
        out.push(' ');
      }
      write_escaped_attr(hv, out);
    }
    out.push('"');
    b.check_bytes(out.len());
  };
  for (rn, rv) in &raw_entries.entries {
    let kind = classify_attr(rn);
    if kind == AttrKind::Blocked {
      continue;
    }
    if let Some(hi) = hoisted.find_index(rn) {
      used[hi] = true;
      let (hk, hv) = &hs[hi];
      if rn.as_ref() == "class" {
        write_pres(&mut out, &mut budget, "class", rv, Some(hv))
      } else {
        write_one_elem_attr::<false>(hk, hv, &mut out, 0, &mut budget);
      }
    } else if kind == AttrKind::Normal {
      write_pres(&mut out, &mut budget, rn, rv, None);
    } else {
      write_one_elem_attr::<false>(rn, &decode_entities(rv), &mut out, 0, &mut budget);
    }
    budget.check_err()?;
  }
  for (i, (hk, hv)) in hs.iter().enumerate() {
    if !used[i] {
      write_one_elem_attr::<false>(hk, hv, &mut out, 0, &mut budget);
      budget.check_err()?;
    }
  }
  Ok(out)
}
#[derive(Clone, Copy)]
pub(super) struct DocSplice {
  pub(super) start: usize,
  pub(super) end: usize,
  pub(super) rep_len: usize,
  pub(super) head_range: Option<(usize, usize)>,
}
pub(super) trait SpliceTrack {
  fn on_pre_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_body_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_join_pre(&mut self, _head_base: usize, _head_map_pos: usize, _head_map_len: usize, _body_base: usize) {}
  fn on_final_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_doc_splices(&mut self, _splices: &[DocSplice]) {}
}
impl SpliceTrack for () {}
fn splice_one(src: &str, span: Option<(usize, usize)>, a: &AttrCollector, base: &mut usize, max: Option<usize>) -> Result<Option<(usize, usize, String)>, SsrError> {
  let Some((s, e)) = span else { return Ok(None) };
  let rep = render_spliced_root_attrs(&src[s..e], a, base.saturating_sub(e - s), max)?;
  *base = base.saturating_sub(e - s).saturating_add(rep.len());
  Ok(Some((s, e, rep)))
}
fn splice_html_tracked(s: &mut String, a: &AttrCollector, base: &mut usize, max: Option<usize>, on_splice: impl FnOnce(usize, usize, usize)) -> Result<bool, SsrError> {
  let span = (!a.entries.is_empty()).then(|| find_doc_markers(s, false, true, false, false).html_span).flatten();
  Ok(
    splice_one(s, span, a, base, max)?
      .inspect(|(st, en, rep)| {
        s.replace_range(*st..*en, rep);
        on_splice(*st, *en - *st, rep.len());
      })
      .is_some(),
  )
}
#[derive(Clone, Copy)]
enum SpliceVal<'a> {
  Str(&'a str),
  #[cfg(feature = "json")]
  ImportMap(&'a str, Option<&'a str>),
}
impl SpliceVal<'_> {
  #[inline]
  fn len(self) -> usize {
    match self {
      Self::Str(s) => s.len(),
      #[cfg(feature = "json")]
      Self::ImportMap(m, n) => import_map_tag_len(m, n),
    }
  }
}
#[derive(Clone, Copy)]
struct PendingSplice<'a> {
  start: usize,
  end: usize,
  prio: u8,
  val: SpliceVal<'a>,
  head_range: Option<(usize, usize)>,
}
fn write_splices_sorted(src: &str, splices: &[PendingSplice<'_>], out: &mut String) {
  let mut pos = 0;
  for sp in splices {
    if sp.start >= pos {
      out.push_str(&src[pos..sp.start]);
      match sp.val {
        SpliceVal::Str(rep) => out.push_str(rep),
        #[cfg(feature = "json")]
        SpliceVal::ImportMap(map, nonce) => write_import_map_tag(out, map, nonce),
      }
      pos = sp.end;
    }
  }
  out.push_str(&src[pos..]);
}
fn finish_prefix_splice(mut dst: String, cut: usize, mut prefix: String, prefix_add: usize, extra: usize, fill_prefix: impl FnOnce(&str, &mut String)) -> String {
  let new_len = prefix.len().saturating_add(prefix_add).saturating_add(dst.len().saturating_sub(cut));
  let in_place = dst.len() >= 4096 && cut <= 1024 && dst.capacity() >= new_len.saturating_add(extra);
  prefix.reserve_exact(prefix_add.saturating_add(if in_place { 0 } else { dst.len().saturating_sub(cut).saturating_add(extra) }));
  fill_prefix(&dst[..cut], &mut prefix);
  if in_place {
    dst.replace_range(..cut, &prefix);
    dst
  } else {
    prefix.push_str(&dst[cut..]);
    prefix
  }
}
pub(super) fn apply_doc_splices(post: String, head_html: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>) -> Result<(String, [bool; 2]), SsrError> {
  apply_doc_splices_tracked(post, head_html, attrs, None, extra, max_output_bytes, &mut ())
}
fn apply_doc_splices_tracked<T: SpliceTrack>(
  mut post: String, mut head_html: String, attrs: &[AttrCollector; 2], import_map: ImportMapSpec<'_>, extra: usize, max_output_bytes: Option<usize>, track: &mut T,
) -> Result<(String, [bool; 2]), SsrError> {
  let markers = find_doc_markers(&post, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty(), import_map.is_some());
  let (head_pos, html_span, body_span) = (markers.head_close, markers.html_span, markers.body_span);
  #[cfg(feature = "json")]
  let map_pos = markers.import_map_pos;
  #[cfg(feature = "json")]
  let map_bytes = import_map.map_or(0, |(m, n)| import_map_tag_len(m, n));
  #[cfg(not(feature = "json"))]
  let map_bytes = 0usize;
  let mut base = post.len().saturating_add(head_html.len()).saturating_add(map_bytes);
  let (html_rep, body_rep) = (splice_one(&post, html_span, &attrs[0], &mut base, max_output_bytes)?, splice_one(&post, body_span, &attrs[1], &mut base, max_output_bytes)?);
  let (mut splices, mut n) = ([PendingSplice { start: 0, end: 0, prio: 0, val: SpliceVal::Str(""), head_range: None }; 5], 0);
  if let Some(hp) = head_pos {
    #[cfg(feature = "json")]
    let hsplit = if map_pos == Some(hp) { leading_charset_meta_end(&head_html) } else { 0 };
    #[cfg(not(feature = "json"))]
    let hsplit = 0usize;
    if hsplit > 0 {
      (splices[n], n) = (PendingSplice { start: hp, end: hp, prio: 0, val: SpliceVal::Str(&head_html[..hsplit]), head_range: Some((0, hsplit)) }, n + 1);
    }
    if hsplit < head_html.len() {
      (splices[n], n) = (PendingSplice { start: hp, end: hp, prio: 2, val: SpliceVal::Str(&head_html[hsplit..]), head_range: Some((hsplit, head_html.len())) }, n + 1);
    }
  }
  #[cfg(feature = "json")]
  if let (Some(mp), Some((map, nonce))) = (map_pos, import_map) {
    (splices[n], n) = (PendingSplice { start: mp, end: mp, prio: 1, val: SpliceVal::ImportMap(map, nonce), head_range: None }, n + 1);
  }
  for r in [&html_rep, &body_rep].into_iter().flatten() {
    (splices[n], n) = (PendingSplice { start: r.0, end: r.1, prio: 3, val: SpliceVal::Str(r.2.as_str()), head_range: None }, n + 1);
  }
  let res = if n == 0 {
    post.reserve(extra);
    post
  } else {
    let sl = &mut splices[..n];
    sl.sort_unstable_by_key(|sp| (sp.start, sp.end, sp.prio));
    let mut tracked = [DocSplice { start: 0, end: 0, rep_len: 0, head_range: None }; 5];
    for (dst, sp) in tracked[..n].iter_mut().zip(sl.iter()) {
      *dst = DocSplice { start: sp.start, end: sp.end, rep_len: sp.val.len(), head_range: sp.head_range };
    }
    track.on_doc_splices(&tracked[..n]);
    if n == 1 && import_map.is_none() && head_pos == Some(0) && post.capacity() < post.len() + head_html.len() + extra {
      head_html.reserve_exact(post.len() + extra);
      head_html.push_str(&post);
      head_html
    } else {
      let (new_len, max_end) = sl.iter().fold((post.len(), 0usize), |(nl, me), sp| (nl.saturating_sub(sp.end - sp.start).saturating_add(sp.val.len()), me.max(sp.end)));
      let prefix_add = new_len.saturating_sub(post.len() - max_end);
      finish_prefix_splice(post, max_end, String::new(), prefix_add, extra, |pre, out| write_splices_sorted(pre, sl, out))
    }
  };
  Ok((res, [html_rep.is_some(), body_rep.is_some()]))
}
pub(super) fn write_root_attr_tpls(id: u64, user_prefix: &str, attrs: &[AttrCollector; 2], out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
  for (prefix, a) in [("cordis-ha-", &attrs[0]), ("cordis-ba-", &attrs[1])] {
    if budget.err.is_some() || a.entries.is_empty() {
      continue;
    }
    scratch.clear();
    if !a.entries.iter().all(|(n, v)| write_one_elem_attr::<false>(n, v, scratch, out.len(), budget)) || scratch.is_empty() {
      continue;
    }
    write_tpl_open(out, prefix, user_prefix, id, None, "\"><i");
    out.extend([scratch.as_str(), "></i></template>"]);
    budget.check_bytes(out.len());
  }
}
pub(super) fn assemble_with_root_attrs(
  shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], opts: (ImportMapSpec<'_>, bool, usize, Option<usize>),
) -> Result<(String, [bool; 2]), SsrError> {
  assemble_with_root_attrs_tracked(shell, head_html, body, attrs, opts, &mut ())
}
pub(super) fn assemble_with_root_attrs_tracked<T: SpliceTrack>(
  (pre, close_tag): HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], (import_map, saw_raw, extra, max_output_bytes): (ImportMapSpec<'_>, bool, usize, Option<usize>),
  track: &mut T,
) -> Result<(String, [bool; 2]), SsrError> {
  let Some(mut p) = pre else { return apply_doc_splices_tracked(body, head_html, attrs, import_map, extra, max_output_bytes, track) };
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  #[cfg(feature = "json")]
  let map_len = import_map.map_or(0, |(m, n)| import_map_tag_len(m, n));
  #[cfg(not(feature = "json"))]
  let map_len = {
    let _ = saw_raw;
    0usize
  };
  let mut base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(map_len).saturating_add(body.len());
  let mut hs = splice_html_tracked(&mut p, &attrs[0], &mut base, max_output_bytes, |s, old, new| track.on_pre_splice(s, old, new))?;
  let body_splice = splice_one(&body, (!attrs[1].entries.is_empty()).then(|| find_doc_markers(&body, false, false, true, false).body_span).flatten(), &attrs[1], &mut base, max_output_bytes)?;
  if let Some((s, e, ref rep)) = body_splice {
    track.on_body_splice(s, e - s, rep.len());
  }
  #[cfg(feature = "json")]
  let head_import_map = match import_map {
    Some((map, nonce)) if saw_raw => {
      let pos = find_import_map_insert_pos(&p);
      if pos < p.len() {
        let mut np = String::with_capacity(p.len().saturating_add(map_len));
        np.push_str(&p[..pos]);
        write_import_map_tag(&mut np, map, nonce);
        np.push_str(&p[pos..]);
        p = np;
        track.on_pre_splice(pos, 0, map_len);
        None
      } else {
        Some((map, nonce))
      }
    }
    other => other,
  };
  #[cfg(feature = "json")]
  let (head_map_pos, head_map_len) = if head_import_map.is_some() { (leading_charset_meta_end(&head_html), map_len) } else { (0, 0) };
  #[cfg(not(feature = "json"))]
  let (head_map_pos, head_map_len) = (0usize, 0usize);
  let head_base = p.len();
  track.on_join_pre(head_base, head_map_pos, head_map_len, head_base + head_html.len() + head_map_len + close_len);
  let (bs, (body_cut, body_rep_len)) = (body_splice.is_some(), body_splice.as_ref().map_or((0, 0), |(s, e, r)| (*e, s + r.len())));
  let mut res = finish_prefix_splice(body, body_cut, p, head_html.len() + close_len + head_map_len + body_rep_len, extra, |pre_body, out| {
    #[cfg(feature = "json")]
    if let Some((map, nonce)) = head_import_map {
      out.push_str(&head_html[..head_map_pos]);
      write_import_map_tag(out, map, nonce);
      out.push_str(&head_html[head_map_pos..]);
    } else {
      out.push_str(&head_html);
    }
    #[cfg(not(feature = "json"))]
    out.push_str(&head_html);
    if let Some(tag) = close_tag {
      out.extend(["</", tag, ">"]);
    }
    if let Some((s, _, ref rep)) = body_splice {
      out.extend([&pre_body[..s], rep.as_str()]);
    }
  });
  if !hs {
    let mut res_len = res.len();
    hs = splice_html_tracked(&mut res, &attrs[0], &mut res_len, max_output_bytes, |s, old, new| track.on_final_splice(s, old, new))?;
  }
  Ok((res, [hs, bs]))
}
pub(super) fn validate_bootstrap(opts: &RenderOptions) -> Result<(), SsrError> {
  if !opts.has_bootstrap() {
    return Ok(());
  }
  for entry in opts.bootstrap_scripts.iter().chain(&opts.bootstrap_modules) {
    if !is_same_origin_path(&entry.src) || !is_valid_http_field_value(&entry.src) {
      return Err(SsrError::from(format!("invalid bootstrap script URL: {:?}", entry.src)));
    }
    if let Some(integrity) = entry.integrity.as_deref()
      && !is_valid_sri_integrity(integrity)
    {
      return Err(SsrError::from(format!("invalid bootstrap script integrity: {integrity:?}")));
    }
    if let Some(co) = entry.crossorigin.as_deref()
      && canonical_crossorigin(co).is_none()
    {
      return Err(SsrError::from(format!("invalid bootstrap script crossorigin: {co:?}")));
    }
  }
  #[cfg(feature = "json")]
  if let Some(map) = non_empty_trimmed(opts.import_map.as_deref())
    && !is_valid_json_object(map)
  {
    return Err(SsrError::from("invalid import_map JSON object"));
  }
  require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy).map(|_| ())
}
pub(super) fn maybe_append_tail_scripts(
  html: &mut String, has_island: bool, include_defer: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>, policy: NoncePolicy, verify_html5: bool,
) -> Result<(), SsrError> {
  if !has_island && bootstrap.is_none() {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let mut stack_tail = [0u8; 64];
  let mut stack_len = 0usize;
  let mut heap_tail = None;
  if let Some(idx) = find_closing_tail_start(html, |_| (!verify_html5).then_some(true)) {
    let len = html.len() - idx;
    if len <= stack_tail.len() {
      stack_tail[..len].copy_from_slice(&html.as_bytes()[idx..]);
      stack_len = len;
      html.truncate(idx);
    } else {
      heap_tail = Some(html.split_off(idx));
    }
  }
  if has_island {
    write_script(html, nonce, &[">"]);
    write_runtime_body(html, true, include_defer);
    html.push_str("</script>");
  }
  if let Some(o) = bootstrap {
    write_bootstrap_scripts(html, nonce, o);
  }
  if stack_len > 0 {
    if let Ok(t) = std::str::from_utf8(&stack_tail[..stack_len]) {
      html.push_str(t);
    }
  } else if let Some(tail) = heap_tail {
    html.push_str(&tail);
  }
  Ok(())
}
pub(super) fn assemble_sync_final(
  shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], has_island: bool, opts: Option<&RenderOptions>, saw_raw: bool,
) -> Result<String, SsrError> {
  let (nonce, policy, max_bytes) = opts.map_or((None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES)), |o| (o.nonce.as_deref(), o.nonce_policy, o.max_output_bytes));
  #[cfg(feature = "json")]
  let import_map = {
    let map_opts = opts.filter(|o| o.has_import_map());
    let map_nonce = if map_opts.is_some() { require_script_nonce(nonce, policy)? } else { nonce };
    resolve_import_map(map_opts, map_nonce)
  };
  #[cfg(not(feature = "json"))]
  let import_map = None;
  let boot = opts.filter(|o| o.has_tail_bootstrap());
  let extra = tail_scripts_extra(has_island, boot, nonce);
  let (mut html, _) = assemble_with_root_attrs(shell, head_html, body, attrs, (import_map, saw_raw, extra, max_bytes))?;
  maybe_append_tail_scripts(&mut html, has_island, has_island, boot, nonce, policy, saw_raw)?;
  check_max_bytes(html.len(), max_bytes)?;
  Ok(html)
}
