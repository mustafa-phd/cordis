use super::{
  ISLAND_RUNTIME_BODY, check_max_bytes,
  walk::{HeadShell, WalkBudget, write_one_elem_attr},
};
use crate::{
  error::SsrError,
  escape::{escape_attr, first_mask_offset, has_zero_byte, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_script_content},
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS},
  http::{is_same_origin_path, is_valid_http_field_value},
  response::{DEFAULT_MAX_OUTPUT_BYTES, NoncePolicy, RenderOptions, require_script_nonce},
  sanitize::{AttrKind, classify_attr},
  scan::{decode_entities, find_doc_markers, for_each_html_attr},
};
use cordis_integrity::ascii::push_u64;
use std::{borrow::Cow, prelude::v1::*};

#[inline]
fn non_empty_str(s: Option<&str>) -> Option<&str> {
  s.filter(|s| !s.is_empty())
}
pub(super) fn write_script(out: &mut String, nonce: Option<&str>, tail: &[&str]) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.extend(tail.iter().copied());
}
pub(super) fn tail_scripts_extra(has_island: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>) -> usize {
  let nl = nonce.map_or(0, |n| n.len() + 9);
  let boot = bootstrap.map_or(0, |o| {
    non_empty_str(o.bootstrap_script_content.as_deref()).map_or(0, |c| c.len() + 17 + nl)
      + o.bootstrap_scripts.iter().map(|s| s.len() + nl + 30).sum::<usize>()
      + o.bootstrap_modules.iter().map(|s| s.len() + nl + 44).sum::<usize>()
  });
  usize::from(has_island) * (ISLAND_RUNTIME_BODY.len() + 17 + nl) + boot
}
pub(super) fn write_bootstrap_scripts(out: &mut String, nonce: Option<&str>, opts: &RenderOptions) {
  if let Some(code) = non_empty_str(opts.bootstrap_script_content.as_deref()) {
    write_script(out, nonce, &[">"]);
    write_escaped_script_content(code, out);
    out.push_str("</script>");
  }
  for (list, attr) in [(&opts.bootstrap_scripts, " src=\""), (&opts.bootstrap_modules, " type=\"module\" src=\"")] {
    for src in list {
      write_script(out, nonce, &[attr, escape_attr(src).as_ref(), "\" async></script>"]);
    }
  }
}
pub(super) fn find_closing_tail_start(s: &str) -> Option<usize> {
  let strip_tag = |b: &[u8], tag: &[u8]| {
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).filter(|&e| b[e] == b'>')?;
    let i = b[..end].iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
    let start = i.checked_sub(tag.len() + 2)?;
    (b[start..start + 2] == *b"</" && b[start + 2..i].eq_ignore_ascii_case(tag)).then_some(start)
  };
  strip_tag(&s.as_bytes()[..strip_tag(s.as_bytes(), b"html")?], b"body")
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
const HEX: &[u8; 16] = b"0123456789abcdef";
#[inline(always)]
const fn swar_js_mask(w: u64) -> u64 {
  has_zero_byte(w & 0xE0E0_E0E0_E0E0_E0E0)
    | has_zero_byte((w & 0xFBFB_FBFB_FBFB_FBFB) ^ 0x2222_2222_2222_2222)
    | has_zero_byte((w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C)
    | has_zero_byte(w ^ 0x5C5C_5C5C_5C5C_5C5C)
    | has_zero_byte(w ^ 0xE2E2_E2E2_E2E2_E2E2)
}
#[inline(always)]
fn simd_js_dirty_16(chunk: &[u8; 16]) -> bool {
  let mut acc = [0u8; 16];
  for i in 0..16 {
    let c = chunk[i];
    acc[i] = u8::from(((c & 0xE0) == 0) | ((c & 0xFB) == 0x22) | ((c & 0xFD) == 0x3C) | (c == b'\\') | (c == 0xE2));
  }
  acc != [0u8; 16]
}
#[inline(always)]
fn find_js_escape(b: &[u8]) -> Option<usize> {
  let (chunks16, rem16) = b.as_chunks::<16>();
  let mut base = 0usize;
  for chunk in chunks16 {
    if simd_js_dirty_16(chunk) {
      let lo = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
      let m_lo = swar_js_mask(lo);
      if m_lo != 0 {
        return Some(base + first_mask_offset(m_lo));
      }
      let hi = u64::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15]]);
      let m_hi = swar_js_mask(hi);
      if m_hi != 0 {
        return Some(base + 8 + first_mask_offset(m_hi));
      }
    }
    base += 16;
  }
  let (chunks8, rem8) = rem16.as_chunks::<8>();
  for chunk in chunks8 {
    let m = swar_js_mask(u64::from_le_bytes(*chunk));
    if m != 0 {
      return Some(base + first_mask_offset(m));
    }
    base += 8;
  }
  for (j, &c) in rem8.iter().enumerate() {
    if ((c & 0xE0) == 0) || ((c & 0xFB) == 0x22) || ((c & 0xFD) == 0x3C) || c == b'\\' || c == 0xE2 {
      return Some(base + j);
    }
  }
  None
}
#[inline(always)]
fn push_js_esc(s: &str, b: &[u8], pos: usize, last: &mut usize, out: &mut String) {
  let c = b[pos];
  let (rep, step) = match c {
    b'"' => ("\\\"", 1),
    b'\\' => ("\\\\", 1),
    b'\n' => ("\\n", 1),
    b'\r' => ("\\r", 1),
    b'\t' => ("\\t", 1),
    b'<' => ("\\u003c", 1),
    b'>' => ("\\u003e", 1),
    b'&' => ("\\u0026", 1),
    0xE2 if pos + 2 < b.len() && b[pos + 1] == 0x80 && matches!(b[pos + 2], 0xA8 | 0xA9) => (if b[pos + 2] == 0xA8 { "\\u2028" } else { "\\u2029" }, 3),
    0x00..=0x1F => {
      if *last < pos {
        out.push_str(&s[*last..pos]);
      }
      out.push_str("\\u00");
      out.push(HEX[(c >> 4) as usize] as char);
      out.push(HEX[(c & 0x0f) as usize] as char);
      *last = pos + 1;
      return;
    }
    _ => return,
  };
  let len = pos - *last;
  if len == 1 && b[*last] < 0x80 {
    out.push(b[*last] as char);
  } else if len > 0 {
    out.push_str(&s[*last..pos]);
  }
  out.push_str(rep);
  *last = pos + step;
}
#[inline(never)]
fn write_js_escaped_from(s: &str, first: usize, out: &mut String) {
  let b = s.as_bytes();
  let extra = (b.len() - first) / 4 + 16;
  out.reserve(b.len().saturating_add(extra).saturating_add(2));
  out.push('"');
  let mut last = 0usize;
  push_js_esc(s, b, first, &mut last, out);
  let mut base = first + 1;
  if last > base {
    base = last;
  }
  let (chunks8, rem8) = b[base..].as_chunks::<8>();
  for chunk in chunks8 {
    let mut m = swar_js_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      push_js_esc(s, b, pos, &mut last, out);
    }
    base += 8;
  }
  for (j, &c) in rem8.iter().enumerate() {
    if ((c & 0xE0) == 0) || ((c & 0xFB) == 0x22) || ((c & 0xFD) == 0x3C) || c == b'\\' || c == 0xE2 {
      push_js_esc(s, b, base + j, &mut last, out);
    }
  }
  if last < b.len() {
    out.push_str(&s[last..]);
  }
  out.push('"');
}
pub(super) fn write_js_escaped_string(s: &str, out: &mut String) {
  if let Some(first) = find_js_escape(s.as_bytes()) {
    write_js_escaped_from(s, first, out);
  } else {
    out.reserve(s.len().saturating_add(2));
    out.push('"');
    out.push_str(s);
    out.push('"');
  }
}
pub(super) fn merge_attrs(dst: &mut [AttrCollector; 2], src: [AttrCollector; 2]) {
  for (d, s) in dst.iter_mut().zip(src) {
    if d.entries.is_empty() {
      *d = s;
    } else if !s.entries.is_empty() {
      d.extend_capped(s.entries, DEFAULT_MAX_HEAD_ELEMENTS);
    }
  }
}
fn render_spliced_root_attrs(raw_span: &str, hoisted: &AttrCollector, base_bytes: usize, max_output_bytes: Option<usize>) -> Result<String, SsrError> {
  let mut raw_entries: Vec<(Cow<'_, str>, Cow<'_, str>)> = Vec::new();
  for_each_html_attr(raw_span, |n, v| {
    let key: Cow<'_, str> = if n.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(n.to_ascii_lowercase()) } else { Cow::Borrowed(n) };
    let val = v.unwrap_or("");
    if let Some((_, cur)) = raw_entries.iter_mut().find(|(k, _)| k.as_ref() == key.as_ref()) {
      if key.as_ref() != "class" {
        *cur = Cow::Borrowed(val);
      } else if !val.is_empty() {
        if cur.is_empty() {
          *cur = Cow::Borrowed(val);
        } else {
          cur.to_mut().extend([" ", val]);
        }
      }
    } else {
      raw_entries.push((key, Cow::Borrowed(val)));
    }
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
  for (rn, rv) in &raw_entries {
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
pub(super) trait SpliceTrack {
  fn on_pre_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_body_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_join_pre(&mut self, _head_base: usize, _body_base: usize) {}
  fn on_final_splice(&mut self, _s: usize, _old_len: usize, _new_len: usize) {}
  fn on_doc_splices(&mut self, _splices: &[(usize, usize, &str, bool)]) {}
}
impl SpliceTrack for () {}
fn splice_one(src: &str, span: Option<(usize, usize)>, a: &AttrCollector, base: &mut usize, max: Option<usize>) -> Result<Option<(usize, usize, String)>, SsrError> {
  let Some((s, e)) = span else { return Ok(None) };
  let rep = render_spliced_root_attrs(&src[s..e], a, base.saturating_sub(e - s), max)?;
  *base = base.saturating_sub(e - s).saturating_add(rep.len());
  Ok(Some((s, e, rep)))
}
fn splice_html_tracked(s: &mut String, a: &AttrCollector, base: &mut usize, max: Option<usize>, on_splice: impl FnOnce(usize, usize, usize)) -> Result<bool, SsrError> {
  let span = (!a.entries.is_empty()).then(|| find_doc_markers(s, false, true, false).1).flatten();
  Ok(
    splice_one(s, span, a, base, max)?
      .inspect(|(st, en, rep)| {
        s.replace_range(*st..*en, rep);
        on_splice(*st, *en - *st, rep.len());
      })
      .is_some(),
  )
}
fn write_splices_sorted(src: &str, splices: &[(usize, usize, &str, bool)], out: &mut String) {
  let mut pos = 0;
  for &(s, e, rep, _) in splices {
    if s >= pos {
      out.extend([&src[pos..s], rep]);
      pos = e;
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
  apply_doc_splices_tracked(post, head_html, attrs, extra, max_output_bytes, &mut ())
}
fn apply_doc_splices_tracked<T: SpliceTrack>(
  mut post: String, mut head_html: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>, track: &mut T,
) -> Result<(String, [bool; 2]), SsrError> {
  let (head_pos, html_span, body_span) = find_doc_markers(&post, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty());
  let mut base = post.len().saturating_add(head_html.len());
  let (html_rep, body_rep) = (splice_one(&post, html_span, &attrs[0], &mut base, max_output_bytes)?, splice_one(&post, body_span, &attrs[1], &mut base, max_output_bytes)?);
  let (mut splices, mut n) = ([(0usize, 0usize, "", false); 3], 0);
  for s in head_pos.map(|hp| (hp, hp, head_html.as_str(), true)).into_iter().chain([&html_rep, &body_rep].into_iter().flatten().map(|r| (r.0, r.1, r.2.as_str(), false))) {
    (splices[n], n) = (s, n + 1);
  }
  let res = if n == 0 {
    post.reserve(extra);
    post
  } else {
    let sl = &mut splices[..n];
    sl.sort_unstable_by_key(|&(s, e, _, _)| (s, e));
    track.on_doc_splices(sl);
    if n == 1 && head_pos == Some(0) && post.capacity() < post.len() + head_html.len() + extra {
      head_html.reserve_exact(post.len() + extra);
      head_html.push_str(&post);
      head_html
    } else {
      let (new_len, max_end) = sl.iter().fold((post.len(), 0usize), |(nl, me), &(s, e, rep, _)| (nl.saturating_sub(e - s).saturating_add(rep.len()), me.max(e)));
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
  shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>,
) -> Result<(String, [bool; 2]), SsrError> {
  assemble_with_root_attrs_tracked(shell, head_html, body, attrs, extra, max_output_bytes, &mut ())
}
pub(super) fn assemble_with_root_attrs_tracked<T: SpliceTrack>(
  (pre, close_tag): HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>, track: &mut T,
) -> Result<(String, [bool; 2]), SsrError> {
  let Some(mut p) = pre else { return apply_doc_splices_tracked(body, head_html, attrs, extra, max_output_bytes, track) };
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let mut base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len());
  let mut hs = splice_html_tracked(&mut p, &attrs[0], &mut base, max_output_bytes, |s, old, new| track.on_pre_splice(s, old, new))?;
  let body_splice = splice_one(&body, (!attrs[1].entries.is_empty()).then(|| find_doc_markers(&body, false, false, true).2).flatten(), &attrs[1], &mut base, max_output_bytes)?;
  if let Some((s, e, ref rep)) = body_splice {
    track.on_body_splice(s, e - s, rep.len());
  }
  let head_base = p.len();
  track.on_join_pre(head_base, head_base + head_html.len() + close_len);
  let (bs, (body_cut, body_rep_len)) = (body_splice.is_some(), body_splice.as_ref().map_or((0, 0), |(s, e, r)| (*e, s + r.len())));
  let mut res = finish_prefix_splice(body, body_cut, p, head_html.len() + close_len + body_rep_len, extra, |pre_body, out| {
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
  if let Some(bad) = opts.bootstrap_scripts.iter().chain(&opts.bootstrap_modules).find(|src| !is_same_origin_path(src) || !is_valid_http_field_value(src)) {
    return Err(SsrError::from(format!("invalid bootstrap script URL: {bad:?}")));
  }
  require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy).map(|_| ())
}
pub(super) fn maybe_append_tail_scripts(html: &mut String, has_island: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  if !has_island && bootstrap.is_none() {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let mut stack_tail = [0u8; 64];
  let mut stack_len = 0usize;
  let mut heap_tail = None;
  if let Some(idx) = find_closing_tail_start(html) {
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
    write_script(html, nonce, &[">", ISLAND_RUNTIME_BODY, "</script>"]);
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
pub(super) fn assemble_sync_final(shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], has_island: bool, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let (nonce, policy, max_bytes) = opts.map_or((None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES)), |o| (o.nonce.as_deref(), o.nonce_policy, o.max_output_bytes));
  let boot = opts.filter(|o| o.has_bootstrap());
  let (mut html, _) = assemble_with_root_attrs(shell, head_html, body, attrs, tail_scripts_extra(has_island, boot, nonce), max_bytes)?;
  maybe_append_tail_scripts(&mut html, has_island, boot, nonce, policy)?;
  check_max_bytes(html.len(), max_bytes)?;
  Ok(html)
}
