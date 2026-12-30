mod blocking;
mod engine;
mod in_order;
mod ppr;
mod walk;

pub use ppr::{PostponedSlot, PostponedSlots, PostponedState, PprKey, PprKeyRing, prepare_resume, prerender, prerender_with_options, resume};

use crate::{
  error::SsrError,
  escape::{escape_attr, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_script_content},
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS, HeadCollector, HeadKeySet, LinkHeaderSet},
  html::{DeferredPayload, Html},
  http::{is_same_origin_path, is_valid_http_field_value},
  response::{AbortRegistration, AbortSignal, DEFAULT_MAX_OUTPUT_BYTES, NoncePolicy, RenderOptions, ResponseMeta, TimeoutFuture, require_script_nonce},
  sanitize::{AttrKind, classify_attr},
  scan::{decode_entities, find_doc_markers, for_each_html_attr},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blocking::{render_to_string_opt, resolve_blocking_slice};
use bytes::Bytes;
use cordis_integrity::ascii::push_u64;
use engine::{EngineMode, InFlight, OooMode, PendingBoundary, StreamEngine};
use futures_util::{
  future::BoxFuture,
  stream::{Stream, StreamExt},
};
use std::{borrow::Cow, pin::Pin, prelude::v1::*, time::Duration};
use walk::{HeadShell, Seg, WalkBudget, write_one_elem_attr};

pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
pub(super) const SWAP_RUNTIME_BODY: &str = include_str!("../swap_runtime.js");
pub(super) const ISLAND_RUNTIME_BODY: &str = include_str!("../island_runtime.js");
pub(super) const DEFER_RUNTIME_BODY: &str = include_str!("../defer_runtime.js");
pub(super) const REC_WALK_DEPTH: usize = 64;
pub(super) const MAX_BLOCKING_DEPTH: usize = 128;

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
pub(super) type To = (Option<Duration>, Deadline, bool);
pub(super) type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
pub(super) type DeferFut = BoxFuture<'static, Result<DeferredPayload, SsrError>>;
pub(super) enum PendKind {
  Slot(Option<Html>, SuspFut),
  Deferred(Cow<'static, str>, DeferFut),
}
pub(super) enum PendingOutcome {
  Slot(Html),
  Deferred(DeferredPayload),
}
pub(super) type PendItem = (u64, PendKind);
pub(super) type Pend = (Vec<PendItem>, u64);

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn remaining(to: To) -> Option<Duration> {
  to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None, false) } else { (opts.boundary_timeout, opts.render_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d)), true) }
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn shell_timeout_to(to: To, opts: &RenderOptions) -> To {
  (to.0, to.1.into_iter().chain(to.2.then(|| opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d))).flatten()).min(), to.2)
}
#[cfg(target_arch = "wasm32")]
pub(super) fn remaining(_: To) -> Option<Duration> {
  None
}
#[cfg(target_arch = "wasm32")]
pub(super) fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, (), false)
}
#[cfg(target_arch = "wasm32")]
pub(super) fn shell_timeout_to(to: To, _: &RenderOptions) -> To {
  to
}

pub(super) fn limit_err(what: &str, max: usize) -> SsrError {
  SsrError::Limit(format!("max {what} ({max}) exceeded"))
}
pub(super) fn err_fallback_str(opts: &RenderOptions, e: &SsrError) -> Cow<'static, str> {
  opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(e)))
}
pub(super) fn slot_index(id: u64, base_id: u64) -> Result<usize, SsrError> {
  id.checked_sub(base_id).and_then(|d| usize::try_from(d).ok()).ok_or_else(|| SsrError::Codec("slot index out of range".into()))
}
pub(super) fn slot_set<T>(v: &mut Vec<Option<T>>, idx: usize, val: T) {
  if idx >= v.len() {
    v.resize_with(idx + 1, || None);
  }
  v[idx] = Some(val);
}
pub(super) fn slot_take<T>(v: &mut [Option<T>], idx: usize) -> Option<T> {
  v.get_mut(idx).and_then(Option::take)
}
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
pub(super) fn write_script(out: &mut String, nonce: Option<&str>, tail: &[&str]) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.extend(tail.iter().copied());
}
pub(super) fn attrs_empty(a: &[AttrCollector; 2]) -> bool {
  a[0].entries.is_empty() && a[1].entries.is_empty()
}
pub(super) fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(limit_err("output bytes", max)))
}
#[inline]
fn non_empty_str(s: Option<&str>) -> Option<&str> {
  s.filter(|s| !s.is_empty())
}
pub(super) fn check_aborted(sig: Option<&AbortSignal>) -> Result<(), SsrError> {
  if sig.is_some_and(AbortSignal::is_aborted) { Err(SsrError::Aborted) } else { Ok(()) }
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
pub(super) fn valid_nonce(nonce: Option<&str>) -> Option<&str> {
  require_script_nonce(nonce, NoncePolicy::Disabled).ok().flatten()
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
fn write_js_escaped_string(s: &str, out: &mut String) {
  out.reserve(s.len().saturating_add(2));
  out.push('"');
  let mut last = 0;
  for (i, ch) in s.char_indices() {
    let esc = match ch {
      '"' => "\\\"",
      '\\' => "\\\\",
      '\n' => "\\n",
      '\r' => "\\r",
      '\t' => "\\t",
      '<' => "\\u003c",
      '>' => "\\u003e",
      '&' => "\\u0026",
      '\u{2028}' => "\\u2028",
      '\u{2029}' => "\\u2029",
      c if (c as u32) < 0x20 => {
        out.push_str(&s[last..i]);
        let b = c as u8;
        out.push_str("\\u00");
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
        last = i + ch.len_utf8();
        continue;
      }
      _ => continue,
    };
    out.push_str(&s[last..i]);
    out.push_str(esc);
    last = i + ch.len_utf8();
  }
  out.push_str(&s[last..]);
  out.push('"');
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
  let mut raw_c = AttrCollector::default();
  for_each_html_attr(raw_span, |n, v| {
    raw_c.extend_capped([(Cow::Owned(n.to_owned()), Cow::Owned(v.unwrap_or("").to_owned()))], usize::MAX);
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
  for (rn, rv) in &raw_c.entries {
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
fn write_root_attr_tpls(id: u64, user_prefix: &str, attrs: &[AttrCollector; 2], out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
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
  let tail = find_closing_tail_start(html).map(|idx| html.split_off(idx));
  if has_island {
    write_script(html, nonce, &[">", ISLAND_RUNTIME_BODY, "</script>"]);
  }
  if let Some(o) = bootstrap {
    write_bootstrap_scripts(html, nonce, o);
  }
  if let Some(tail) = tail {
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

#[derive(Default)]
struct StreamCore {
  base_id: u64,
  nid: u64,
  inf: InFlight,
  err_fbs: Vec<Option<Html>>,
  err_fb_islands: Vec<Option<()>>,
  defer_keys: Vec<Option<Cow<'static, str>>>,
  head_keys: HeadKeySet,
  head_slots: Vec<Option<()>>,
  blocked_defer_slots: Vec<Option<()>>,
  emitted_links: LinkHeaderSet,
  link_headers: Vec<String>,
  island_emitted: bool,
  defer_emitted: bool,
  bootstrap_emitted: bool,
  swap_emitted: bool,
  id_prefix: String,
  opts: RenderOptions,
  to: To,
  abort_reg: Option<AbortRegistration>,
  emitted_bytes: usize,
}
impl StreamCore {
  fn from_owned(opts: RenderOptions, nid: u64, to: To, id_prefix: String) -> Self {
    Self { base_id: nid, nid, id_prefix, abort_reg: opts.abort_signal.clone().map(AbortRegistration::from), opts, to, ..Self::default() }
  }
  fn budget(&self, extra_base: usize) -> WalkBudget {
    WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.opts.max_output_bytes, self.opts.max_suspense_boundaries)
  }
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    check_max_bytes(self.emitted_bytes, self.opts.max_output_bytes)
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    for (id, kind) in items {
      if matches!(kind, PendKind::Slot(..))
        && let Ok(idx) = slot_index(*id, self.base_id)
      {
        slot_set(&mut self.head_slots, idx, ());
      }
    }
  }
  fn mark_blocked_defer_slots(&mut self, ids: &[u64]) {
    for &id in ids {
      if let Ok(idx) = slot_index(id, self.base_id) {
        slot_set(&mut self.blocked_defer_slots, idx, ());
      }
    }
  }
  fn take_blocked_defer_slot(&mut self, id: u64) -> bool {
    slot_index(id, self.base_id).ok().and_then(|idx| slot_take(&mut self.blocked_defer_slots, idx)).is_some()
  }
  fn synthesize_links_with(&mut self, nodes: Option<&[Html]>) {
    if !self.opts.emit_link_headers {
      return;
    }
    let (bs, bm) = if nodes.is_none() { (self.opts.bootstrap_scripts.as_slice(), self.opts.bootstrap_modules.as_slice()) } else { (&[][..], &[][..]) };
    self.emitted_links.collect(nodes, bs, bm, |hdr| {
      if self.opts.response.append_validated_link_header(hdr.clone()) {
        self.link_headers.push(hdr);
      }
    });
  }
  fn synthesize_links_from_segs(&mut self, segs: &[Seg], island_preloads: &[Html]) {
    for s in segs {
      if let Seg::Head(v) | Seg::HeadTag(_, v) = s {
        self.synthesize_links_with(Some(v));
      }
    }
    if !island_preloads.is_empty() {
      self.synthesize_links_with(Some(island_preloads));
    }
    self.synthesize_links_with(None);
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut Vec<Option<()>>>) {
    let (to, rem, base_id) = (self.to, remaining(self.to), self.base_id);
    for (id, kind) in ps {
      let Ok(idx) = slot_index(id, base_id) else { continue };
      match kind {
        PendKind::Slot(err_fb, content) => {
          if let Some(a) = act.as_deref_mut() {
            slot_set(a, idx, ());
          }
          if let Some(efb) = err_fb {
            slot_set(&mut self.err_fbs, idx, efb);
          }
          self.inf.push(PendingBoundary::slot(id, TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2, None)));
        }
        PendKind::Deferred(key, fut) => {
          slot_set(&mut self.defer_keys, idx, key);
          self.inf.push(PendingBoundary::deferred(id, TimeoutFuture::new_checked(fut, to.0, rem, "deferred", id, to.2, None)));
        }
      }
    }
  }
  fn emit_deferred_script(&mut self, key: &str, payload: Result<&DeferredPayload, &str>, out: &mut String) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.opts.nonce.as_deref(), self.opts.nonce_policy)?;
    if !self.defer_emitted && !self.island_emitted {
      self.defer_emitted = true;
      write_script(out, nonce, &[">", DEFER_RUNTIME_BODY, "</script>"]);
    }
    write_script(out, nonce, &[">"]);
    match payload {
      Ok(DeferredPayload::Json(json)) => {
        out.push_str("window.$cordisD(");
        write_js_escaped_string(key, out);
        out.push(',');
        write_js_escaped_string(json, out);
        out.push_str(")</script>");
      }
      Ok(DeferredPayload::Bytes(bytes)) => {
        out.push_str("window.$cordisD(");
        write_js_escaped_string(key, out);
        out.push_str(",\"");
        STANDARD.encode_string(bytes, out);
        out.push_str("\",1)</script>");
      }
      Err(msg) => {
        out.push_str("window.$cordisDE(");
        write_js_escaped_string(key, out);
        out.push(',');
        write_js_escaped_string(msg, out);
        out.push_str(")</script>");
      }
    }
    Ok(())
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = slot_index(id, self.base_id).ok().and_then(|idx| slot_take(&mut self.head_slots, idx)).is_some();
    if is_head {
      body = HeadCollector::filter_resolved(body, &mut self.head_keys);
    }
    (body, is_head)
  }
  fn emit_swap_rc(&mut self, out: &mut String, hid: u64) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.opts.nonce.as_deref(), self.opts.nonce_policy)?;
    if !std::mem::replace(&mut self.swap_emitted, true) {
      write_script(out, nonce, &[">", SWAP_RUNTIME_BODY, "</script>"]);
    }
    write_script(out, nonce, &[">"]);
    write_swap_rc_call(out, hid, &self.id_prefix);
    Ok(())
  }
}

pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

pub struct PreparedStream {
  options: RenderOptions,
  stream: HtmlStream,
  link_headers: Vec<String>,
}
impl PreparedStream {
  fn from_engine(mut eng: StreamEngine, options: RenderOptions) -> Self {
    let link_headers = std::mem::take(&mut eng.core.link_headers);
    options.notify_shell_ready();
    Self { options, stream: Box::pin(eng), link_headers }
  }
  pub fn response(&self) -> &ResponseMeta {
    &self.options.response
  }
  pub fn options(&self) -> &RenderOptions {
    &self.options
  }
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  pub fn apply_response_headers(&self, set_status: impl FnMut(u16), has_header: impl FnMut(&str) -> bool, set_header: impl FnMut(&str, &str), append_header: impl FnMut(&str, &str)) {
    self.options.apply_response_headers(set_status, has_header, set_header, append_header);
  }
  pub fn into_stream(self) -> HtmlStream {
    self.stream
  }
  pub fn into_parts(self) -> (RenderOptions, HtmlStream) {
    (self.options, self.stream)
  }
  pub fn into_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(self, map_err: F) -> BoxByteStream<E> {
    Box::pin(self.stream.map(move |r| r.map(Bytes::from).map_err(&map_err)))
  }
}

fn stream_from_engine(res: Result<StreamEngine, SsrError>, opts_cbs: (&RenderOptions,)) -> HtmlStream {
  let (on_shell_ready, on_shell_error, on_error) = (opts_cbs.0.on_shell_ready.clone(), opts_cbs.0.on_shell_error.clone(), opts_cbs.0.on_error.clone());
  Box::pin(match res {
    Ok(eng) => {
      on_shell_ready.inspect(|cb| cb());
      eng
    }
    Err(e) => {
      on_shell_error.inspect(|cb| cb(&e));
      StreamEngine {
        core: StreamCore { opts: RenderOptions { on_error, ..RenderOptions::default() }, ..StreamCore::default() },
        mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), ..OooMode::default() }),
      }
    }
  })
}

pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
pub async fn render_to_string(html: Html) -> String {
  render_to_string_opt(html, None).await.unwrap_or_default()
}
pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  render_to_string_opt(html, Some(opts)).await.inspect_err(|e| opts.notify_error(e))
}
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mode, to, cbs) = (opts.streaming_mode, make_to(&opts), opts.clone());
  stream_from_engine(StreamEngine::try_new_owned(html, opts, mode, 0, to), (&cbs,))
}
pub(super) fn notify_prepare_err(opts: &RenderOptions, e: SsrError) -> SsrError {
  opts.notify_error(&e);
  opts.notify_shell_error(&e);
  e
}
pub async fn prepare_stream_with_options(mut html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  check_aborted(opts.abort_signal.as_ref()).map_err(|e| notify_prepare_err(&opts, e))?;
  let to = make_to(&opts);
  let shell_to = shell_timeout_to(to, &opts);
  let eng =
    resolve_blocking_slice(&mut html, &opts, shell_to).await.and_then(|n| StreamEngine::try_new_owned(html, opts.clone(), opts.streaming_mode, n, to)).map_err(|e| notify_prepare_err(&opts, e))?;
  Ok(PreparedStream::from_engine(eng, opts))
}
