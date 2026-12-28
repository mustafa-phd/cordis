use super::{
  HtmlStream, ISLAND_RUNTIME_BODY, PendItem, PreparedStream, SWAP_RUNTIME_BODY, StreamCore, SuspFut, To, check_aborted, check_max_bytes,
  engine::{EngineMode, InOrderMode, OooMode, StreamEngine, resolve_blocking_slice_inner},
  find_closing_tail_start, limit_err, make_to, shell_timeout_to, slot_index, slot_set, splice_one, stream_from_engine, tail_scripts_extra, valid_nonce, validate_bootstrap,
  walk::{HeadShell, HeadState, Seg, TmplSink, WalkBudget, WalkMode, hoist_or_flatten_head, initial_capacity, segs_bytes, shell_bytes, walk_with_sink},
  write_bootstrap_scripts, write_script, write_splices_sorted, write_tpl_open,
};
use crate::{
  error::SsrError,
  fragment::decode_postcard,
  head::{AttrCollector, HeadKey, HeadKeySet, LinkHeaderSet},
  html::{Attrs, Html, raw},
  http::{is_valid_http_field_value, is_valid_same_origin_link_header},
  response::{DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, NoncePolicy, RenderOptions, StreamingMode, is_valid_identifier_prefix, require_script_nonce, validate_identifier_prefix},
  scan::{TemplateScanState, find_doc_markers},
};
use cordis_integrity::InlineMap;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::VecDeque, future::Future, prelude::v1::*};

#[derive(Default)]
struct FallbackWalk {
  nonce_offsets: Vec<usize>,
}
impl WalkMode for FallbackWalk {
  const TRACK_NONCES: bool = true;
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    hoist_or_flatten_head(None, v)
  }
  fn on_root_attrs(&mut self, _is_body: bool, _attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {}
  fn on_head_tag(&mut self, _tag: &'static str, _ch: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> bool {
    false
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    self.nonce_offsets.push(off);
  }
}

struct PrerenderWalk<'a> {
  head: Option<&'a mut HeadState>,
  slots: &'a mut Vec<PostponedSlot>,
  nid: &'a mut u64,
  is_head: bool,
  id_prefix: &'a str,
  slot_depth: usize,
  pre_slot_count: usize,
  pre_nonce_offsets: Vec<usize>,
  nonce_offsets: Vec<usize>,
}
impl WalkMode for PrerenderWalk<'_> {
  const TRACK_NONCES: bool = true;
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    true
  }
  fn id_prefix(&self) -> &str {
    self.id_prefix
  }
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    hoist_or_flatten_head(self.head.as_deref_mut(), v)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if let Some(hs) = self.head.as_deref_mut() {
      let capture_first = hs.shell.0.is_none();
      hs.capture_head_tag(tag, ch, out, Some(budget), false);
      if capture_first {
        self.pre_nonce_offsets = std::mem::take(&mut self.nonce_offsets);
        self.pre_slot_count = self.slots.len();
      }
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  fn on_postponed<T: TmplSink>(&mut self, key: Cow<'static, str>, fb: Html, err_fb: Option<Box<Html>>, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
    if budget.rawtext_depth != 0 || self.slot_depth != 0 {
      return Some((Some(fb), None));
    }
    if !budget.check_suspense(*self.nid) {
      return None;
    }
    let id = *self.nid;
    let Some(next) = id.checked_add(1).filter(|_| usize::try_from(id).is_ok()) else {
      budget.fail_limit("suspense boundaries", usize::MAX);
      return None;
    };
    *self.nid = next;
    let (error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island) = if let Some(efb) = err_fb {
      let mut fb_html = String::new();
      let mut fb_island = false;
      let mut fb_walk = FallbackWalk::default();
      let mut fb_budget = WalkBudget::new(budget.base_bytes.saturating_add(out.len()), budget.max_bytes, budget.max_suspense);
      walk_with_sink::<_, _, _, false>([*efb], &mut fb_html, &mut fb_island, None, &mut fb_budget, &mut fb_walk, ());
      if let Some(e) = fb_budget.err {
        budget.err = Some(e);
        return None;
      }
      (Some(fb_html), fb_walk.nonce_offsets, fb_island)
    } else {
      (None, Vec::new(), false)
    };
    let start = out.len();
    let suffix = if tmpl.state().is_some_and(TemplateScanState::in_foreign) { "\"/>" } else { "\"></template>" };
    let prefix = self.id_prefix;
    tmpl.emit_ok(out, None, false, |o| write_tpl_open(o, "cordis-s-", prefix, id, Some("data-cordis-s"), suffix));
    self.slots.push(PostponedSlot { id, key: key.into_owned(), is_head: self.is_head, prelude_span: (start, start), error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island });
    self.slot_depth += 1;
    Some((Some(fb), Some(id)))
  }
  fn on_end_slot(&mut self, id: u64, end_off: usize) {
    self.slot_depth = self.slot_depth.saturating_sub(1);
    if let Ok(idx) = usize::try_from(id)
      && let Some(slot) = self.slots.get_mut(idx)
    {
      slot.prelude_span.1 = end_off;
    }
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    if self.slot_depth == 0 {
      self.nonce_offsets.push(off);
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedSlot {
  id: u64,
  key: String,
  is_head: bool,
  prelude_span: (usize, usize),
  error_fallback_html: Option<String>,
  error_fallback_nonce_offsets: Vec<usize>,
  error_fallback_has_island: bool,
}
impl PostponedSlot {
  #[inline]
  pub fn id(&self) -> u64 {
    self.id
  }
  #[inline]
  pub fn key(&self) -> &str {
    &self.key
  }
  #[inline]
  pub fn is_head(&self) -> bool {
    self.is_head
  }
  #[inline]
  pub fn prelude_span(&self) -> (usize, usize) {
    self.prelude_span
  }
  #[inline]
  pub fn error_fallback_html(&self) -> Option<&str> {
    self.error_fallback_html.as_deref()
  }
  #[inline]
  pub fn error_fallback_nonce_offsets(&self) -> &[usize] {
    &self.error_fallback_nonce_offsets
  }
  #[inline]
  pub fn error_fallback_has_island(&self) -> bool {
    self.error_fallback_has_island
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedState {
  prelude: String,
  tail: Option<String>,
  slots: Vec<PostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<HeadKey>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
  #[serde(default)]
  identifier_prefix: String,
}

fn validate_nonce_offsets(html: &str, offsets: &[usize], msg: &str) -> Result<(), SsrError> {
  let mut prev_off = 0usize;
  for (idx, &off) in offsets.iter().enumerate() {
    if off > html.len() || !html.is_char_boundary(off) || (idx > 0 && off <= prev_off) {
      return Err(SsrError::Codec(msg.into()));
    }
    prev_off = off;
  }
  Ok(())
}

impl PostponedState {
  #[inline]
  pub fn prelude(&self) -> &str {
    &self.prelude
  }
  #[inline]
  pub fn tail(&self) -> Option<&str> {
    self.tail.as_deref()
  }
  #[inline]
  pub fn slots(&self) -> &[PostponedSlot] {
    &self.slots
  }
  #[inline]
  pub fn nonce_offsets(&self) -> &[usize] {
    &self.nonce_offsets
  }
  #[inline]
  pub fn has_island(&self) -> bool {
    self.has_island
  }
  #[inline]
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  #[inline]
  pub fn emitted_bytes(&self) -> usize {
    self.emitted_bytes
  }
  #[inline]
  pub fn next_id(&self) -> u64 {
    self.next_id
  }
  #[inline]
  pub fn identifier_prefix(&self) -> &str {
    &self.identifier_prefix
  }
  pub fn validate(&self) -> Result<(), SsrError> {
    if self.next_id != self.slots.len() as u64 {
      return Err(SsrError::Codec("invalid next_id in postponed state".into()));
    }
    if !self.identifier_prefix.is_empty() && !is_valid_identifier_prefix(&self.identifier_prefix) {
      return Err(SsrError::Codec("invalid identifier_prefix in postponed state".into()));
    }
    validate_nonce_offsets(&self.prelude, &self.nonce_offsets, "invalid nonce offset in postponed state")?;
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(self.slots.len());
    for (idx, slot) in self.slots.iter().enumerate() {
      if slot.id != idx as u64 || usize::try_from(slot.id).is_err() {
        return Err(SsrError::Codec("invalid slot index in postponed state".into()));
      }
      let (s, e) = slot.prelude_span;
      if s >= e || e > self.prelude.len() || !self.prelude.is_char_boundary(s) || !self.prelude.is_char_boundary(e) {
        return Err(SsrError::Codec("invalid prelude_span in postponed state".into()));
      }
      spans.push((s, e));
      if let Some(ref fb) = slot.error_fallback_html {
        validate_nonce_offsets(fb, &slot.error_fallback_nonce_offsets, "invalid error fallback nonce offset in postponed state")?;
      } else if !slot.error_fallback_nonce_offsets.is_empty() || slot.error_fallback_has_island {
        return Err(SsrError::Codec("invalid error fallback metadata in postponed state".into()));
      }
    }
    if spans.len() > 1 {
      spans.sort_unstable_by_key(|&(s, _)| s);
      for w in spans.windows(2) {
        if w[0].1 > w[1].0 {
          return Err(SsrError::Codec("overlapping prelude_span in postponed state".into()));
        }
      }
    }
    if !spans.is_empty() && !self.nonce_offsets.is_empty() {
      let mut si = 0usize;
      for &off in &self.nonce_offsets {
        while si < spans.len() && spans[si].1 < off {
          si += 1;
        }
        if si < spans.len() && off >= spans[si].0 && off <= spans[si].1 {
          return Err(SsrError::Codec("nonce offset falls inside prelude_span in postponed state".into()));
        }
      }
    }
    for hdr in &self.link_headers {
      if hdr.len() > DEFAULT_MAX_HEADER_VALUE_BYTES || !is_valid_http_field_value(hdr) || !is_valid_same_origin_link_header(hdr) {
        return Err(SsrError::Codec("invalid link header in postponed state".into()));
      }
    }
    Ok(())
  }
  pub fn to_bytes(&self) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(self).map_err(|e| SsrError::Codec(e.to_string()))
  }
  pub fn from_bytes(bytes: &[u8]) -> Result<Self, SsrError> {
    Self::from_bytes_with_limit(bytes, DEFAULT_MAX_OUTPUT_BYTES)
  }
  pub fn from_bytes_with_limit(bytes: &[u8], max_bytes: usize) -> Result<Self, SsrError> {
    let state: Self = decode_postcard(bytes, max_bytes)?;
    state.validate()?;
    Ok(state)
  }
  #[inline]
  pub fn slot(&self, id: u64) -> Option<&PostponedSlot> {
    usize::try_from(id).ok().and_then(|i| self.slots.get(i))
  }
  pub fn build_slot_index(&self) -> InlineMap<&str, usize> {
    let mut map = InlineMap::new();
    for (idx, slot) in self.slots.iter().enumerate() {
      map.insert_if_absent(slot.key.as_str(), idx);
    }
    map
  }
}

#[derive(Default)]
pub struct PostponedSlots {
  slots: InlineMap<Cow<'static, str>, SuspFut>,
}
impl PostponedSlots {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn insert(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Html> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { Ok(content.await) }));
    self
  }
  pub fn try_insert<E: Into<SsrError>>(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Result<Html, E>> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { content.await.map_err(Into::into) }));
    self
  }
  pub fn len(&self) -> usize {
    self.slots.len()
  }
  pub fn is_empty(&self) -> bool {
    self.slots.is_empty()
  }
  fn take(&mut self, key: &str) -> Option<SuspFut> {
    self.slots.remove(key)
  }
}

fn shift_pos(pos: usize, start: usize, old_len: usize, new_len: usize) -> usize {
  if pos >= start + old_len { pos - old_len + new_len } else { pos }
}
fn shift_offsets(offsets: &mut [usize], start: usize, old_len: usize, new_len: usize) {
  for off in offsets {
    *off = shift_pos(*off, start, old_len, new_len);
  }
}
fn shift_spans(slots: &mut [PostponedSlot], start: usize, old_len: usize, new_len: usize) {
  for slot in slots {
    slot.prelude_span = (shift_pos(slot.prelude_span.0, start, old_len, new_len), shift_pos(slot.prelude_span.1, start, old_len, new_len));
  }
}
fn add_span_base(slots: &mut [PostponedSlot], base: usize) {
  for slot in slots {
    slot.prelude_span = (slot.prelude_span.0 + base, slot.prelude_span.1 + base);
  }
}
fn map_body_pos_through_splices(pos: usize, splices: &[(usize, usize, &str, bool)]) -> usize {
  let mut delta = 0isize;
  for &(s, e, rep, _) in splices {
    if pos < s {
      break;
    }
    if pos >= e {
      delta += rep.len() as isize - (e - s) as isize;
    }
  }
  (pos as isize + delta) as usize
}

fn assemble_prerender_prelude(
  (pre, close_tag): HeadShell, (head_html, body): (String, String), attrs: &[AttrCollector; 2], (mut pre_offsets, head_offsets, mut body_offsets): (Vec<usize>, Vec<usize>, Vec<usize>),
  slots: &mut [PostponedSlot], (pre_slot_end, body_slot_end): (usize, usize), max_output_bytes: Option<usize>,
) -> Result<(String, Vec<usize>), SsrError> {
  if let Some(mut p) = pre {
    let close_len = close_tag.map_or(0, |t| t.len() + 3);
    let mut base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len());
    let html_splice = (!attrs[0].entries.is_empty()).then(|| find_doc_markers(&p, false, true, false).1).flatten();
    let mut hs = false;
    if let Some((s, e, rep)) = splice_one(&p, html_splice, &attrs[0], &mut base, max_output_bytes)? {
      p.replace_range(s..e, &rep);
      shift_offsets(&mut pre_offsets, s, e - s, rep.len());
      shift_spans(&mut slots[..pre_slot_end], s, e - s, rep.len());
      hs = true;
    }
    let body_splice = splice_one(&body, (!attrs[1].entries.is_empty()).then(|| find_doc_markers(&body, false, false, true).2).flatten(), &attrs[1], &mut base, max_output_bytes)?;
    if let Some((s, e, ref rep)) = body_splice {
      shift_offsets(&mut body_offsets, s, e - s, rep.len());
      shift_spans(&mut slots[pre_slot_end..body_slot_end], s, e - s, rep.len());
    }
    let head_base = p.len();
    let body_base = head_base + head_html.len() + close_len;
    let body_cut = body_splice.as_ref().map_or(0, |(_, e, _)| *e);
    let body_rep_len = body_splice.as_ref().map_or(0, |(s, _, r)| s + r.len());
    p.reserve_exact(head_html.len() + close_len + body_rep_len + (body.len() - body_cut));
    p.push_str(&head_html);
    if let Some(tag) = close_tag {
      p.extend(["</", tag, ">"]);
    }
    if let Some((s, _, ref rep)) = body_splice {
      p.extend([&body[..s], rep.as_str()]);
    }
    p.push_str(&body[body_cut..]);
    add_span_base(&mut slots[body_slot_end..], head_base);
    add_span_base(&mut slots[pre_slot_end..body_slot_end], body_base);
    let mut offsets = Vec::with_capacity(pre_offsets.len() + head_offsets.len() + body_offsets.len());
    offsets.extend(pre_offsets);
    offsets.extend(head_offsets.into_iter().map(|o| head_base + o));
    offsets.extend(body_offsets.into_iter().map(|o| body_base + o));
    if !hs && !attrs[0].entries.is_empty() {
      let mut res_len = p.len();
      let span = find_doc_markers(&p, false, true, false).1;
      if let Some((s, e, rep)) = splice_one(&p, span, &attrs[0], &mut res_len, max_output_bytes)? {
        p.replace_range(s..e, &rep);
        shift_offsets(&mut offsets, s, e - s, rep.len());
        shift_spans(slots, s, e - s, rep.len());
      }
    }
    return Ok((p, offsets));
  }
  let (head_pos, html_span, body_span) = find_doc_markers(&body, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty());
  let mut base = body.len().saturating_add(head_html.len());
  let (html_rep, body_rep) = (splice_one(&body, html_span, &attrs[0], &mut base, max_output_bytes)?, splice_one(&body, body_span, &attrs[1], &mut base, max_output_bytes)?);
  let mut splices: Vec<(usize, usize, &str, bool)> = Vec::with_capacity(3);
  if let Some(hp) = head_pos {
    splices.push((hp, hp, head_html.as_str(), true));
  }
  if let Some((s, e, ref r)) = html_rep {
    splices.push((s, e, r.as_str(), false));
  }
  if let Some((s, e, ref r)) = body_rep {
    splices.push((s, e, r.as_str(), false));
  }
  if splices.is_empty() {
    return Ok((body, body_offsets));
  }
  splices.sort_unstable_by_key(|&(s, e, _, _)| (s, e));
  let new_len = splices.iter().fold(body.len(), |nl, &(s, e, rep, _)| nl.saturating_sub(e - s).saturating_add(rep.len()));
  let plain_splices: Vec<(usize, usize, &str)> = splices.iter().map(|&(s, e, r, _)| (s, e, r)).collect();
  let mut res = String::with_capacity(new_len);
  write_splices_sorted(&body, &plain_splices, &mut res);
  let mut out_offsets = Vec::with_capacity(body_offsets.len() + head_offsets.len());
  let (mut bi, mut delta, mut head_base) = (0usize, 0isize, 0usize);
  for &(s, e, rep, is_head) in &splices {
    while bi < body_offsets.len() && body_offsets[bi] < s {
      out_offsets.push((body_offsets[bi] as isize + delta) as usize);
      bi += 1;
    }
    if is_head {
      head_base = (s as isize + delta) as usize;
      out_offsets.extend(head_offsets.iter().map(|&o| head_base + o));
    }
    while bi < body_offsets.len() && body_offsets[bi] < e {
      bi += 1;
    }
    delta += rep.len() as isize - (e - s) as isize;
  }
  while bi < body_offsets.len() {
    out_offsets.push((body_offsets[bi] as isize + delta) as usize);
    bi += 1;
  }
  for slot in &mut slots[..body_slot_end] {
    slot.prelude_span = (map_body_pos_through_splices(slot.prelude_span.0, &splices), map_body_pos_through_splices(slot.prelude_span.1, &splices));
  }
  add_span_base(&mut slots[body_slot_end..], head_base);
  Ok((res, out_offsets))
}

pub async fn prerender(html: Html) -> Result<PostponedState, SsrError> {
  prerender_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

pub async fn prerender_with_options(mut html: Html, opts: &RenderOptions) -> Result<PostponedState, SsrError> {
  check_aborted(opts.abort_signal.as_ref())?;
  let identifier_prefix = validate_identifier_prefix(opts.identifier_prefix.as_deref())?.to_owned();
  let to = make_to(opts);
  let shell_to = shell_timeout_to(to, opts);
  resolve_blocking_slice_inner(&mut html, opts, shell_to, true).await?;
  let (mut body, mut hs, mut slots, mut nid, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), Vec::new(), 0u64, false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let mut pw = PrerenderWalk {
    head: Some(&mut hs),
    slots: &mut slots,
    nid: &mut nid,
    is_head: false,
    id_prefix: &identifier_prefix,
    slot_depth: 0,
    pre_slot_count: 0,
    pre_nonce_offsets: Vec::new(),
    nonce_offsets: Vec::new(),
  };
  walk_with_sink::<_, _, _, false>([html], &mut body, &mut has_island, None, &mut budget, &mut pw, ());
  budget.check_err()?;
  let (pre_offsets, body_offsets, pre_slot_end, body_slot_end) = (pw.pre_nonce_offsets, pw.nonce_offsets, pw.pre_slot_count, slots.len());
  let mut head_keys = HeadKeySet::default();
  let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&hs.shell), hs.hoisted.finish(Some(&mut head_keys)));
  let mut link_headers = Vec::new();
  if opts.emit_link_headers {
    let mut link_set = LinkHeaderSet::default();
    link_set.collect(Some(&hoisted_nodes), &[], &[], |hdr| link_headers.push(hdr));
  }
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  budget.set_base_bytes(pre_len.saturating_add(body.len()));
  let mut hpw = PrerenderWalk {
    head: None,
    slots: &mut slots,
    nid: &mut nid,
    is_head: true,
    id_prefix: &identifier_prefix,
    slot_depth: 0,
    pre_slot_count: 0,
    pre_nonce_offsets: Vec::new(),
    nonce_offsets: Vec::new(),
  };
  walk_with_sink::<_, _, _, false>(hoisted_nodes, &mut head_html, &mut has_island, None, &mut budget, &mut hpw, ());
  budget.check_err()?;
  let head_offsets = hpw.nonce_offsets;
  let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
  let (prelude, nonce_offsets) =
    assemble_prerender_prelude(hs.shell, (head_html, body), &root_attrs, (pre_offsets, head_offsets, body_offsets), &mut slots, (pre_slot_end, body_slot_end), opts.max_output_bytes)?;
  check_max_bytes(prelude.len().saturating_add(tail.as_deref().map_or(0, str::len)), opts.max_output_bytes)?;
  let emitted_bytes = prelude.len();
  Ok(PostponedState { prelude, tail, slots, nonce_offsets, head_keys: head_keys.to_vec(), has_island, link_headers, emitted_bytes, next_id: nid, identifier_prefix })
}

fn splice_prelude_nonces(prelude: &str, offsets: &[usize], nonce: Option<&str>, extra_cap: usize, max_bytes: Option<usize>) -> Result<String, SsrError> {
  let Some(n) = nonce.filter(|_| !offsets.is_empty()) else {
    check_max_bytes(prelude.len(), max_bytes)?;
    let mut out = String::with_capacity(prelude.len().saturating_add(extra_cap));
    out.push_str(prelude);
    return Ok(out);
  };
  let attr_len = n.len().saturating_add(9);
  let total_len = prelude.len().saturating_add(offsets.len().saturating_mul(attr_len));
  check_max_bytes(total_len, max_bytes)?;
  let mut out = String::with_capacity(total_len.saturating_add(extra_cap));
  let mut prev = 0usize;
  for &off in offsets {
    out.push_str(&prelude[prev..off]);
    out.extend([" nonce=\"", n, "\""]);
    prev = off;
  }
  out.push_str(&prelude[prev..]);
  Ok(out)
}

fn splice_slice_nonces(src: &str, start: usize, end: usize, offsets: &[usize], nonce_idx: &mut usize, nonce: Option<&str>) -> String {
  let mut seg_end_idx = *nonce_idx;
  while seg_end_idx < offsets.len() && offsets[seg_end_idx] <= end {
    seg_end_idx += 1;
  }
  let sub = &offsets[*nonce_idx..seg_end_idx];
  *nonce_idx = seg_end_idx;
  let Some(n) = nonce.filter(|_| !sub.is_empty()) else {
    return src[start..end].to_owned();
  };
  let mut out = String::with_capacity((end - start).saturating_add(sub.len().saturating_mul(n.len() + 9)));
  let mut prev = start;
  for &off in sub {
    out.push_str(&src[prev..off]);
    out.extend([" nonce=\"", n, "\""]);
    prev = off;
  }
  out.push_str(&src[prev..end]);
  out
}

fn split_prelude_with_spans(state: &PostponedState, nonce: Option<&str>, max_bytes: Option<usize>) -> Result<Vec<Seg>, SsrError> {
  let mut ordered: Vec<(usize, usize, u64)> = state.slots.iter().map(|s| (s.prelude_span.0, s.prelude_span.1, s.id)).collect();
  ordered.sort_unstable_by_key(|&(start, _, _)| start);
  let static_bytes: usize = ordered.iter().fold((0usize, 0usize), |(acc, cur), &(s, e, _)| (acc.saturating_add(s - cur), e)).0.saturating_add(state.prelude.len() - ordered.last().map_or(0, |x| x.1));
  let nonce_extra = nonce.map_or(0, |n| state.nonce_offsets.len().saturating_mul(n.len() + 9));
  let tail_len = state.tail.as_deref().map_or(0, str::len);
  check_max_bytes(static_bytes.saturating_add(nonce_extra).saturating_add(tail_len), max_bytes)?;

  let mut segs = Vec::with_capacity(ordered.len() * 2 + 2);
  let (mut cur, mut nonce_idx) = (0usize, 0usize);
  for (start, end, id) in ordered {
    if start > cur {
      segs.push(Seg::Html(splice_slice_nonces(&state.prelude, cur, start, &state.nonce_offsets, &mut nonce_idx, nonce)));
    }
    segs.push(Seg::Slot(id));
    cur = end;
  }
  if cur < state.prelude.len() {
    segs.push(Seg::Html(splice_slice_nonces(&state.prelude, cur, state.prelude.len(), &state.nonce_offsets, &mut nonce_idx, nonce)));
  }
  if let Some(t) = state.tail.as_deref().filter(|t| !t.is_empty()) {
    segs.push(Seg::Html(t.to_owned()));
  }
  Ok(segs)
}

fn collect_postponed_pending(state: &PostponedState, slots: &mut PostponedSlots, core: &mut StreamCore) -> Result<Vec<PendItem>, SsrError> {
  let nonce = valid_nonce(core.opts.nonce.as_deref());
  let mut pending = Vec::with_capacity(state.slots.len());
  for slot in &state.slots {
    let idx = slot_index(slot.id, core.base_id)?;
    if slot.is_head {
      slot_set(&mut core.head_slots, idx, ());
    }
    if slot.error_fallback_has_island {
      slot_set(&mut core.err_fb_islands, idx, ());
    }
    let fut = slots.take(&slot.key).unwrap_or_else(|| {
      let key = slot.key.clone();
      Box::pin(async move { Err(SsrError::from(format!("missing postponed slot: {key}"))) })
    });
    let err_fb = slot.error_fallback_html.as_deref().map(|h| splice_prelude_nonces(h, &slot.error_fallback_nonce_offsets, nonce, 0, core.opts.max_output_bytes).map(raw)).transpose()?;
    pending.push((slot.id, err_fb, fut));
  }
  Ok(pending)
}

impl StreamEngine {
  pub(super) fn try_from_postponed(state: &PostponedState, mut slots: PostponedSlots, opts: RenderOptions, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
    state.validate()?;
    validate_bootstrap(&opts)?;
    let opt_prefix = validate_identifier_prefix(opts.identifier_prefix.as_deref())?;
    let id_prefix = if opt_prefix.is_empty() {
      state.identifier_prefix.clone()
    } else if opt_prefix != state.identifier_prefix {
      return Err(SsrError::from("identifier_prefix conflicts with postponed state"));
    } else {
      opt_prefix.to_owned()
    };
    if let Some(max) = opts.max_suspense_boundaries
      && state.slots.len() > max
    {
      return Err(limit_err("suspense boundaries", max));
    }
    let has_slots = !state.slots.is_empty();
    let has_island = state.has_island;
    let has_boot = opts.has_bootstrap();
    let needs_script = has_slots || has_island || has_boot || !state.nonce_offsets.is_empty();
    let nonce_policy = if needs_script { opts.nonce_policy } else { NoncePolicy::Disabled };
    let nonce = require_script_nonce(opts.nonce.as_deref(), nonce_policy)?.map(str::to_owned);
    let nonce_ref = nonce.as_deref();
    let streaming_mode = opts.streaming_mode;
    let mut core = StreamCore::from_owned(opts, 0, to, id_prefix);
    core.nid = state.next_id;
    core.head_keys = HeadKeySet::from_vec(state.head_keys.clone());
    if core.opts.emit_link_headers {
      for hdr in &state.link_headers {
        if core.opts.response.append_validated_link_header(hdr.clone()) {
          core.link_headers.push(hdr.clone());
        }
      }
      core.synthesize_links_with(None);
    }
    let boot = has_boot.then_some(&core.opts);
    if has_slots && streaming_mode == StreamingMode::InOrder {
      let segs = split_prelude_with_spans(state, nonce_ref, core.opts.max_output_bytes)?;
      let mut io = Box::<InOrderMode>::default();
      io.has_island = has_island;
      io.buffered_bytes = segs_bytes(&segs);
      check_max_bytes(io.buffered_bytes, core.opts.max_output_bytes)?;
      io.q = VecDeque::from(segs);
      let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
      core.spawn(pending, None);
      return Ok(Self { core, mode: EngineMode::InOrder(io) });
    }
    let mut open = String::with_capacity(nonce_ref.map_or(8, |n| n.len() + 18));
    write_script(&mut open, nonce_ref, &[">"]);
    let tail_len = if has_slots { 0 } else { state.tail.as_deref().map_or(0, str::len) };
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 }) + tail_scripts_extra(has_island, boot, nonce_ref) + tail_len;
    let mut init = splice_prelude_nonces(&state.prelude, &state.nonce_offsets, nonce_ref, extra, core.opts.max_output_bytes)?;
    if has_slots {
      init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
      core.swap_emitted = true;
    }
    if has_island {
      init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
      core.island_emitted = true;
    }
    core.bootstrap_emitted = boot.is_some();
    if let Some(o) = boot {
      write_bootstrap_scripts(&mut init, nonce_ref, o);
    }
    if !has_slots {
      if let Some(ref tail) = state.tail {
        init.push_str(tail);
      }
      core.account_bytes(init.len())?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    core.account_bytes(init.len())?;
    let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
    let mut act = Vec::new();
    core.spawn(pending, Some(&mut act));
    Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: state.tail.clone(), open, act, ..OooMode::default() }) })
  }
}

pub fn resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> HtmlStream {
  let (to, cbs) = (make_to(&opts), opts.clone());
  stream_from_engine(StreamEngine::try_from_postponed(state, slots, opts, to), (&cbs,))
}

pub fn prepare_resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let fail = |e: SsrError| {
    opts.notify_error(&e);
    opts.notify_shell_error(&e);
    e
  };
  let to = make_to(&opts);
  let eng = StreamEngine::try_from_postponed(state, slots, opts.clone(), to).map_err(fail)?;
  Ok(PreparedStream::from_engine(eng, opts))
}
