mod state;

pub use state::{PostponedSlot, PostponedSlots, PostponedState, PprKey, PprKeyRing};

use super::{
  AttrCollector, DocSplice, HtmlStream, PendItem, PendKind, PreparedStream, SWAP_RUNTIME_BODY, SpliceTrack, StreamCore, To, assemble_with_root_attrs_tracked,
  blocking::resolve_blocking_slice_inner,
  check_aborted, check_max_bytes,
  engine::{EngineMode, StreamEngine},
  find_closing_tail_start_with_head,
  in_order::InOrderMode,
  limit_err, make_to, notify_prepare_err, require_script_nonce, shell_timeout_to, slot_index, slot_set, stream_from_engine_cbs, tail_scripts_extra, validate_bootstrap,
  walk::{HeadShell, HeadState, Seg, TmplSink, WalkBudget, WalkMode, alloc_slot_id, emit_slot_marker, segs_bytes, walk_body_then_head, walk_with_sink},
};
#[cfg(feature = "json")]
use super::{import_map_tag_len, resolve_import_map, write_import_map_tag};
use crate::{
  error::SsrError,
  head::{HeadKeySet, LinkHeaderSet},
  html::{Html, raw},
  response::{NoncePolicy, RenderOptions, StreamingMode, validate_identifier_prefix},
};
use std::{
  borrow::Cow,
  collections::{HashSet, VecDeque},
  prelude::v1::*,
};

#[derive(Default)]
struct FallbackWalk {
  nonce_offsets: Vec<usize>,
}
impl WalkMode for FallbackWalk {
  const TRACK_NONCES: bool = true;
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    self.nonce_offsets.push(off);
  }
}

struct PrerenderWalk<'a> {
  head: Option<&'a mut HeadState>,
  slots: &'a mut Vec<PostponedSlot>,
  seen_keys: &'a mut HashSet<String>,
  nid: &'a mut u64,
  is_head: bool,
  id_prefix: &'a str,
  slot_depth: usize,
  pre_slot_count: usize,
  pre_nonce_offsets: Vec<usize>,
  nonce_offsets: Vec<usize>,
}
impl<'a> PrerenderWalk<'a> {
  fn new(head: Option<&'a mut HeadState>, slots: &'a mut Vec<PostponedSlot>, seen_keys: &'a mut HashSet<String>, nid: &'a mut u64, is_head: bool, id_prefix: &'a str) -> Self {
    Self { head, slots, seen_keys, nid, is_head, id_prefix, slot_depth: 0, pre_slot_count: 0, pre_nonce_offsets: Vec::new(), nonce_offsets: Vec::new() }
  }
}
impl WalkMode for PrerenderWalk<'_> {
  const TRACK_NONCES: bool = true;
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    true
  }
  #[inline(always)]
  fn wants_island_preload(&self) -> bool {
    self.head.is_some()
  }
  fn id_prefix(&self) -> &str {
    self.id_prefix
  }
  fn head_state_mut(&mut self) -> Option<&mut HeadState> {
    self.head.as_deref_mut()
  }
  fn hoist_island_preload(&self) -> bool {
    true
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if self.slot_depth == 0
      && let Some(hs) = self.head.as_deref_mut()
    {
      let capture_first = hs.shell.0.is_none();
      hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
      if capture_first {
        self.pre_nonce_offsets = std::mem::take(&mut self.nonce_offsets);
        self.pre_slot_count = self.slots.len();
      }
      true
    } else {
      false
    }
  }
  fn on_postponed<T: TmplSink>(&mut self, key: Cow<'static, str>, fb: Html, err_fb: Option<Box<Html>>, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
    if budget.in_rawtext() || self.slot_depth != 0 {
      return Some((Some(fb), None));
    }
    if self.seen_keys.contains(key.as_ref()) {
      budget.err.get_or_insert_with(|| SsrError::Codec(format!("duplicate postponed slot key: {key}")));
      return None;
    }
    let id = alloc_slot_id(self.nid, budget)?;
    let (error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island) = if let Some(efb) = err_fb {
      let mut fb_html = String::new();
      let mut fb_island = false;
      let mut fb_walk = FallbackWalk::default();
      let mut fb_budget = WalkBudget::new(budget.base_bytes.saturating_add(out.len()), budget.max_bytes, budget.max_suspense);
      fb_budget.server_island_key = budget.server_island_key.clone();
      fb_budget.server_island_base_path = budget.server_island_base_path.clone();
      walk_with_sink::<_, _, _, false>([*efb], &mut fb_html, &mut fb_island, (None, false), &mut fb_budget, &mut fb_walk, ());
      if let Some(e) = fb_budget.err {
        budget.err = Some(e);
        return None;
      }
      (Some(fb_html), fb_walk.nonce_offsets, fb_island)
    } else {
      (None, Vec::new(), false)
    };
    let start = out.len();
    emit_slot_marker(tmpl, out, self.id_prefix, id);
    let key = key.into_owned();
    self.seen_keys.insert(key.clone());
    self.slots.push(PostponedSlot { id, key, is_head: self.is_head, prelude_span: (start, start), error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island });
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
    self.nonce_offsets.push(off);
  }
}

fn shift_region(offsets: &mut [usize], slots: &mut [PostponedSlot], s: usize, old_len: usize, new_len: usize) {
  let shift_start = |p: usize| if p >= s + old_len { p - old_len + new_len } else { p };
  let shift_end = |p: usize| if p > s && p >= s + old_len { p - old_len + new_len } else { p };
  offsets.iter_mut().for_each(|o| *o = shift_start(*o));
  slots.iter_mut().for_each(|sl| sl.prelude_span = (shift_start(sl.prelude_span.0), shift_end(sl.prelude_span.1)));
}
fn add_span_base(slots: &mut [PostponedSlot], base: usize) {
  slots.iter_mut().for_each(|sl| sl.prelude_span = (sl.prelude_span.0 + base, sl.prelude_span.1 + base));
}
fn map_body_pos_through_splices(pos: usize, splices: &[DocSplice], is_end: bool) -> usize {
  let delta: isize =
    splices.iter().take_while(|sp| if is_end { pos > sp.start } else { pos >= sp.start }).filter(|sp| pos >= sp.end).map(|sp| sp.rep_len as isize - (sp.end - sp.start) as isize).sum();
  (pos as isize + delta) as usize
}

struct PrerenderTrack<'a> {
  pre_offsets: Vec<usize>,
  head_offsets: Vec<usize>,
  body_offsets: Vec<usize>,
  out_offsets: Vec<usize>,
  slots: &'a mut [PostponedSlot],
  pre_slot_end: usize,
  body_slot_end: usize,
  used_splices: bool,
}
impl SpliceTrack for PrerenderTrack<'_> {
  fn on_pre_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_region(&mut self.pre_offsets, &mut self.slots[..self.pre_slot_end], s, old_len, new_len);
  }
  fn on_body_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_region(&mut self.body_offsets, &mut self.slots[self.pre_slot_end..self.body_slot_end], s, old_len, new_len);
  }
  fn on_join_pre(&mut self, head_base: usize, head_map_pos: usize, head_map_len: usize, body_base: usize) {
    if head_map_len > 0 {
      shift_region(&mut self.head_offsets, &mut self.slots[self.body_slot_end..], head_map_pos, 0, head_map_len);
    }
    add_span_base(&mut self.slots[self.body_slot_end..], head_base);
    add_span_base(&mut self.slots[self.pre_slot_end..self.body_slot_end], body_base);
    self.out_offsets = Vec::with_capacity(self.pre_offsets.len() + self.head_offsets.len() + self.body_offsets.len());
    self.out_offsets.extend(&self.pre_offsets);
    self.out_offsets.extend(self.head_offsets.iter().map(|&o| head_base + o));
    self.out_offsets.extend(self.body_offsets.iter().map(|&o| body_base + o));
    self.used_splices = true;
  }
  fn on_final_splice(&mut self, s: usize, old_len: usize, new_len: usize) {
    shift_region(&mut self.out_offsets, self.slots, s, old_len, new_len);
  }
  fn on_doc_splices(&mut self, splices: &[DocSplice]) {
    self.out_offsets = Vec::with_capacity(self.body_offsets.len() + self.head_offsets.len());
    let (mut bi, mut hi, mut delta) = (0usize, 0usize, 0isize);
    let mut head_slices = [(0usize, 0usize, 0usize); 2];
    let mut head_slice_count = 0usize;
    for &DocSplice { start: s, end: e, rep_len, head_range } in splices {
      while bi < self.body_offsets.len() && self.body_offsets[bi] < s {
        self.out_offsets.push((self.body_offsets[bi] as isize + delta) as usize);
        bi += 1;
      }
      if let Some((h_start, h_end)) = head_range {
        let slice_base = (s as isize + delta) as usize;
        if head_slice_count < head_slices.len() {
          head_slices[head_slice_count] = (h_start, h_end, slice_base);
          head_slice_count += 1;
        }
        while hi < self.head_offsets.len() && self.head_offsets[hi] < h_end {
          if self.head_offsets[hi] >= h_start {
            self.out_offsets.push(slice_base + (self.head_offsets[hi] - h_start));
          }
          hi += 1;
        }
      }
      while bi < self.body_offsets.len() && self.body_offsets[bi] < e {
        bi += 1;
      }
      delta += rep_len as isize - (e - s) as isize;
    }
    while bi < self.body_offsets.len() {
      self.out_offsets.push((self.body_offsets[bi] as isize + delta) as usize);
      bi += 1;
    }
    for slot in &mut self.slots[..self.body_slot_end] {
      slot.prelude_span = (map_body_pos_through_splices(slot.prelude_span.0, splices, false), map_body_pos_through_splices(slot.prelude_span.1, splices, true));
    }
    let hs = &head_slices[..head_slice_count];
    let map_head = |pos: usize, is_end: bool| {
      for &(h_start, h_end, slice_base) in hs {
        if if is_end { pos >= h_start && pos <= h_end } else { pos >= h_start && pos < h_end } {
          return slice_base + (pos - h_start);
        }
      }
      hs.last().map_or(pos, |&(h_start, _, slice_base)| slice_base + pos.saturating_sub(h_start))
    };
    for slot in &mut self.slots[self.body_slot_end..] {
      slot.prelude_span = (map_head(slot.prelude_span.0, false), map_head(slot.prelude_span.1, true));
    }
    self.used_splices = true;
  }
}

fn assemble_prerender_prelude(
  shell: HeadShell, (head_html, body): (String, String), attrs: &[AttrCollector; 2], (pre_offsets, head_offsets, body_offsets): (Vec<usize>, Vec<usize>, Vec<usize>), slots: &mut [PostponedSlot],
  (pre_slot_end, body_slot_end): (usize, usize), max_output_bytes: Option<usize>,
) -> Result<(String, Vec<usize>), SsrError> {
  let mut track = PrerenderTrack { pre_offsets, head_offsets, body_offsets, out_offsets: Vec::new(), slots, pre_slot_end, body_slot_end, used_splices: false };
  let (res, _) = assemble_with_root_attrs_tracked(shell, head_html, body, attrs, (None, false, 0, max_output_bytes), &mut track)?;
  Ok((res, if track.used_splices { track.out_offsets } else { track.body_offsets }))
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
  let (mut walk_state, mut has_island, mut head_keys, mut link_headers) = ((Vec::new(), HashSet::new(), 0u64), false, HeadKeySet::default(), Vec::new());
  let (mut pre_offsets, mut body_offsets, mut head_offsets, mut pre_slot_end, mut body_slot_end) = (Vec::new(), Vec::new(), Vec::new(), 0, 0);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries).with_server_island_opts(opts);
  let (shell, head_html, mut body, root_attrs) = walk_body_then_head(
    html,
    None,
    (&mut budget, &mut has_island, &mut head_keys),
    &mut walk_state,
    (
      |(slots, seen_keys, nid), html, hs, body, hi, n, b| {
        let mut pw = PrerenderWalk::new(Some(hs), slots, seen_keys, nid, false, &identifier_prefix);
        walk_with_sink::<_, _, _, false>([html], body, hi, (n, false), b, &mut pw, ());
        (pre_offsets, body_offsets, pre_slot_end, body_slot_end) = (pw.pre_nonce_offsets, pw.nonce_offsets, pw.pre_slot_count, slots.len());
      },
      |_, hoisted| {
        if opts.emit_link_headers {
          LinkHeaderSet::default().collect(Some(hoisted), &[], &[], &[], |hdr| link_headers.push(hdr));
        }
        Ok(())
      },
      |(slots, seen_keys, nid), hoisted, hh, hi, n, b| {
        let mut hpw = PrerenderWalk::new(None, slots, seen_keys, nid, true, &identifier_prefix);
        walk_with_sink::<_, _, _, false>(hoisted, hh, hi, (n, false), b, &mut hpw, ());
        head_offsets = hpw.nonce_offsets;
      },
    ),
  )?;
  let (mut slots, _, nid) = walk_state;
  let tail = find_closing_tail_start_with_head(&body, Some((&shell, &head_html)), |idx| budget.tail_root_data(idx)).map(|idx| body.split_off(idx));
  let (prelude, nonce_offsets) =
    assemble_prerender_prelude(shell, (head_html, body), &root_attrs, (pre_offsets, head_offsets, body_offsets), &mut slots, (pre_slot_end, body_slot_end), opts.max_output_bytes)?;
  check_max_bytes(prelude.len().saturating_add(tail.as_deref().map_or(0, str::len)), opts.max_output_bytes)?;
  let emitted_bytes = prelude.len();
  let mut state = PostponedState {
    prelude,
    tail,
    slots,
    nonce_offsets,
    head_keys: Vec::from(&head_keys),
    has_island,
    link_headers,
    emitted_bytes,
    next_id: nid,
    identifier_prefix,
    ordered_spans: Vec::new(),
    static_bytes: 0,
    static_nonce_count: 0,
    has_error_fallback_script: false,
    #[cfg(feature = "json")]
    import_map_pos: 0,
  };
  state.init_in_order_index();
  debug_assert!(state.validate().is_ok());
  Ok(state)
}

fn splice_prelude_nonces(
  prelude: &str, offsets: &[usize], nonce: Option<&str>, import_map: Option<(usize, &str, Option<&str>)>, extra_cap: usize, max_bytes: Option<usize>,
) -> Result<String, SsrError> {
  let nonce_extra = nonce.map_or(0, |n| offsets.len().saturating_mul(n.len().saturating_add(9)));
  #[cfg(feature = "json")]
  let map_extra = import_map.map_or(0, |(_, m, n)| import_map_tag_len(m, n));
  #[cfg(not(feature = "json"))]
  let map_extra = 0usize;
  check_max_bytes(prelude.len().saturating_add(nonce_extra).saturating_add(map_extra), max_bytes)?;
  let mut idx = 0;
  Ok(splice_slice_nonces(prelude, (0, prelude.len()), offsets, &mut idx, nonce, import_map, extra_cap))
}

#[cfg(feature = "json")]
fn push_import_map_at(out: &mut String, src: &str, prev: usize, pos: usize, map: &str, map_nonce: Option<&str>) -> usize {
  out.push_str(&src[prev..pos]);
  write_import_map_tag(out, map, map_nonce);
  pos
}

fn splice_slice_nonces(
  src: &str, (start, end): (usize, usize), offsets: &[usize], nonce_idx: &mut usize, nonce: Option<&str>, import_map: Option<(usize, &str, Option<&str>)>, extra_cap: usize,
) -> String {
  let mut seg_end_idx = *nonce_idx;
  while seg_end_idx < offsets.len() && offsets[seg_end_idx] <= end {
    seg_end_idx += 1;
  }
  let sub = &offsets[*nonce_idx..seg_end_idx];
  *nonce_idx = seg_end_idx;
  #[cfg(feature = "json")]
  let map_extra = import_map.map_or(0, |(_, m, n)| import_map_tag_len(m, n));
  #[cfg(not(feature = "json"))]
  let map_extra = {
    let _ = import_map;
    0usize
  };
  let Some(n) = nonce.filter(|_| !sub.is_empty()) else {
    let mut out = String::with_capacity((end - start).saturating_add(map_extra).saturating_add(extra_cap));
    #[cfg(feature = "json")]
    let prev = import_map.map_or(start, |(pos, map, map_nonce)| push_import_map_at(&mut out, src, start, pos, map, map_nonce));
    #[cfg(not(feature = "json"))]
    let prev = start;
    out.push_str(&src[prev..end]);
    return out;
  };
  let mut out = String::with_capacity((end - start).saturating_add(sub.len().saturating_mul(n.len() + 9)).saturating_add(map_extra).saturating_add(extra_cap));
  let mut prev = start;
  #[cfg(feature = "json")]
  let mut pending_map = import_map;
  for &off in sub {
    #[cfg(feature = "json")]
    if let Some((pos, map, map_nonce)) = pending_map.take_if(|(pos, _, _)| *pos < off) {
      prev = push_import_map_at(&mut out, src, prev, pos, map, map_nonce);
    }
    out.push_str(&src[prev..off]);
    out.push_str(" nonce=\"");
    out.push_str(n);
    out.push('"');
    prev = off;
    #[cfg(feature = "json")]
    if let Some((_, map, map_nonce)) = pending_map.take_if(|(pos, _, _)| *pos == off) {
      if src.as_bytes().get(off) == Some(&b'>') {
        out.push('>');
        prev = off + 1;
      }
      write_import_map_tag(&mut out, map, map_nonce);
    }
  }
  #[cfg(feature = "json")]
  if let Some((pos, map, map_nonce)) = pending_map {
    prev = push_import_map_at(&mut out, src, prev, pos, map, map_nonce);
  }
  out.push_str(&src[prev..end]);
  out
}

fn split_prelude_with_spans(state: &PostponedState, nonce: Option<&str>, max_bytes: Option<usize>) -> Result<Vec<Seg>, SsrError> {
  let active_nonce = nonce.filter(|_| state.static_nonce_count > 0);
  let nonce_extra = active_nonce.map_or(0, |n| state.static_nonce_count.saturating_mul(n.len() + 9));
  let tail_len = state.tail.as_deref().map_or(0, str::len);
  check_max_bytes(state.static_bytes.saturating_add(nonce_extra).saturating_add(tail_len), max_bytes)?;

  let mut segs = Vec::with_capacity(state.ordered_spans.len() * 2 + 2);
  let mut cur = 0usize;
  let mut nonce_idx = 0usize;
  let push_html = |segs: &mut Vec<Seg>, from: usize, to: usize, nonce_idx: &mut usize| {
    if to > from {
      let html = match active_nonce {
        Some(n) => splice_slice_nonces(&state.prelude, (from, to), &state.nonce_offsets, nonce_idx, Some(n), None, 0),
        None => state.prelude[from..to].to_owned(),
      };
      segs.push(Seg::Html(html));
    }
  };
  for &(start, end, id) in &state.ordered_spans {
    push_html(&mut segs, cur, start, &mut nonce_idx);
    if active_nonce.is_some() {
      while nonce_idx < state.nonce_offsets.len() && state.nonce_offsets[nonce_idx] < end {
        nonce_idx += 1;
      }
    }
    segs.push(Seg::Slot(id));
    cur = end;
  }
  push_html(&mut segs, cur, state.prelude.len(), &mut nonce_idx);
  if let Some(t) = state.tail.as_deref().filter(|t| !t.is_empty()) {
    segs.push(Seg::Html(t.to_owned()));
  }
  Ok(segs)
}

fn collect_postponed_pending(state: &PostponedState, slots: &mut PostponedSlots, core: &mut StreamCore) -> Result<Vec<PendItem>, SsrError> {
  let nonce = core.opts.nonce.as_deref();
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
    let err_fb = slot.error_fallback_html.as_deref().map(|h| splice_prelude_nonces(h, &slot.error_fallback_nonce_offsets, nonce, None, 0, core.opts.max_output_bytes).map(raw)).transpose()?;
    pending.push((slot.id, PendKind::Slot(err_fb, fut)));
  }
  Ok(pending)
}

impl StreamEngine {
  fn try_from_postponed(state: &PostponedState, mut slots: PostponedSlots, opts: RenderOptions, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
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
    let streaming_mode = opts.streaming_mode;
    let has_prelude_nonces = if has_slots && streaming_mode == StreamingMode::InOrder { state.static_nonce_count > 0 } else { !state.nonce_offsets.is_empty() };
    let needs_script = (has_slots && streaming_mode == StreamingMode::OutOfOrder) || has_island || has_boot || has_prelude_nonces || state.has_error_fallback_script;
    let nonce_policy = if needs_script { opts.nonce_policy } else { NoncePolicy::Disabled };
    require_script_nonce(opts.nonce.as_deref(), nonce_policy)?;
    let mut core = StreamCore::from_owned(opts, 0, to, id_prefix);
    core.nid = state.next_id;
    core.head_keys = HeadKeySet::from_slice(&state.head_keys);
    if core.opts.emit_link_headers && (!state.link_headers.is_empty() || !core.opts.bootstrap_scripts.is_empty() || !core.opts.bootstrap_modules.is_empty()) {
      let (opts_ref, link_headers) = (&core.opts, &mut core.link_headers);
      core.emitted_links.collect(None, &opts_ref.bootstrap_scripts, &opts_ref.bootstrap_modules, &state.link_headers, |hdr| {
        if opts_ref.response.append_validated_link_header(hdr.clone()) {
          link_headers.push(hdr);
        }
      });
    }
    if has_slots && streaming_mode == StreamingMode::InOrder {
      let segs = split_prelude_with_spans(state, core.opts.nonce.as_deref(), core.opts.max_output_bytes)?;
      let mut io = Box::<InOrderMode>::default();
      io.has_island = has_island;
      io.buffered_bytes = segs_bytes(&segs);
      check_max_bytes(io.buffered_bytes, core.opts.max_output_bytes)?;
      io.q = VecDeque::from(segs);
      let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
      core.spawn(pending, None);
      return Ok(Self { core, mode: EngineMode::InOrder(io) });
    }
    let nonce_ref = core.opts.nonce.as_deref();
    #[cfg(feature = "json")]
    let import_map = resolve_import_map(core.opts.has_import_map().then_some(&core.opts), nonce_ref).map(|(m, n)| (state.import_map_pos, m, n));
    #[cfg(not(feature = "json"))]
    let import_map = None;
    let boot = core.opts.has_tail_bootstrap().then_some(&core.opts);
    let open = Self::make_script_open(nonce_ref);
    let tail_len = if has_slots { 0 } else { state.tail.as_deref().map_or(0, str::len) };
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 }) + tail_scripts_extra(has_island, boot, nonce_ref) + tail_len;
    let mut init = splice_prelude_nonces(&state.prelude, &state.nonce_offsets, nonce_ref, import_map, extra, core.opts.max_output_bytes)?;
    #[cfg(feature = "json")]
    if import_map.is_some() {
      core.import_map_emitted = true;
    }
    Self::append_ooo_scripts(&mut core, &mut init, &open, has_slots, has_island, false);
    if !has_slots {
      if let Some(ref tail) = state.tail {
        init.push_str(tail);
      }
      core.account_bytes(init.len())?;
      return Ok(Self::queued_ooo_chunk(core, init));
    }
    let pending = collect_postponed_pending(state, &mut slots, &mut core)?;
    Self::finish_ooo_pending(core, init, state.tail.clone(), open, pending)
  }
}

pub fn resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> HtmlStream {
  let to = make_to(&opts);
  let cbs = (opts.on_shell_ready.clone(), opts.on_shell_error.clone(), opts.on_error.clone());
  stream_from_engine_cbs(StreamEngine::try_from_postponed(state, slots, opts, to), cbs)
}

pub fn prepare_resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let to = make_to(&opts);
  let eng = StreamEngine::try_from_postponed(state, slots, opts.clone(), to).map_err(|e| notify_prepare_err(&opts, e))?;
  Ok(PreparedStream::from_engine(eng, opts))
}
