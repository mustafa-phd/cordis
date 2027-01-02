use super::{
  HeadState, Seg, WalkBudget,
  emit::{alloc_slot_id, emit_slot_marker, push_defer, push_pend, push_seg},
};
use crate::{
  head::HeadCollector,
  html::{Attrs, Html, RevealOrder, TemplateChunkFlags},
  sanitize::TagFlags,
  scan::{Html5Scanner, Html5State, TemplateScanState},
  stream::{DeferFut, Pend, PendKind, SuspFut},
};
use std::{borrow::Cow, prelude::v1::*};

pub(in crate::stream) trait TmplSink {
  const HAS_TMPL: bool;
  fn state(&self) -> Option<&TemplateScanState> {
    None
  }
  fn suppresses_nonce(&self) -> bool {
    false
  }
  fn blocks_slot_markers(&self) -> bool {
    false
  }
  fn in_template(&self) -> bool {
    false
  }
  fn push_raw(&mut self, r: &str, out: &mut String);
  fn push_typed_chunk(&mut self, s: Cow<'static, str>, flags: TemplateChunkFlags, out: &mut String);
  fn emit(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool;
  #[inline(always)]
  fn emit_ok(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String)) {
    self.emit(out, elem, plain_text, |o, _| {
      write_fn(o);
      true
    });
  }
}
impl TmplSink for () {
  const HAS_TMPL: bool = false;
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    out.push_str(r);
  }
  #[inline(always)]
  fn push_typed_chunk(&mut self, s: Cow<'static, str>, _flags: TemplateChunkFlags, out: &mut String) {
    match s {
      Cow::Owned(owned) if out.is_empty() => *out = owned,
      other => out.push_str(&other),
    }
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, _: Option<(&str, TagFlags, bool)>, _: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    write_fn(out, 0)
  }
}
pub(in crate::stream) struct WithTmpl<'a>(pub(in crate::stream) &'a mut TemplateScanState, pub(in crate::stream) &'a mut String);
impl TmplSink for WithTmpl<'_> {
  const HAS_TMPL: bool = true;
  #[inline(always)]
  fn state(&self) -> Option<&TemplateScanState> {
    Some(self.0)
  }
  #[inline(always)]
  fn suppresses_nonce(&self) -> bool {
    Html5State::from(&**self.0).suppresses_nonce
  }
  #[inline(always)]
  fn blocks_slot_markers(&self) -> bool {
    Html5State::from(&**self.0).blocks_slot_markers
  }
  #[inline(always)]
  fn in_template(&self) -> bool {
    Html5State::from(&**self.0).in_template
  }
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    self.0.push(Some((Cow::Borrowed(r), TemplateChunkFlags::EMPTY)), out);
  }
  #[inline(always)]
  fn push_typed_chunk(&mut self, s: Cow<'static, str>, flags: TemplateChunkFlags, out: &mut String) {
    self.0.push(Some((s, flags)), out);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    self.0.emit_direct(out, self.1, elem, plain_text, write_fn)
  }
}

pub(in crate::stream) trait WalkMode {
  const TRACK_NONCES: bool = false;
  fn track_rawtext(&self) -> bool {
    false
  }
  fn wants_island_preload(&self) -> bool {
    false
  }
  fn id_prefix(&self) -> &str {
    ""
  }
  fn head_state_mut(&mut self) -> Option<&mut HeadState> {
    None
  }
  fn hoist_island_preload(&self) -> bool {
    false
  }
  fn on_head<T: TmplSink>(&mut self, v: Vec<Html>, _out: &mut String, _tmpl: &T, _budget: &mut WalkBudget, _scanning: bool) -> Option<Vec<Html>> {
    hoist_or_flatten_head(self.head_state_mut(), v)
  }
  fn on_root_attrs<T: TmplSink>(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _tmpl: &T, _budget: &mut WalkBudget, _scanning: bool) {
    if let Some(hs) = self.head_state_mut() {
      hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    }
  }
  fn on_island_preload<T: TmplSink>(&mut self, preload: Html, _out: &mut String, tmpl: &T, budget: &mut WalkBudget, _scanning: bool) {
    if self.hoist_island_preload()
      && !is_walk_blocked(tmpl, budget)
      && let Some(hs) = self.head_state_mut()
    {
      hs.hoisted.extend([preload]);
    }
  }
  fn seed_raw_context(&mut self, _out: &str, _budget: &mut WalkBudget) {}
  fn mark_dirty_tail(&mut self) {}
  fn on_head_tag(&mut self, _tag: &'static str, _ch: &mut Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> bool {
    false
  }
  fn on_async<T: TmplSink>(
    &mut self, (fb_node, _err_fb): (Option<Html>, Option<Box<Html>>), _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget, _scanning: bool,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  fn on_postponed<T: TmplSink>(
    &mut self, _key: Cow<'static, str>, fb: Html, _err_fb: Option<Box<Html>>, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((Some(fb), None))
  }
  fn on_deferred<T: TmplSink>(&mut self, _key: Cow<'static, str>, _fut: DeferFut, _out: &mut String, _tmpl: &T, _budget: &mut WalkBudget, _scanning: bool) {}
  fn on_end_slot(&mut self, _id: u64, _end_off: usize) {}
  fn record_nonce_offset(&mut self, _off: usize) {}
  fn is_ooo_list_mode(&self) -> bool {
    false
  }
  fn pend_slot_count(&self) -> usize {
    0
  }
  fn record_suspense_list(&mut self, _order: RevealOrder, _pend_start: usize) {}
  fn on_error_boundary_start<T: TmplSink>(&mut self, _fallback: Html, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget, _scanning: bool) -> Option<(u64, bool)> {
    None
  }
  fn on_error_boundary_end(&mut self, _id: u64, _out: &mut String, _budget: &mut WalkBudget) {}
}

pub(in crate::stream) struct ErrorBoundaryDef {
  pub(in crate::stream) id: u64,
  pub(in crate::stream) parent: Option<u64>,
  pub(in crate::stream) fallback: Html,
}

fn hoist_or_flatten_head(head: Option<&mut HeadState>, v: Vec<Html>) -> Option<Vec<Html>> {
  if let Some(hs) = head {
    hs.hoisted.extend(v);
    return None;
  }
  if v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_) | Html::HtmlAttrs(_) | Html::BodyAttrs(_))) {
    return Some(v);
  }
  let mut hc = HeadCollector::default();
  hc.extend(v);
  Some(hc.finish(None).0)
}
#[inline(always)]
fn is_walk_blocked<T: TmplSink>(tmpl: &T, budget: &WalkBudget) -> bool {
  if T::HAS_TMPL { tmpl.blocks_slot_markers() } else { budget.in_rawtext() }
}

#[derive(Default)]
pub(in crate::stream) struct BufferedWalk {
  pub(in crate::stream) hs: HeadState,
  pub(in crate::stream) segs: Vec<Seg>,
  pub(in crate::stream) pend: Pend,
  pub(in crate::stream) in_order: bool,
  pub(in crate::stream) is_head: bool,
  pub(in crate::stream) hoist_head: bool,
  pub(in crate::stream) hoist_island_preload: bool,
  pub(in crate::stream) track_rawtext: bool,
  pub(in crate::stream) blocked_defer: bool,
  pub(in crate::stream) dirty_tail: bool,
  pub(in crate::stream) blocked_slots: Vec<u64>,
  pub(in crate::stream) slot_scanners: Vec<(u64, Box<Html5Scanner>)>,
  pub(in crate::stream) error_boundaries: Vec<ErrorBoundaryDef>,
  pub(in crate::stream) eb_stack: Vec<u64>,
}
impl BufferedWalk {
  #[cold]
  #[inline(never)]
  fn seed_html5_from_prefix(&mut self, out: &str, budget: &mut WalkBudget) {
    self.track_rawtext = true;
    if let Some(pre) = self.hs.shell.0.as_deref() {
      budget.html5.apply(crate::scan::Html5Op::FeedRaw(pre));
    }
    for seg in &self.segs {
      match seg {
        Seg::Html(h) => budget.html5.apply(crate::scan::Html5Op::FeedRaw(h)),
        Seg::CleanHtml(h) if !Html5State::from(&budget.html5).is_root_data => budget.html5.apply(crate::scan::Html5Op::FeedRaw(h)),
        _ => {}
      }
    }
    if self.dirty_tail || !Html5State::from(&budget.html5).is_root_data {
      budget.html5.apply(crate::scan::Html5Op::FeedRaw(out));
    }
  }
  fn push_seg_clean(&mut self, out: &mut String, seg: Seg, budget: &mut WalkBudget) {
    let clean = !std::mem::take(&mut self.dirty_tail);
    push_seg(&mut self.segs, out, seg, budget, clean);
  }
  fn is_blocked<T: TmplSink>(&self, tmpl: &T, budget: &WalkBudget, scanning: bool) -> bool {
    self.blocked_defer || if T::HAS_TMPL { tmpl.blocks_slot_markers() } else { (scanning || self.track_rawtext) && budget.in_rawtext() }
  }
}
impl WalkMode for BufferedWalk {
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    self.track_rawtext
  }
  #[inline(always)]
  fn wants_island_preload(&self) -> bool {
    self.hoist_head || self.hoist_island_preload
  }
  fn seed_raw_context(&mut self, out: &str, budget: &mut WalkBudget) {
    if !self.track_rawtext {
      self.seed_html5_from_prefix(out, budget);
    }
  }
  #[inline(always)]
  fn mark_dirty_tail(&mut self) {
    self.dirty_tail = true;
  }
  fn on_head<T: TmplSink>(&mut self, v: Vec<Html>, out: &mut String, tmpl: &T, budget: &mut WalkBudget, scanning: bool) -> Option<Vec<Html>> {
    if !self.in_order && self.hoist_head {
      self.hs.hoisted.extend(v);
      return None;
    }
    if self.in_order {
      if !self.is_blocked(tmpl, budget, scanning) {
        self.push_seg_clean(out, Seg::Head(v), budget);
      }
      return None;
    }
    hoist_or_flatten_head(None, v)
  }
  fn on_root_attrs<T: TmplSink>(&mut self, is_body: bool, attrs: Attrs, out: &mut String, tmpl: &T, budget: &mut WalkBudget, scanning: bool) {
    if !self.in_order && self.hoist_head {
      self.hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    } else if self.in_order && (self.is_head || !self.is_blocked(tmpl, budget, scanning)) {
      self.push_seg_clean(out, Seg::RootAttrs(is_body, attrs), budget);
    }
  }
  fn on_island_preload<T: TmplSink>(&mut self, preload: Html, _out: &mut String, tmpl: &T, budget: &mut WalkBudget, scanning: bool) {
    if (self.hoist_head || self.hoist_island_preload) && !self.is_blocked(tmpl, budget, scanning) {
      self.hs.hoisted.extend([preload]);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if !self.in_order && self.hoist_head {
      self.hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), true);
      true
    } else if self.in_order && !self.blocked_defer {
      self.push_seg_clean(out, Seg::HeadTag(tag, std::mem::take(ch)), budget);
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, (_fb_node, err_fb): (Option<Html>, Option<Box<Html>>), content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget, scanning: bool,
  ) -> Option<(Option<Html>, Option<u64>)> {
    let blocked = self.is_blocked(tmpl, budget, scanning);
    self.in_order = true;
    let id = push_pend(&mut self.pend.0, &mut self.pend.1, err_fb, content, budget)?;
    if blocked {
      self.blocked_slots.push(id);
    }
    if !Html5State::from(&budget.html5).is_root_data {
      self.slot_scanners.push((id, Box::new(budget.html5.clone())));
    }
    self.push_seg_clean(out, Seg::Slot(id), budget);
    None
  }
  fn on_deferred<T: TmplSink>(&mut self, key: Cow<'static, str>, fut: DeferFut, out: &mut String, tmpl: &T, budget: &mut WalkBudget, scanning: bool) {
    if self.is_blocked(tmpl, budget, scanning) {
      return;
    }
    self.in_order = true;
    if let Some(id) = push_defer(&mut self.pend.0, &mut self.pend.1, key, fut, budget) {
      self.push_seg_clean(out, Seg::Slot(id), budget);
    }
  }
  fn on_error_boundary_start<T: TmplSink>(&mut self, fallback: Html, out: &mut String, _tmpl: &mut T, budget: &mut WalkBudget, _scanning: bool) -> Option<(u64, bool)> {
    self.in_order = true;
    let id = alloc_slot_id(&mut self.pend.1, budget)?;
    let parent = self.eb_stack.last().copied();
    self.error_boundaries.push(ErrorBoundaryDef { id, parent, fallback });
    self.eb_stack.push(id);
    self.push_seg_clean(out, Seg::ErrorBoundaryStart(id), budget);
    Some((id, false))
  }
  fn on_error_boundary_end(&mut self, id: u64, out: &mut String, budget: &mut WalkBudget) {
    self.eb_stack.pop();
    self.push_seg_clean(out, Seg::ErrorBoundaryEnd(id), budget);
  }
}

pub(in crate::stream) struct SuspenseListGroup {
  pub(in crate::stream) order: RevealOrder,
  pub(in crate::stream) slots: Vec<u64>,
}

pub(in crate::stream) struct OooWalk<'a, 'b, 'l, 'p> {
  pub(in crate::stream) head: Option<&'a mut HeadState>,
  pub(in crate::stream) pend: Option<&'b mut Pend>,
  pub(in crate::stream) lists: Option<&'l mut Vec<SuspenseListGroup>>,
  pub(in crate::stream) error_boundaries: Option<&'l mut Vec<ErrorBoundaryDef>>,
  pub(in crate::stream) slot_ebs: Option<&'l mut Vec<(u64, u64)>>,
  pub(in crate::stream) eb_stack: Vec<u64>,
  pub(in crate::stream) id_prefix: &'p str,
  pub(in crate::stream) hoist_island_preload: bool,
}
impl WalkMode for OooWalk<'_, '_, '_, '_> {
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    self.pend.is_some() || self.head.is_some()
  }
  #[inline(always)]
  fn wants_island_preload(&self) -> bool {
    self.hoist_island_preload && self.head.is_some()
  }
  fn id_prefix(&self) -> &str {
    self.id_prefix
  }
  fn head_state_mut(&mut self) -> Option<&mut HeadState> {
    self.head.as_deref_mut()
  }
  fn hoist_island_preload(&self) -> bool {
    self.hoist_island_preload
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, (fb_node, err_fb): (Option<Html>, Option<Box<Html>>), content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget, _scanning: bool,
  ) -> Option<(Option<Html>, Option<u64>)> {
    let blocked = is_walk_blocked(tmpl, budget);
    let slot_id = match self.pend.as_deref_mut().filter(|_| !blocked) {
      Some((v, nid)) => {
        let id = push_pend(v, nid, err_fb, content, budget)?;
        if let Some(&eb_id) = self.eb_stack.last()
          && let Some(slot_ebs) = self.slot_ebs.as_deref_mut()
        {
          slot_ebs.push((id, eb_id));
        }
        emit_slot_marker(tmpl, out, self.id_prefix, id);
        Some(id)
      }
      None => None,
    };
    Some((fb_node, slot_id))
  }
  fn on_deferred<T: TmplSink>(&mut self, key: Cow<'static, str>, fut: DeferFut, _out: &mut String, tmpl: &T, budget: &mut WalkBudget, _scanning: bool) {
    if let Some((v, nid)) = self.pend.as_deref_mut().filter(|_| !is_walk_blocked(tmpl, budget))
      && let Some(id) = push_defer(v, nid, key, fut, budget)
      && let Some(&eb_id) = self.eb_stack.last()
      && let Some(slot_ebs) = self.slot_ebs.as_deref_mut()
    {
      slot_ebs.push((id, eb_id));
    }
  }
  fn on_error_boundary_start<T: TmplSink>(&mut self, fallback: Html, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget, _scanning: bool) -> Option<(u64, bool)> {
    if is_walk_blocked(tmpl, budget) || self.error_boundaries.is_none() {
      return None;
    }
    let (_, nid) = self.pend.as_deref_mut()?;
    let id = alloc_slot_id(nid, budget)?;
    let parent = self.eb_stack.last().copied();
    if let Some(ebs) = self.error_boundaries.as_deref_mut() {
      ebs.push(ErrorBoundaryDef { id, parent, fallback });
    }
    self.eb_stack.push(id);
    emit_slot_marker(tmpl, out, self.id_prefix, id);
    Some((id, true))
  }
  fn on_error_boundary_end(&mut self, _id: u64, _out: &mut String, _budget: &mut WalkBudget) {
    self.eb_stack.pop();
  }
  fn is_ooo_list_mode(&self) -> bool {
    self.pend.is_some() && self.lists.is_some()
  }
  fn pend_slot_count(&self) -> usize {
    self.pend.as_deref().map_or(0, |(v, _)| v.len())
  }
  fn record_suspense_list(&mut self, order: RevealOrder, pend_start: usize) {
    if let (Some((v, _)), Some(lists)) = (self.pend.as_deref(), self.lists.as_deref_mut()) {
      let slots: Vec<u64> = v[pend_start..].iter().filter_map(|(id, kind)| matches!(kind, PendKind::Slot(..)).then_some(*id)).collect();
      if slots.len() > 1 {
        lists.push(SuspenseListGroup { order, slots });
      }
    }
  }
}
