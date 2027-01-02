mod emit;
mod modes;

pub(super) use emit::{alloc_slot_id, deferred_entry_bytes, emit_slot_marker, initial_capacity, push_segs_front, segs_bytes, shell_bytes, take_single_html_tagged, write_one_elem_attr};
pub(super) use modes::{BufferedWalk, ErrorBoundaryDef, OooWalk, SuspenseListGroup, TmplSink, WalkMode, WithTmpl};

use super::{AttrCollector, REC_WALK_DEPTH, limit_err};
use crate::{
  error::SsrError,
  escape::write_escaped_text,
  head::{HeadCollector, HeadKeySet},
  html::{Attrs, ClientDirective, DeferredPayload, Html, RevealOrder, SuspenseListTail},
  http::is_same_origin_path,
  response::RenderOptions,
  sanitize::{TagFlag, TagFlags, sanitize_precedence},
  scan::{Html5Op, Html5Scanner, Html5State},
  server_island::{DEFAULT_SERVER_ISLAND_BASE_PATH, ServerIslandCipherRing, compute_expiry_secs, encrypted_server_island_payload_len, resolve_server_island_endpoint, try_now_epoch_secs},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cordis_integrity::ascii::push_u64;
use emit::{island_open_min_bytes, server_island_open_min_bytes, take_prefix_keeping_cap, write_budgeted_attr, write_island_open_prefix};
use std::{borrow::Cow, prelude::v1::*, sync::Arc, time::Duration};

pub(super) type HeadShell = (Option<String>, Option<&'static str>);

#[derive(Default)]
pub(super) struct HeadState {
  pub(super) hoisted: HeadCollector,
  pub(super) shell: HeadShell,
}
impl HeadState {
  pub(super) fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.shell.0.is_none() {
      if let Some(b) = budget {
        b.set_base_bytes(b.base_bytes.saturating_add(out.len()).saturating_add(if defer_close { tag.len() + 3 } else { 0 }));
      }
      self.shell.0 = Some(take_prefix_keeping_cap(out));
      if defer_close {
        self.shell.1 = Some(tag);
        return;
      }
    }
    out.extend(["</", tag, ">"]);
  }
}

enum Frame {
  Node(Html),
  Close(&'static str, TagFlags, bool),
  EndSlot(u64),
  EndErrorBoundary(u64, bool),
  SetHideFallback(bool),
  EndSuspenseList(RevealOrder, usize, bool),
}
pub(super) enum Seg {
  Html(String),
  CleanHtml(String),
  Head(Vec<Html>),
  HeadTag(&'static str, Vec<Html>),
  RootAttrs(bool, Attrs),
  Slot(u64),
  ErrorBoundaryStart(u64),
  ErrorBoundaryEnd(u64),
  DeferredData(Cow<'static, str>, Result<DeferredPayload, super::DeferredErrPayload>),
  CloseHeadTemplate(u64),
}

pub(super) struct WalkBudget {
  pub(super) base_bytes: usize,
  pub(super) max_bytes: Option<usize>,
  pub(super) limit: usize,
  pub(super) max_suspense: Option<usize>,
  pub(super) html5: Html5Scanner,
  pub(in crate::stream) saw_raw: bool,
  head_non_root_data: bool,
  body_root_data: Option<bool>,
  last_raw_end: usize,
  pub(in crate::stream) server_island_ciphers: Option<Arc<ServerIslandCipherRing>>,
  pub(in crate::stream) server_island_base_path: Option<String>,
  pub(in crate::stream) server_island_ttl: Option<Duration>,
  pub(super) err: Option<SsrError>,
}
impl WalkBudget {
  pub(super) fn new(base: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    Self::with_scanner(base, max_bytes, max_suspense, Html5Scanner::default())
  }
  pub(super) fn with_scanner(base: usize, max_bytes: Option<usize>, max_suspense: Option<usize>, html5: Html5Scanner) -> Self {
    let mut b = Self {
      base_bytes: 0,
      max_bytes,
      limit: usize::MAX,
      max_suspense,
      html5,
      saw_raw: false,
      head_non_root_data: false,
      body_root_data: None,
      last_raw_end: 0,
      server_island_ciphers: None,
      server_island_base_path: None,
      server_island_ttl: None,
      err: None,
    };
    b.set_base_bytes(base);
    b
  }
  pub(in crate::stream) fn with_server_island_opts(mut self, opts: &RenderOptions) -> Self {
    self.server_island_ciphers = opts.server_island_cipher_ring();
    self.server_island_base_path = opts.server_island_base_path.clone();
    self.server_island_ttl = opts.server_island_ttl;
    self
  }
  pub(in crate::stream) fn child_budget(&self, base_bytes: usize) -> Self {
    let mut b = Self::new(base_bytes, self.max_bytes, self.max_suspense);
    b.server_island_ciphers = self.server_island_ciphers.clone();
    b.server_island_base_path = self.server_island_base_path.clone();
    b.server_island_ttl = self.server_island_ttl;
    b
  }
  #[inline(always)]
  pub(in crate::stream) fn tail_root_data(&self, idx: usize) -> Option<bool> {
    if self.head_non_root_data {
      None
    } else if !self.saw_raw {
      Some(true)
    } else if self.last_raw_end <= idx {
      self.body_root_data
    } else {
      None
    }
  }
  #[inline(always)]
  pub(in crate::stream) fn reset_context(&mut self) {
    self.html5.apply(Html5Op::Reset);
  }
  #[inline(always)]
  pub(super) fn in_rawtext(&self) -> bool {
    Html5State::from(&self.html5).blocks_slot_markers
  }
  #[inline(always)]
  pub(super) fn in_template(&self) -> bool {
    Html5State::from(&self.html5).in_template
  }
  #[inline(always)]
  fn suppresses_nonce(&self) -> bool {
    Html5State::from(&self.html5).suppresses_nonce
  }
  #[cold]
  #[inline(never)]
  fn fail_limit(&mut self, what: &str, max: usize) -> bool {
    self.err.get_or_insert_with(|| limit_err(what, max));
    false
  }
  #[inline(always)]
  pub(super) fn check_bytes(&mut self, n: usize) -> bool {
    n <= self.limit || self.max_bytes.is_none_or(|m| self.fail_limit("output bytes", m))
  }
  #[inline(always)]
  fn check_suspense(&mut self, nid: u64) -> bool {
    !self.max_suspense.is_some_and(|max| nid >= max as u64 && !self.fail_limit("suspense boundaries", max))
  }
  pub(super) fn check_err(&mut self) -> Result<(), SsrError> {
    self.err.take().map_or(Ok(()), Err)
  }
  pub(super) fn set_base_bytes(&mut self, base: usize) {
    self.base_bytes = base;
    if let Some(max) = self.max_bytes {
      self.limit = max.saturating_sub(base);
      if base > max {
        self.fail_limit("output bytes", max);
      }
    }
  }
}

struct WalkCtx<'a, M, T, const WITH_OPTS: bool> {
  out: &'a mut String,
  mode: &'a mut M,
  tmpl: T,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  require_nonce: bool,
  budget: &'a mut WalkBudget,
  stack: Vec<Frame>,
  tmpl_depth: usize,
  ctx_elem_depth: usize,
  saw_raw: bool,
  hide_suspense_fallback: bool,
}
impl<M: WalkMode, T: TmplSink, const WITH_OPTS: bool> WalkCtx<'_, M, T, WITH_OPTS> {
  #[inline(always)]
  fn sync_raw_ctx(&mut self, track_ctx: bool) {
    if self.ctx_elem_depth > 0 {
      self.mode.mark_dirty_tail();
    }
    if !T::HAS_TMPL && !track_ctx && (self.saw_raw || self.ctx_elem_depth > 0) {
      self.mode.seed_raw_context(self.out, self.budget);
    }
  }
  #[inline]
  fn blocks_head_hoist(&mut self, track_ctx: bool) -> bool {
    self.sync_raw_ctx(track_ctx);
    self.tmpl_depth > 0 || self.ctx_elem_depth > 0 || if T::HAS_TMPL { self.tmpl.blocks_slot_markers() || self.tmpl.in_template() } else { self.budget.in_rawtext() || self.budget.in_template() }
  }
  #[inline(always)]
  fn emit_frame(&mut self, frame: Frame) {
    match frame {
      Frame::Close(t, flags, track_ctx) => {
        if flags.has(TagFlag::Template) {
          self.tmpl_depth = self.tmpl_depth.saturating_sub(1);
        }
        if flags.has(TagFlag::SpecialTmpl) {
          self.ctx_elem_depth = self.ctx_elem_depth.saturating_sub(1);
        }
        if track_ctx || (!T::HAS_TMPL && self.mode.track_rawtext()) {
          self.budget.html5.apply(Html5Op::Close { tag: t, flags });
        }
        self.tmpl.emit_ok(self.out, Some((t, flags, false)), false, |o| {
          o.reserve(t.len() + 3);
          o.push_str("</");
          o.push_str(t);
          o.push('>');
        });
      }
      Frame::EndSlot(id) => {
        let prefix = self.mode.id_prefix();
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(36 + prefix.len());
          o.extend(["<!--/cordis-s-", prefix]);
          push_u64(o, id);
          o.push_str("-->");
        });
        self.mode.on_end_slot(id, self.out.len());
      }
      Frame::EndErrorBoundary(id, emit_slot) => {
        if emit_slot {
          let prefix = self.mode.id_prefix();
          self.tmpl.emit_ok(self.out, None, false, |o| {
            o.reserve(36 + prefix.len());
            o.extend(["<!--/cordis-s-", prefix]);
            push_u64(o, id);
            o.push_str("-->");
          });
        }
        self.mode.on_error_boundary_end(id, self.out, self.budget);
      }
      Frame::Node(node) => self.walk_node(node, 0),
      Frame::SetHideFallback(hide) => self.hide_suspense_fallback = hide,
      Frame::EndSuspenseList(order, pend_start, prev_hide) => {
        self.hide_suspense_fallback = prev_hide;
        self.mode.record_suspense_list(order, pend_start);
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn drain_stack(&mut self, base_len: usize) {
    while self.stack.len() > base_len && self.budget.check_bytes(self.out.len()) && self.budget.err.is_none() {
      let Some(frame) = self.stack.pop() else { break };
      self.emit_frame(frame);
    }
    self.stack.truncate(base_len);
  }
  fn walk_child(&mut self, child: Html, depth: usize) {
    let base = self.stack.len();
    self.walk_node(child, depth - 1);
    if depth == 1 && self.stack.len() > base {
      self.drain_stack(base);
    }
  }
  #[inline(always)]
  fn walk_list(&mut self, nodes: Vec<Html>, depth: usize) {
    if nodes.len() >= 8 {
      self.out.reserve(nodes.len().saturating_mul(152).min(512 * 1024).min(self.budget.limit.saturating_sub(self.out.len())));
    }
    if depth == 0 {
      self.stack.extend(nodes.into_iter().rev().map(Frame::Node));
    } else {
      for child in nodes {
        self.walk_child(child, depth);
        if self.budget.err.is_some() {
          return;
        }
      }
    }
  }
  fn walk_single_scoped(&mut self, child: Option<Html>, depth: usize, close: Option<Frame>) {
    let child = child.filter(|n| !matches!(n, Html::Empty));
    if depth == 0 {
      self.stack.extend(close.into_iter().chain(child.map(Frame::Node)));
      return;
    }
    if let Some(c) = child {
      self.walk_child(c, depth);
    }
    if let Some(f) = close.filter(|_| self.budget.err.is_none()) {
      self.emit_frame(f);
    }
  }
  fn walk_node(&mut self, mut node: Html, depth: usize) {
    if !self.budget.check_bytes(self.out.len()) {
      return;
    }
    let track_ctx = !T::HAS_TMPL && ((WITH_OPTS && (self.nonce.is_some() || self.require_nonce)) || M::TRACK_NONCES || self.mode.track_rawtext() || !Html5State::from(&self.budget.html5).is_root_data);
    match &mut node {
      Html::HtmlAttrs(a) => {
        if !self.blocks_head_hoist(track_ctx) {
          self.mode.on_root_attrs(false, std::mem::take(a), self.out, &self.tmpl, self.budget, track_ctx);
        }
      }
      Html::BodyAttrs(a) => {
        if !self.blocks_head_hoist(track_ctx) {
          self.mode.on_root_attrs(true, std::mem::take(a), self.out, &self.tmpl, self.budget, track_ctx);
        }
      }
      Html::Text(t) if self.budget.check_bytes(self.out.len().saturating_add(t.len())) => {
        if track_ctx && Html5State::from(&self.budget.html5).needs_text_scan {
          let start = self.out.len();
          self.tmpl.emit_ok(self.out, None, true, |o| write_escaped_text(t, o));
          self.budget.html5.apply(Html5Op::FeedRaw(&self.out[start..]));
        } else {
          self.tmpl.emit_ok(self.out, None, true, |o| write_escaped_text(t, o));
        }
      }
      Html::Raw(r) if self.budget.check_bytes(self.out.len().saturating_add(r.len())) => {
        self.saw_raw = true;
        self.mode.mark_dirty_tail();
        if track_ctx {
          self.budget.html5.apply(Html5Op::FeedRaw(r));
        }
        self.tmpl.push_raw(r, self.out);
        self.budget.last_raw_end = self.out.len();
      }
      Html::TypedChunk(c) if self.budget.check_bytes(self.out.len().saturating_add(c.as_str().len())) => {
        let (chunk, flags): (Cow<'static, str>, _) = std::mem::take(c).into();
        if flags.is_clean() && (T::HAS_TMPL || !track_ctx || Html5State::from(&self.budget.html5).is_root_data) {
          self.tmpl.push_typed_chunk(chunk, flags, self.out);
        } else {
          self.saw_raw = true;
          self.mode.mark_dirty_tail();
          if track_ctx {
            self.budget.html5.apply(Html5Op::FeedRaw(&chunk));
          }
          self.tmpl.push_raw(&chunk, self.out);
          self.budget.last_raw_end = self.out.len();
        }
      }
      Html::Empty | Html::Text(_) | Html::Raw(_) | Html::TypedChunk(_) => {}
      Html::Fragment(v) => self.walk_list(std::mem::take(v), depth),
      Html::Head(v) => {
        if !self.blocks_head_hoist(track_ctx)
          && let Some(nodes) = self.mode.on_head(std::mem::take(v), self.out, &self.tmpl, self.budget, track_ctx)
        {
          self.walk_list(nodes, depth);
        }
      }
      Html::Element(tag, attrs, ch) => {
        let (tag, flags) = (*tag, TagFlags::from(*tag));
        if !flags.has(TagFlag::Valid) {
          self.walk_list(std::mem::take(ch), depth);
          return;
        }
        let skip_close = T::HAS_TMPL && flags.has(TagFlag::Plaintext) && self.tmpl.state().is_some_and(|s| Html5State::from(&**s).is_html_data);
        let can_capture_head = !T::HAS_TMPL && flags.has(TagFlag::Head) && !self.blocks_head_hoist(track_ctx);
        let open_token = track_ctx.then(|| self.budget.html5.begin_element(tag, attrs));
        let nonce_ctx = WITH_OPTS || M::TRACK_NONCES;
        let suppresses_nonce = if T::HAS_TMPL { self.tmpl.suppresses_nonce() } else { self.budget.suppresses_nonce() };
        let needs_nonce = nonce_ctx && !suppresses_nonce && flags.has(TagFlag::ScriptOrStyle) && (attrs.is_empty() || !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("nonce")));
        if WITH_OPTS && needs_nonce && self.nonce.is_none() && self.require_nonce {
          self.budget.err.get_or_insert_with(|| SsrError::from("missing CSP nonce for NoncePolicy::PerRequest"));
          return;
        }
        let auto_nonce = if WITH_OPTS && needs_nonce { self.nonce } else { None };
        let record_nonce = M::TRACK_NONCES && needs_nonce;
        let is_style = flags.has(TagFlag::ScriptOrStyle) && tag.eq_ignore_ascii_case("style");
        let is_link = !is_style && flags.has(TagFlag::Void) && tag.eq_ignore_ascii_case("link");
        let mut nonce_pos = None;
        let tag_start = self.out.len();
        let ok = self.tmpl.emit(self.out, Some((tag, flags, true)), false, |o, prefix_len| {
          let need = tag.len() + 2 + auto_nonce.map_or(0, |n| n.len() + 9) + if attrs.is_empty() { 0 } else { attrs.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>() };
          if o.capacity() - o.len() < need {
            o.reserve(need);
          }
          o.push('<');
          o.push_str(tag);
          attrs.iter().all(|(n, v)| {
            if is_style && n.len() == 14 && n.eq_ignore_ascii_case("data-cordis-sk") {
              return v.is_empty() || write_budgeted_attr(o, "data-cordis-sk", v, prefix_len, self.budget);
            }
            if (is_style || is_link)
              && let Some(attr_name) = match n.len() {
                13 if n.eq_ignore_ascii_case("data-cordis-p") => Some("data-cordis-p"),
                10 if n.eq_ignore_ascii_case("precedence") => Some("precedence"),
                _ => None,
              }
            {
              return sanitize_precedence(v).is_none_or(|p| write_budgeted_attr(o, attr_name, p, prefix_len, self.budget));
            }
            write_one_elem_attr::<true>(n, v, o, prefix_len, self.budget)
          }) && auto_nonce.is_none_or(|n| write_one_elem_attr::<true>("nonce", n, o, prefix_len, self.budget))
            && {
              if record_nonce {
                nonce_pos = Some(prefix_len + o.len());
              }
              o.push('>');
              true
            }
        });
        if let Some(pos) = nonce_pos {
          self.mode.record_nonce_offset(pos);
        }
        let rendered_tag_end = self.out.len();
        if !ok || self.budget.err.is_some() || flags.has(TagFlag::Void) {
          if let Some(token) = open_token
            && ok
            && self.budget.err.is_none()
            && flags.has(TagFlag::Void)
            && !Html5State::from(&self.budget.html5).is_root_data
          {
            self.budget.html5.apply(Html5Op::Open { token, tag, flags, attrs, rendered_tag: &self.out[tag_start..rendered_tag_end], skip_close: true });
          }
          return;
        }
        if can_capture_head && self.mode.on_head_tag(tag, ch, self.out, self.budget) {
          return;
        }
        if let Some(token) = open_token {
          self.budget.html5.apply(Html5Op::Open { token, tag, flags, attrs, rendered_tag: &self.out[tag_start..rendered_tag_end], skip_close });
        }
        let is_tmpl = flags.has(TagFlag::Template) && !skip_close;
        let is_ctx_elem = flags.has(TagFlag::SpecialTmpl) && !skip_close;
        if flags.has(TagFlag::Plaintext) {
          self.saw_raw = true;
          self.budget.last_raw_end = self.out.len();
        }
        if is_tmpl || is_ctx_elem || flags.has(TagFlag::Plaintext) {
          self.mode.mark_dirty_tail();
        }
        if is_tmpl {
          self.tmpl_depth += 1;
        }
        if is_ctx_elem {
          self.ctx_elem_depth += 1;
        }
        if depth == 0 && !skip_close {
          self.stack.push(Frame::Close(tag, flags, track_ctx));
        }
        self.walk_list(std::mem::take(ch), depth);
        if depth > 0 && self.budget.err.is_some() {
          if is_tmpl {
            self.tmpl_depth = self.tmpl_depth.saturating_sub(1);
          }
          if is_ctx_elem {
            self.ctx_elem_depth = self.ctx_elem_depth.saturating_sub(1);
          }
          if track_ctx || (!T::HAS_TMPL && self.mode.track_rawtext()) {
            self.budget.html5.apply(Html5Op::Close { tag, flags });
          }
        } else if depth > 0 && !skip_close {
          self.emit_frame(Frame::Close(tag, flags, track_ctx));
        }
      }
      Html::Island(island) => {
        *self.has_island = true;
        let mod_url = island.module_url.as_deref().map(str::trim).filter(|s| is_same_origin_path(s));
        let min_bytes = island_open_min_bytes(island, mod_url);
        if self.budget.max_bytes.is_some() && !self.budget.check_bytes(self.out.len().saturating_add(min_bytes)) {
          return;
        }
        if self.mode.wants_island_preload()
          && let Some(u) = mod_url
          && !matches!(island.directive, Some(ClientDirective::Visible(_) | ClientDirective::Media(_) | ClientDirective::Interaction(_)))
        {
          let in_tmpl = self.tmpl_depth > 0
            || if T::HAS_TMPL {
              self.tmpl.in_template()
            } else {
              if !track_ctx && self.saw_raw {
                self.mode.seed_raw_context(self.out, self.budget);
              }
              (track_ctx || self.saw_raw) && self.budget.in_template()
            };
          if !in_tmpl {
            let href = match &island.module_url {
              Some(Cow::Borrowed(raw)) if raw.len() == u.len() => Cow::Borrowed(*raw),
              _ => Cow::Owned(u.to_owned()),
            };
            let preload = Html::Element("link", vec![(Cow::Borrowed("rel"), Cow::Borrowed("modulepreload")), (Cow::Borrowed("href"), href)], Vec::new());
            self.sync_raw_ctx(track_ctx);
            self.mode.on_island_preload(preload, self.out, &self.tmpl, self.budget, track_ctx || self.mode.track_rawtext());
          }
        }
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(min_bytes);
          write_island_open_prefix(&island.name, island.directive.as_ref(), mod_url, o);
          o.push_str(" data-cordis-props=\"");
          STANDARD.encode_string(&island.props, o);
          o.push_str("\">");
        });
        if !self.budget.check_bytes(self.out.len()) {
          return;
        }
        let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take() } else { Some(std::mem::replace(&mut island.child, Html::Empty)) };
        self.walk_single_scoped(child, depth, Some(Frame::Close("cordis-island", TagFlags::default(), false)));
      }
      Html::ServerIsland(island) => {
        *self.has_island = true;
        let base_path = self.budget.server_island_base_path.as_deref().unwrap_or(DEFAULT_SERVER_ISLAND_BASE_PATH);
        let endpoint = match resolve_server_island_endpoint(base_path, &island.name, island.endpoint.as_deref()) {
          Ok(ep) => ep,
          Err(e) => {
            self.budget.err.get_or_insert(e);
            return;
          }
        };
        let mut rendered_slots: Vec<(String, String)> = Vec::new();
        let mut slot_payload_bytes = 0usize;
        if !island.slots.is_empty() {
          let raw_slots = std::mem::take(&mut island.slots);
          rendered_slots.reserve(raw_slots.len());
          for (slot_name, slot_node) in raw_slots {
            let slot_base = self.budget.base_bytes.saturating_add(self.out.len()).saturating_add(slot_payload_bytes);
            match render_static_slot_html(slot_node, self.budget, slot_base) {
              Ok(html) => {
                slot_payload_bytes = slot_payload_bytes.saturating_add(8).saturating_add(slot_name.len()).saturating_add(html.len());
                rendered_slots.push((slot_name.into_owned(), html));
              }
              Err(e) => {
                self.budget.err.get_or_insert(e);
                return;
              }
            }
          }
        }
        let needs_token = self.budget.server_island_ciphers.is_some() || !island.props.is_empty() || !rendered_slots.is_empty();
        let enc_props_len = needs_token.then(|| encrypted_server_island_payload_len(island.props.len().saturating_add(slot_payload_bytes)));
        let min_bytes = server_island_open_min_bytes(island, &endpoint, enc_props_len);
        if self.budget.max_bytes.is_some() && !self.budget.check_bytes(self.out.len().saturating_add(min_bytes)) {
          return;
        }
        let enc_props = if !needs_token {
          None
        } else {
          let Some(ciphers) = self.budget.server_island_ciphers.as_ref() else {
            self.budget.err.get_or_insert_with(|| SsrError::Codec("server island props require server_island_keys on RenderOptions".into()));
            return;
          };
          let exp_secs = match self.budget.server_island_ttl {
            Some(ttl) => match try_now_epoch_secs() {
              Ok(now) => Some(compute_expiry_secs(now, ttl)),
              Err(e) => {
                self.budget.err.get_or_insert(e);
                return;
              }
            },
            None => None,
          };
          match ciphers.encrypt_payload(&island.name, &island.props, &rendered_slots, exp_secs) {
            Ok(tok) => Some(tok),
            Err(e) => {
              self.budget.err.get_or_insert(e);
              return;
            }
          }
        };
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(min_bytes);
          write_island_open_prefix(&island.name, island.directive.as_ref(), Some(&endpoint), o);
          o.push_str(" data-cordis-server=\"1\"");
          if let Some(p) = enc_props.as_deref() {
            o.push_str(" data-cordis-props=\"");
            o.push_str(p);
            o.push('"');
          }
          o.push('>');
        });
        if !self.budget.check_bytes(self.out.len()) {
          return;
        }
        let fallback = Some(std::mem::replace(&mut island.fallback, Html::Empty));
        self.walk_single_scoped(fallback, depth, Some(Frame::Close("cordis-island", TagFlags::default(), false)));
      }
      Html::Suspense(_, _, _) | Html::Blocking(_, _) => {
        let (fb, e, c) = match &mut node {
          Html::Suspense(fb, e, c) => {
            let fallback = if self.hide_suspense_fallback {
              let _ = std::mem::replace(fb.as_mut(), Html::Empty);
              Html::Empty
            } else {
              std::mem::replace(fb.as_mut(), Html::Empty)
            };
            (Some(fallback), e.take(), std::mem::replace(c, Box::pin(std::future::pending())))
          }
          Html::Blocking(e, c) => (None, e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          _ => return,
        };
        self.sync_raw_ctx(track_ctx);
        if let Some((fb_node, slot_id)) = self.mode.on_async((fb, e), c, self.out, &mut self.tmpl, self.budget, track_ctx) {
          self.walk_single_scoped(fb_node, depth, slot_id.map(Frame::EndSlot));
        }
      }
      Html::SuspenseList(order, tail, items) => {
        let (order, tail, items) = (*order, *tail, std::mem::take(items));
        if !self.mode.is_ooo_list_mode() {
          self.walk_list(items, depth);
          return;
        }
        let pend_start = self.mode.pend_slot_count();
        let prev_hide = self.hide_suspense_fallback;
        let visible_idx = match tail {
          Some(SuspenseListTail::Collapsed) => match order {
            RevealOrder::Backwards => items.iter().rposition(contains_suspense),
            RevealOrder::Forwards | RevealOrder::Together => items.iter().position(contains_suspense),
          },
          _ => None,
        };
        let hide_for = |idx: usize| match tail {
          None => prev_hide,
          Some(SuspenseListTail::Hidden) => true,
          Some(SuspenseListTail::Collapsed) => prev_hide || visible_idx != Some(idx),
        };
        if depth == 0 {
          self.stack.push(Frame::EndSuspenseList(order, pend_start, prev_hide));
          if matches!(tail, Some(SuspenseListTail::Collapsed)) {
            for (idx, item) in items.into_iter().enumerate().rev() {
              self.stack.push(Frame::Node(item));
              self.stack.push(Frame::SetHideFallback(hide_for(idx)));
            }
          } else {
            self.stack.extend(items.into_iter().rev().map(Frame::Node));
            if matches!(tail, Some(SuspenseListTail::Hidden)) {
              self.stack.push(Frame::SetHideFallback(true));
            }
          }
          return;
        }
        for (idx, item) in items.into_iter().enumerate() {
          self.hide_suspense_fallback = hide_for(idx);
          self.walk_child(item, depth);
          if self.budget.err.is_some() {
            self.hide_suspense_fallback = prev_hide;
            return;
          }
        }
        self.hide_suspense_fallback = prev_hide;
        self.mode.record_suspense_list(order, pend_start);
      }
      Html::ErrorBoundary(fb, ch) => {
        let (fb, ch) = (std::mem::replace(fb.as_mut(), Html::Empty), std::mem::replace(ch.as_mut(), Html::Empty));
        if !contains_async(&ch) {
          self.walk_child(ch, depth);
          return;
        }
        self.sync_raw_ctx(track_ctx);
        if let Some((eb_id, emit_slot)) = self.mode.on_error_boundary_start(fb, self.out, &mut self.tmpl, self.budget, track_ctx) {
          self.walk_single_scoped(Some(ch), depth, Some(Frame::EndErrorBoundary(eb_id, emit_slot)));
        } else {
          self.walk_child(ch, depth);
        }
      }
      Html::Postponed(key, fb, e) => {
        let (key, fb, e) = (std::mem::take(key), std::mem::replace(fb.as_mut(), Html::Empty), e.take());
        if let Some((fb_node, slot_id)) = self.mode.on_postponed(key, fb, e, self.out, &mut self.tmpl, self.budget) {
          self.walk_single_scoped(fb_node, depth, slot_id.map(Frame::EndSlot));
        }
      }
      Html::DeferredData(key, fut) => {
        let (key, fut) = (std::mem::take(key), std::mem::replace(fut, Box::pin(std::future::pending())));
        self.sync_raw_ctx(track_ctx);
        self.mode.on_deferred(key, fut, self.out, &self.tmpl, self.budget, track_ctx);
      }
    }
  }
}

pub(super) fn walk_with_sink<I: IntoIterator<Item = Html>, M: WalkMode, T: TmplSink, const WITH_OPTS: bool>(
  nodes: I, out: &mut String, has_island: &mut bool, (nonce, require_nonce): (Option<&str>, bool), budget: &mut WalkBudget, mode: &mut M, tmpl: T,
) {
  let mut ctx =
    WalkCtx::<M, T, WITH_OPTS> { out, mode, tmpl, has_island, nonce, require_nonce, budget, stack: Vec::new(), tmpl_depth: 0, ctx_elem_depth: 0, saw_raw: false, hide_suspense_fallback: false };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      ctx.budget.saw_raw |= ctx.saw_raw;
      return;
    }
  }
  ctx.budget.saw_raw |= ctx.saw_raw;
  if !T::HAS_TMPL && ctx.mode.track_rawtext() {
    ctx.budget.body_root_data = Some(Html5State::from(&ctx.budget.html5).is_root_data);
  }
  ctx.budget.check_bytes(ctx.out.len());
}

pub(super) fn walk_body_then_head<S>(
  html: Html, nonce: Option<&str>, (budget, has_island, head_keys): (&mut WalkBudget, &mut bool, &mut HeadKeySet), state: &mut S,
  (walk_body, on_hoisted, walk_head): (
    impl FnOnce(&mut S, Html, &mut HeadState, &mut String, &mut bool, Option<&str>, &mut WalkBudget),
    impl FnOnce(&mut S, &[Html]) -> Result<(), SsrError>,
    impl FnOnce(&mut S, Vec<Html>, &mut String, &mut bool, Option<&str>, &mut WalkBudget),
  ),
) -> Result<(HeadShell, String, String, [AttrCollector; 2]), SsrError> {
  let (mut body, mut hs) = (String::with_capacity(initial_capacity(&html)), HeadState::default());
  walk_body(state, html, &mut hs, &mut body, has_island, nonce, budget);
  budget.check_err()?;
  let body_tail = (budget.saw_raw, budget.body_root_data, budget.last_raw_end);
  let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&hs.shell), hs.hoisted.finish(Some(head_keys)));
  on_hoisted(state, &hoisted_nodes)?;
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  budget.reset_context();
  budget.saw_raw = false;
  budget.set_base_bytes(pre_len.saturating_add(body.len()));
  walk_head(state, hoisted_nodes, &mut head_html, has_island, nonce, budget);
  budget.check_err()?;
  let head_saw_raw = budget.saw_raw;
  let head_non_root_data = !Html5State::from(&budget.html5).is_root_data;
  (budget.saw_raw, budget.body_root_data, budget.last_raw_end) = (body_tail.0 || head_saw_raw, body_tail.1, body_tail.2);
  budget.head_non_root_data = head_non_root_data;
  Ok((hs.shell, head_html, body, root_attrs))
}

struct StaticSlotMode;
impl WalkMode for StaticSlotMode {
  fn on_async<T: TmplSink>(&mut self, _: (Option<Html>, Option<Box<Html>>), _: super::SuspFut, _: &mut String, _: &mut T, budget: &mut WalkBudget, _: bool) -> Option<(Option<Html>, Option<u64>)> {
    budget.err.get_or_insert_with(|| SsrError::Codec("server island slots must be static HTML".into()));
    None
  }
  fn on_postponed<T: TmplSink>(&mut self, _: Cow<'static, str>, _: Html, _: Option<Box<Html>>, _: &mut String, _: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
    budget.err.get_or_insert_with(|| SsrError::Codec("server island slots must be static HTML".into()));
    None
  }
  fn on_deferred<T: TmplSink>(&mut self, _: Cow<'static, str>, _: super::DeferFut, _: &mut String, _: &T, budget: &mut WalkBudget, _: bool) {
    budget.err.get_or_insert_with(|| SsrError::Codec("server island slots must be static HTML".into()));
  }
}

fn contains_suspense(root: &Html) -> bool {
  let mut stack = vec![root];
  while let Some(node) = stack.pop() {
    match node {
      Html::Suspense(..) => return true,
      Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) | Html::SuspenseList(_, _, ch) => stack.extend(ch.iter()),
      Html::ErrorBoundary(_, ch) => stack.push(ch),
      Html::Island(i) => {
        if matches!(i.directive, Some(ClientDirective::Only(_))) {
          if let Some(fb) = i.fallback.as_ref() {
            stack.push(fb);
          }
        } else {
          stack.push(&i.child);
        }
      }
      Html::ServerIsland(i) => {
        stack.push(&i.fallback);
        stack.extend(i.slots.iter().map(|(_, h)| h));
      }
      _ => {}
    }
  }
  false
}

fn contains_async(root: &Html) -> bool {
  let mut stack = vec![root];
  while let Some(node) = stack.pop() {
    match node {
      Html::Suspense(..) | Html::Blocking(..) | Html::DeferredData(..) => return true,
      Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) | Html::SuspenseList(_, _, ch) => stack.extend(ch.iter()),
      Html::ErrorBoundary(_, ch) => stack.push(ch),
      Html::Island(i) => {
        if matches!(i.directive, Some(ClientDirective::Only(_))) {
          if let Some(fb) = i.fallback.as_ref() {
            stack.push(fb);
          }
        } else {
          stack.push(&i.child);
        }
      }
      Html::ServerIsland(i) => {
        stack.push(&i.fallback);
        stack.extend(i.slots.iter().map(|(_, h)| h));
      }
      _ => {}
    }
  }
  false
}

fn render_static_slot_html(node: Html, parent_budget: &WalkBudget, base_bytes: usize) -> Result<String, SsrError> {
  let mut out = String::with_capacity(initial_capacity(&node));
  let mut has_island = false;
  let mut mode = StaticSlotMode;
  let mut slot_budget = parent_budget.child_budget(base_bytes);
  walk_with_sink::<_, _, _, false>(std::iter::once(node), &mut out, &mut has_island, (None, false), &mut slot_budget, &mut mode, ());
  slot_budget.check_err()?;
  Ok(out)
}
