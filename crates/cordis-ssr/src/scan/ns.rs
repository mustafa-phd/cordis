use super::first_match;
use std::prelude::v1::*;

const NS_TAGS: [&[u8]; 13] = [b"svg", b"math", b"mglyph", b"malignmark", b"annotation-xml", b"mi", b"mo", b"mn", b"ms", b"mtext", b"foreignobject", b"desc", b"title"];
const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TagPending {
  None,
  OpenTemplate,
  CloseTemplate,
  OpenNs(u8),
  CloseNs(u8),
  BreakoutForeign,
  ForeignFont,
  MathAnnotationXml,
  OpenRaw(&'static str),
  CloseRaw,
  OpenNoscript,
  CloseNoscript,
  OpenForeignRaw(&'static str),
  CloseForeignRaw(&'static str),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TagMatch {
  None,
  Partial,
  Hit(TagPending),
}
impl TagMatch {
  #[inline]
  pub(super) fn or_else(self, f: impl FnOnce() -> Self) -> Self {
    if self != Self::None { self } else { f() }
  }
}
#[derive(Clone, Copy)]
pub(super) struct NsStack {
  stack: [u8; 64],
  pub(super) len: u8,
  pub(super) overflow: usize,
}
impl Default for NsStack {
  fn default() -> Self {
    Self { stack: [0; 64], len: 0, overflow: 0 }
  }
}
impl NsStack {
  #[inline(always)]
  pub(super) fn reset(&mut self) {
    (self.len, self.overflow) = (0, 0);
  }
  fn top(&self) -> Option<u8> {
    self.len.checked_sub(1).map(|i| self.stack[i as usize])
  }
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.overflow > 0 || self.top().is_some_and(|f| f <= 3)
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.len == 0 && self.overflow == 0
  }
  #[inline]
  pub(super) fn foreign_base(&self) -> u8 {
    self.stack[..self.len as usize].iter().rposition(|&f| f > 3).map_or(0, |i| (i + 1) as u8)
  }
  fn pop_foreign(&mut self) {
    self.overflow = 0;
    while self.top().is_some_and(|f| f <= 3) {
      self.len -= 1;
    }
  }
  pub(super) fn push(&mut self, frame: u8) {
    if self.overflow == 0 && (self.len as usize) < 64 {
      (self.stack[self.len as usize], self.len) = (frame, self.len + 1);
    } else if frame <= 3 {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  pub(super) fn pop(&mut self, frame: u8) {
    if self.overflow > 0 {
      self.overflow -= usize::from(frame <= 3);
    } else if self.top() == Some(frame) {
      self.len -= 1;
    } else if (1..=9).contains(&frame)
      && self.in_foreign()
      && let Some(idx) = self.stack[..self.len as usize].iter().rposition(|&f| f == frame || !(1..=9).contains(&f)).filter(|&i| self.stack[i] == frame)
    {
      self.len = idx as u8;
    }
  }
  pub(super) fn classify_tag(&self, is_open: bool, tag: &[u8], complete: bool) -> TagMatch {
    const RAW_TAGS: &[&str] = &["iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "textarea", "title", "xmp"];
    const CLOSE_FOREIGN: &[(&[u8], TagPending)] = &[(b"svg", TagPending::CloseNs(0)), (b"math", TagPending::CloseNs(1)), (b"br", TagPending::BreakoutForeign), (b"p", TagPending::BreakoutForeign)];
    const OPEN_HTML: &[(&[u8], TagPending)] = &[(b"template", TagPending::OpenTemplate), (b"svg", TagPending::OpenNs(0)), (b"math", TagPending::OpenNs(1))];
    let (top, foreign) = (self.top(), self.in_foreign());
    let chk = |t: &[u8], p: TagPending| match complete {
      true if tag.eq_ignore_ascii_case(t) => TagMatch::Hit(p),
      false if tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag) => TagMatch::Partial,
      _ => TagMatch::None,
    };
    if !is_open {
      if !foreign {
        return top.filter(|&t| t > 3).map_or(TagMatch::None, |t| chk(NS_TAGS[t as usize], TagPending::CloseNs(t)));
      }
      return first_match(CLOSE_FOREIGN, |(t, p)| chk(t, p)).or_else(|| match (self.overflow, top) {
        (0, Some(t @ (2 | 3))) => chk(NS_TAGS[t as usize], TagPending::CloseNs(t)).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::CloseNs(f)))),
        _ => TagMatch::None,
      });
    }
    if foreign {
      return top
        .filter(|&f| f <= 1)
        .map_or(TagMatch::None, |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))
        .or_else(|| chk(b"font", TagPending::ForeignFont))
        .or_else(|| match (self.overflow, top) {
          (0, Some(0)) => first_match(&[10, 11, 12], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f))),
          (0, Some(1)) => chk(b"annotation-xml", TagPending::MathAnnotationXml).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))),
          _ => TagMatch::None,
        })
        .or_else(|| {
          if complete {
            FOREIGN_BREAKOUT_TAGS.binary_search_by(|cand| cand.iter().copied().cmp(tag.iter().map(u8::to_ascii_lowercase))).ok().map_or(TagMatch::None, |_| TagMatch::Hit(TagPending::BreakoutForeign))
          } else {
            first_match(FOREIGN_BREAKOUT_TAGS, |t| chk(t, TagPending::BreakoutForeign))
          }
        });
    }
    first_match(OPEN_HTML, |(t, p)| chk(t, p))
      .or_else(|| top.filter(|&t| (5..=9).contains(&t)).map_or(TagMatch::None, |_| first_match(&[(b"mglyph" as &[u8], 2u8), (b"malignmark", 3)], |(t, f)| chk(t, TagPending::OpenNs(f)))))
      .or_else(|| first_match(RAW_TAGS, |rt| chk(rt.as_bytes(), TagPending::OpenRaw(rt))))
  }
  pub(super) fn hit(&self, is_open: bool, tag: &[u8]) -> TagPending {
    if let TagMatch::Hit(p) = self.classify_tag(is_open, tag, true) { p } else { TagPending::None }
  }
  pub(super) fn apply_ns_pending(&mut self, pending: TagPending, self_closing: bool, attr_matched: bool) {
    match pending {
      TagPending::OpenNs(frame) if !self_closing => self.push(frame),
      TagPending::CloseNs(frame) => self.pop(frame),
      TagPending::BreakoutForeign => self.pop_foreign(),
      TagPending::ForeignFont if attr_matched => self.pop_foreign(),
      TagPending::MathAnnotationXml if attr_matched && !self_closing => self.push(4),
      _ => {}
    }
  }
}

const FOREIGN_RAW_CAP: usize = 16;

#[inline(always)]
pub(super) fn foreign_raw_kind(tag: &[u8]) -> u8 {
  if tag.eq_ignore_ascii_case(b"script") {
    1
  } else if tag.eq_ignore_ascii_case(b"style") {
    2
  } else {
    0
  }
}

pub(super) trait Stack<T: Copy>: Default + Clone {
  fn push(&mut self, v: T);
  fn pop(&mut self) -> Option<T>;
  fn slice(&self) -> &[T];
  fn overflow(&self) -> usize;
  fn dec_overflow(&mut self) -> bool;
  fn truncate_len(&mut self, n: usize);
  fn clear(&mut self);
  #[inline(always)]
  fn has(&self) -> bool {
    !self.slice().is_empty() || self.overflow() > 0
  }
  #[inline(always)]
  fn total_len(&self) -> usize {
    self.slice().len().saturating_add(self.overflow())
  }
  #[inline]
  fn prune(&mut self, mut pred: impl FnMut(T) -> bool) {
    let mut n = self.slice().len();
    while n > 0 && pred(self.slice()[n - 1]) {
      n -= 1;
    }
    self.truncate_len(n);
  }
}

#[derive(Clone, Copy)]
pub(super) struct FixedStack<T: Copy> {
  items: [T; FOREIGN_RAW_CAP],
  len: u8,
  overflow: usize,
}
impl<T: Copy + Default> Default for FixedStack<T> {
  fn default() -> Self {
    Self { items: [T::default(); FOREIGN_RAW_CAP], len: 0, overflow: 0 }
  }
}
impl<T: Copy + Default> Stack<T> for FixedStack<T> {
  fn push(&mut self, v: T) {
    if self.overflow == 0 && (self.len as usize) < FOREIGN_RAW_CAP {
      self.items[self.len as usize] = v;
      self.len += 1;
    } else {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  fn pop(&mut self) -> Option<T> {
    if self.overflow > 0 {
      self.overflow -= 1;
      None
    } else if self.len > 0 {
      self.len -= 1;
      Some(self.items[self.len as usize])
    } else {
      None
    }
  }
  #[inline(always)]
  fn slice(&self) -> &[T] {
    &self.items[..self.len as usize]
  }
  #[inline(always)]
  fn overflow(&self) -> usize {
    self.overflow
  }
  #[inline(always)]
  fn dec_overflow(&mut self) -> bool {
    if self.overflow > 0 {
      self.overflow -= 1;
      true
    } else {
      false
    }
  }
  #[inline(always)]
  fn truncate_len(&mut self, n: usize) {
    self.len = n as u8;
    if n < FOREIGN_RAW_CAP {
      self.overflow = 0;
    }
  }
  #[inline(always)]
  fn clear(&mut self) {
    (self.len, self.overflow) = (0, 0);
  }
}

impl<T: Copy> Stack<T> for Vec<T> {
  fn push(&mut self, v: T) {
    Vec::push(self, v);
  }
  fn pop(&mut self) -> Option<T> {
    Vec::pop(self)
  }
  #[inline(always)]
  fn slice(&self) -> &[T] {
    self.as_slice()
  }
  #[inline(always)]
  fn overflow(&self) -> usize {
    0
  }
  #[inline(always)]
  fn dec_overflow(&mut self) -> bool {
    false
  }
  #[inline(always)]
  fn truncate_len(&mut self, n: usize) {
    self.truncate(n);
  }
  #[inline(always)]
  fn clear(&mut self) {
    Vec::clear(self);
  }
}

pub(super) type FixedNsScope = NsScope<FixedStack<(u8, usize)>, FixedStack<(u8, u8, usize)>>;
pub(super) type VecNsScope = NsScope<Vec<(u8, usize)>, Vec<(u8, u8, usize)>>;

#[derive(Default, Clone, Copy)]
pub(super) struct NsScope<S, R> {
  pub(super) ns: NsStack,
  pub(super) tmpl_ns: S,
  pub(super) foreign_tmpl: S,
  pub(super) foreign_raw: R,
}
impl<S: Stack<(u8, usize)>, R: Stack<(u8, u8, usize)>> NsScope<S, R> {
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline(always)]
  pub(super) fn suppresses_foreign_raw(&self) -> bool {
    self.ns.in_foreign() && self.foreign_raw.has()
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.ns.is_root() && !self.tmpl_ns.has()
  }
  #[inline(always)]
  pub(super) fn in_template(&self) -> bool {
    self.tmpl_ns.has() || self.foreign_tmpl.has()
  }
  #[inline(always)]
  pub(super) fn reset(&mut self) {
    self.ns.reset();
    self.tmpl_ns.clear();
    self.foreign_tmpl.clear();
    self.foreign_raw.clear();
  }
  #[inline]
  pub(super) fn prune_foreign(&mut self) {
    let cur = (self.ns.len, self.ns.overflow);
    self.foreign_tmpl.prune(|top| top > cur);
    self.foreign_raw.prune(|(_, l, o)| (l, o) > cur);
  }
  pub(super) fn push_foreign_tag<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8]) {
    let cur = (self.ns.len, self.ns.overflow);
    if tag.eq_ignore_ascii_case(b"template") {
      self.foreign_tmpl.push(cur);
    } else if TRACK_FOREIGN_RAW {
      let kind = foreign_raw_kind(tag);
      if kind != 0 {
        self.foreign_raw.push((kind, cur.0, cur.1));
      }
    }
  }
  pub(super) fn apply_foreign_open<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8], pending: TagPending, self_closing: bool, attr_hit: bool) -> bool {
    let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attr_hit);
    self.ns.apply_ns_pending(pending, self_closing, attr_hit);
    self.prune_foreign();
    if is_breakout {
      return true;
    }
    if !self_closing && self.ns.in_foreign() {
      self.push_foreign_tag::<TRACK_FOREIGN_RAW>(tag);
    }
    false
  }
  pub(super) fn apply_close_tag(&mut self, tag: &[u8]) -> bool {
    if self.suppresses_foreign_raw() {
      let kind = foreign_raw_kind(tag);
      if kind != 0 {
        if self.foreign_raw.dec_overflow() {
          self.prune_foreign();
          return true;
        }
        let base = self.ns.foreign_base();
        if let Some(idx) = self.foreign_raw.slice().iter().rposition(|&(k, l, _)| k == kind && l > base) {
          let (_, saved_l, saved_o) = self.foreign_raw.slice()[idx];
          self.foreign_raw.truncate_len(idx);
          (self.ns.len, self.ns.overflow) = (self.ns.len.min(saved_l), self.ns.overflow.min(saved_o));
          self.prune_foreign();
          return true;
        }
      }
    }
    if tag.eq_ignore_ascii_case(b"template") {
      if self.ns.in_foreign() {
        let base = self.ns.foreign_base();
        if self.foreign_tmpl.dec_overflow() {
          return true;
        }
        if self.foreign_tmpl.slice().last().is_some_and(|&(l, _)| l > base) {
          self.foreign_tmpl.truncate_len(self.foreign_tmpl.slice().len() - 1);
          return true;
        }
      }
      if let Some((len, ov)) = self.tmpl_ns.pop() {
        (self.ns.len, self.ns.overflow) = (self.ns.len.min(len), self.ns.overflow.min(ov));
        self.prune_foreign();
      }
      return true;
    }
    let pending = self.ns.hit(false, tag);
    if pending != TagPending::None {
      self.ns.apply_ns_pending(pending, false, false);
      self.prune_foreign();
      return true;
    }
    false
  }
  pub(super) fn open_template_count(&self) -> usize {
    let base = self.ns.foreign_base();
    let active_foreign_tmpl = if self.ns.in_foreign() { self.foreign_tmpl.slice().iter().filter(|&&(l, _)| l > base).count().saturating_add(self.foreign_tmpl.overflow()) } else { 0 };
    self.tmpl_ns.total_len() + active_foreign_tmpl
  }
}
