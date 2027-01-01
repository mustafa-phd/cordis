use super::first_match;
use std::prelude::v1::*;

const NS_INLINE_CAP: usize = 64;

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

#[derive(Default, Clone)]
pub(super) struct NsStack<B> {
  stack: B,
}
impl<B: Stack<u8>> NsStack<B> {
  #[inline(always)]
  pub(super) fn reset(&mut self) {
    self.stack.clear();
  }
  #[inline(always)]
  pub(super) fn len(&self) -> usize {
    self.stack.len()
  }
  #[inline(always)]
  pub(super) fn truncate(&mut self, n: usize) {
    self.stack.truncate_len(n);
  }
  #[inline(always)]
  fn top(&self) -> Option<u8> {
    self.stack.last()
  }
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.top().is_some_and(|f| f <= 3)
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.stack.is_empty()
  }
  #[inline]
  fn foreign_base(&self) -> usize {
    self.stack.rposition(|f| f > 3).map_or(0, |(i, _)| i + 1)
  }
  fn pop_foreign(&mut self) {
    self.stack.prune(|f| f <= 3);
  }
  pub(super) fn push(&mut self, frame: u8) {
    self.stack.push(frame);
  }
  pub(super) fn pop(&mut self, frame: u8) {
    if self.top() == Some(frame) {
      let _ = self.stack.pop();
    } else if (1..=9).contains(&frame)
      && self.in_foreign()
      && let Some((idx, _)) = self.stack.rposition(|f| f == frame || !(1..=9).contains(&f)).filter(|&(_, f)| f == frame)
    {
      self.stack.truncate_len(idx);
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
      return first_match(CLOSE_FOREIGN, |(t, p)| chk(t, p)).or_else(|| match top {
        Some(t @ (2 | 3)) => chk(NS_TAGS[t as usize], TagPending::CloseNs(t)).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::CloseNs(f)))),
        _ => TagMatch::None,
      });
    }
    if foreign {
      return top
        .filter(|&f| f <= 1)
        .map_or(TagMatch::None, |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))
        .or_else(|| chk(b"font", TagPending::ForeignFont))
        .or_else(|| match top {
          Some(0) => first_match(&[10, 11, 12], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f))),
          Some(1) => chk(b"annotation-xml", TagPending::MathAnnotationXml).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))),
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
  fn last(&self) -> Option<T>;
  fn len(&self) -> usize;
  fn truncate_len(&mut self, n: usize);
  fn clear(&mut self);
  fn rposition(&self, pred: impl FnMut(T) -> bool) -> Option<(usize, T)>;
  fn prune(&mut self, pred: impl FnMut(T) -> bool);
  fn count_where(&self, pred: impl FnMut(T) -> bool) -> usize;
  #[inline(always)]
  fn is_empty(&self) -> bool {
    self.len() == 0
  }
  #[inline(always)]
  fn has(&self) -> bool {
    !self.is_empty()
  }
}

#[derive(Clone)]
pub(super) struct SmallStack<T: Copy, const N: usize> {
  items: [T; N],
  len: u8,
  spill: Vec<T>,
}
impl<T: Copy + Default, const N: usize> Default for SmallStack<T, N> {
  fn default() -> Self {
    Self { items: [T::default(); N], len: 0, spill: Vec::new() }
  }
}
impl<T: Copy + Default, const N: usize> Stack<T> for SmallStack<T, N> {
  #[inline]
  fn push(&mut self, v: T) {
    if (self.len as usize) < N {
      self.items[self.len as usize] = v;
      self.len += 1;
    } else {
      self.spill.push(v);
    }
  }
  #[inline]
  fn pop(&mut self) -> Option<T> {
    if !self.spill.is_empty() {
      self.spill.pop()
    } else if self.len > 0 {
      self.len -= 1;
      Some(self.items[self.len as usize])
    } else {
      None
    }
  }
  #[inline(always)]
  fn last(&self) -> Option<T> {
    if let Some(v) = self.spill.last() { Some(v) } else { self.len.checked_sub(1).map(|i| self.items[i as usize]) }
  }
  #[inline(always)]
  fn len(&self) -> usize {
    self.len as usize + self.spill.len()
  }
  #[inline]
  fn truncate_len(&mut self, n: usize) {
    if n <= self.len as usize {
      self.len = n as u8;
      self.spill.clear();
    } else {
      self.spill.truncate(n - self.len as usize);
    }
  }
  #[inline(always)]
  fn clear(&mut self) {
    self.len = 0;
    self.spill.clear();
  }
  fn rposition(&self, mut pred: impl FnMut(T) -> bool) -> Option<(usize, T)> {
    if let Some(i) = self.spill.iter().rposition(|&v| pred(v)) {
      return Some((self.len as usize + i, self.spill[i]));
    }
    self.items[..self.len as usize].iter().enumerate().rev().find(|&(_, &v)| pred(v)).map(|(i, &v)| (i, v))
  }
  fn prune(&mut self, mut pred: impl FnMut(T) -> bool) {
    while self.spill.last().is_some_and(&mut pred) {
      let _ = self.spill.pop();
    }
    if self.spill.is_empty() {
      while self.len > 0 && pred(self.items[self.len as usize - 1]) {
        self.len -= 1;
      }
    }
  }
  fn count_where(&self, mut pred: impl FnMut(T) -> bool) -> usize {
    self.items[..self.len as usize].iter().filter(|&&v| pred(v)).count() + self.spill.iter().filter(|&&v| pred(v)).count()
  }
}

impl<T: Copy> Stack<T> for Vec<T> {
  #[inline]
  fn push(&mut self, v: T) {
    Vec::push(self, v);
  }
  #[inline]
  fn pop(&mut self) -> Option<T> {
    Vec::pop(self)
  }
  #[inline(always)]
  fn last(&self) -> Option<T> {
    self.as_slice().last().copied()
  }
  #[inline(always)]
  fn len(&self) -> usize {
    Vec::len(self)
  }
  #[inline(always)]
  fn truncate_len(&mut self, n: usize) {
    self.truncate(n);
  }
  #[inline(always)]
  fn clear(&mut self) {
    Vec::clear(self);
  }
  fn rposition(&self, mut pred: impl FnMut(T) -> bool) -> Option<(usize, T)> {
    self.iter().enumerate().rev().find(|&(_, &v)| pred(v)).map(|(i, &v)| (i, v))
  }
  fn prune(&mut self, mut pred: impl FnMut(T) -> bool) {
    while self.as_slice().last().is_some_and(|&v| pred(v)) {
      let _ = Vec::pop(self);
    }
  }
  fn count_where(&self, mut pred: impl FnMut(T) -> bool) -> usize {
    self.iter().filter(|&&v| pred(v)).count()
  }
}

pub(super) type VecNsScope = NsScope<SmallStack<u8, NS_INLINE_CAP>, Vec<usize>, Vec<(usize, usize)>, Vec<(u8, usize)>>;

#[derive(Default, Clone)]
pub(super) struct NsScope<N, S, F, R> {
  pub(super) ns: NsStack<N>,
  pub(super) tmpl_ns: S,
  pub(super) foreign_tmpl: F,
  pub(super) foreign_raw: R,
}
impl<N: Stack<u8>, S: Stack<usize>, F: Stack<(usize, usize)>, R: Stack<(u8, usize)>> NsScope<N, S, F, R> {
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline(always)]
  pub(super) fn suppresses_foreign_raw(&self) -> bool {
    self.ns.in_foreign() && self.foreign_raw.last().is_some_and(|(_, d)| d > self.ns.foreign_base())
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.ns.is_root() && !self.tmpl_ns.has()
  }
  #[inline(always)]
  pub(super) fn in_template(&self) -> bool {
    self.tmpl_ns.has() || (self.ns.in_foreign() && self.foreign_tmpl.last().is_some_and(|(d, _)| d > self.ns.foreign_base()))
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
    let cur = self.ns.len();
    self.foreign_tmpl.prune(|(top, _)| top > cur);
    self.foreign_raw.prune(|(_, depth)| depth > cur);
  }
  fn push_foreign_tag<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8]) {
    let cur = self.ns.len();
    if tag.eq_ignore_ascii_case(b"template") {
      self.foreign_tmpl.push((cur, self.foreign_raw.len()));
    } else if TRACK_FOREIGN_RAW {
      let kind = foreign_raw_kind(tag);
      if kind != 0 {
        self.foreign_raw.push((kind, cur));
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
        let base = self.ns.foreign_base();
        if let Some((idx, (_, saved_depth))) = self.foreign_raw.rposition(|(k, d)| k == kind && d > base) {
          self.foreign_raw.truncate_len(idx);
          self.ns.truncate(self.ns.len().min(saved_depth));
          self.prune_foreign();
          return true;
        }
      }
    }
    if tag.eq_ignore_ascii_case(b"template") {
      if self.ns.in_foreign() {
        let base = self.ns.foreign_base();
        if self.foreign_tmpl.last().is_some_and(|(d, _)| d > base)
          && let Some((saved_ns_depth, saved_raw_len)) = self.foreign_tmpl.pop()
        {
          self.ns.truncate(self.ns.len().min(saved_ns_depth));
          self.foreign_raw.truncate_len(self.foreign_raw.len().min(saved_raw_len));
          self.prune_foreign();
          return true;
        }
      }
      if let Some(saved_depth) = self.tmpl_ns.pop() {
        self.ns.truncate(self.ns.len().min(saved_depth));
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
    let active_foreign_tmpl = if self.ns.in_foreign() { self.foreign_tmpl.count_where(|(d, _)| d > base) } else { 0 };
    self.tmpl_ns.len() + active_foreign_tmpl
  }
}
