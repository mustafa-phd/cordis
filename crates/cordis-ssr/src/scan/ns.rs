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

#[derive(Clone)]
pub(super) struct NsStack {
  items: [u8; NS_INLINE_CAP],
  len: u8,
  spill: Vec<u8>,
}
impl Default for NsStack {
  fn default() -> Self {
    Self { items: [0; NS_INLINE_CAP], len: 0, spill: Vec::new() }
  }
}
impl NsStack {
  #[inline(always)]
  pub(super) fn reset(&mut self) {
    self.len = 0;
    self.spill.clear();
  }
  #[inline(always)]
  pub(super) fn len(&self) -> usize {
    self.len as usize + self.spill.len()
  }
  #[inline(always)]
  pub(super) fn truncate(&mut self, n: usize) {
    if n <= self.len as usize {
      self.len = n as u8;
      self.spill.clear();
    } else {
      self.spill.truncate(n - self.len as usize);
    }
  }
  #[inline(always)]
  fn top(&self) -> Option<u8> {
    if let Some(&v) = self.spill.last() { Some(v) } else { self.len.checked_sub(1).map(|i| self.items[i as usize]) }
  }
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.top().is_some_and(|f| f <= 3)
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.len == 0 && self.spill.is_empty()
  }
  fn rposition(&self, mut pred: impl FnMut(u8) -> bool) -> Option<(usize, u8)> {
    if let Some(i) = self.spill.iter().rposition(|&v| pred(v)) {
      return Some((self.len as usize + i, self.spill[i]));
    }
    self.items[..self.len as usize].iter().enumerate().rev().find(|&(_, &v)| pred(v)).map(|(i, &v)| (i, v))
  }
  #[inline]
  fn foreign_base(&self) -> usize {
    self.rposition(|f| f > 3).map_or(0, |(i, _)| i + 1)
  }
  fn pop_foreign(&mut self) {
    while self.spill.last().is_some_and(|&f| f <= 3) {
      let _ = self.spill.pop();
    }
    if self.spill.is_empty() {
      while self.len > 0 && self.items[self.len as usize - 1] <= 3 {
        self.len -= 1;
      }
    }
  }
  pub(super) fn push(&mut self, frame: u8) {
    if (self.len as usize) < NS_INLINE_CAP {
      self.items[self.len as usize] = frame;
      self.len += 1;
    } else {
      self.spill.push(frame);
    }
  }
  pub(super) fn pop(&mut self, frame: u8) {
    if self.top() == Some(frame) {
      if !self.spill.is_empty() {
        let _ = self.spill.pop();
      } else if self.len > 0 {
        self.len -= 1;
      }
    } else if (1..=9).contains(&frame)
      && self.in_foreign()
      && let Some((idx, _)) = self.rposition(|f| f == frame || !(1..=9).contains(&f)).filter(|&(_, f)| f == frame)
    {
      self.truncate(idx);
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

#[derive(Default, Clone)]
pub(super) struct NsScope {
  pub(super) ns: NsStack,
  pub(super) tmpl_ns: Vec<usize>,
  pub(super) foreign_tmpl: Vec<(usize, usize)>,
  pub(super) foreign_raw: Vec<(u8, usize)>,
}
impl NsScope {
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline(always)]
  pub(super) fn suppresses_foreign_raw(&self) -> bool {
    self.ns.in_foreign() && self.foreign_raw.last().is_some_and(|&(_, d)| d > self.ns.foreign_base())
  }
  #[inline(always)]
  pub(super) fn is_root(&self) -> bool {
    self.ns.is_root() && self.tmpl_ns.is_empty()
  }
  #[inline(always)]
  pub(super) fn in_template(&self) -> bool {
    !self.tmpl_ns.is_empty() || (self.ns.in_foreign() && self.foreign_tmpl.last().is_some_and(|&(d, _)| d > self.ns.foreign_base()))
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
    while self.foreign_tmpl.last().is_some_and(|&(top, _)| top > cur) {
      let _ = self.foreign_tmpl.pop();
    }
    while self.foreign_raw.last().is_some_and(|&(_, depth)| depth > cur) {
      let _ = self.foreign_raw.pop();
    }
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
        if let Some((idx, &(_, saved_depth))) = self.foreign_raw.iter().enumerate().rev().find(|&(_, &(k, d))| k == kind && d > base) {
          self.foreign_raw.truncate(idx);
          self.ns.truncate(self.ns.len().min(saved_depth));
          self.prune_foreign();
          return true;
        }
      }
    }
    if tag.eq_ignore_ascii_case(b"template") {
      if self.ns.in_foreign() {
        let base = self.ns.foreign_base();
        if self.foreign_tmpl.last().is_some_and(|&(d, _)| d > base)
          && let Some((saved_ns_depth, saved_raw_len)) = self.foreign_tmpl.pop()
        {
          self.ns.truncate(self.ns.len().min(saved_ns_depth));
          self.foreign_raw.truncate(self.foreign_raw.len().min(saved_raw_len));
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
    let active_foreign_tmpl = if self.ns.in_foreign() { self.foreign_tmpl.iter().filter(|&&(d, _)| d > base).count() } else { 0 };
    self.tmpl_ns.len() + active_foreign_tmpl
  }
}
