mod attr;
mod clean;
mod template;

pub use clean::{CleanHtmlScanState, CleanHtmlValidator, scan_clean_html_chunk};
pub(crate) use template::TemplateScanState;

use super::{
  NsStack, TagMatch, TagPending, TagScanStop, gt_script_esc_u8, is_boundary_byte, is_foreign_font_breakout_attr, is_html_annotation_encoding, scan_tag_unquoted_kernel, step_comment,
  step_script_esc_u8, tail_window,
};
use crate::sanitize::TagFlags;
use attr::{TagAttrTrack, scan_tag_unquoted_tracked};
use memchr::{memchr, memchr2};
use std::{borrow::Cow, prelude::v1::*};

const SCAN_BUF_CAP: usize = 16;
const SCAN_LOOKAHEAD: usize = SCAN_BUF_CAP + 1;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanMode {
  #[default]
  Data,
  Tag(u8, u8, TagPending),
  Comment((u8, u8)),
  BogusDecl,
  Cdata(u8),
}
#[derive(Clone, Copy)]
enum ClassifyKind {
  CloseTemplate,
  Tag(TagPending),
  ScriptEsc(u8),
  Comment,
  Cdata,
  BogusDecl,
  GenericTag,
}
#[derive(Clone, Copy)]
enum Classify {
  None,
  Partial,
  Hit(ClassifyKind, usize),
}

#[inline]
fn push_bytes_str(out: &mut String, bytes: &[u8], escape_lt: bool) {
  match std::str::from_utf8(bytes) {
    Ok(s) if escape_lt => {
      out.push_str("&lt;");
      out.push_str(&s[1..]);
    }
    Ok(s) => out.push_str(s),
    Err(_) => {
      let s = String::from_utf8_lossy(bytes);
      if escape_lt {
        out.extend(["&lt;", &s[1..]]);
      } else {
        out.push_str(&s);
      }
    }
  }
}

#[derive(Default, Clone)]
pub(crate) struct Html5Scanner {
  pub(in crate::scan) ns: NsStack,
  pub(super) raw_tag: Option<&'static str>,
  pub(super) script_esc: u8,
  pub(super) mode: ScanMode,
  attr_track: TagAttrTrack,
  pub(in crate::scan) tmpl_ns: Vec<(u8, usize)>,
  foreign_tmpl: Vec<(u8, usize)>,
  pub(in crate::scan) foreign_raw: Vec<(&'static str, u8, usize)>,
  pub(super) noscript_depth: usize,
  pub(super) raw_elem_depth: usize,
  escaped_plaintext: bool,
  buf: [u8; SCAN_BUF_CAP],
  pub(super) buf_len: u8,
}
impl Html5Scanner {
  #[inline(always)]
  pub(crate) fn reset(&mut self) {
    self.ns.reset();
    self.raw_tag = None;
    self.script_esc = 0;
    self.mode = ScanMode::Data;
    self.tmpl_ns.clear();
    self.foreign_tmpl.clear();
    self.foreign_raw.clear();
    self.noscript_depth = 0;
    self.raw_elem_depth = 0;
    self.escaped_plaintext = false;
    self.buf_len = 0;
  }
  #[inline(always)]
  pub(crate) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline(always)]
  pub(crate) fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  #[inline(always)]
  pub(crate) fn is_root_data(&self) -> bool {
    self.buf_len == 0 && self.mode == ScanMode::Data && self.raw_tag.is_none() && self.raw_elem_depth == 0 && self.ns.is_root()
  }
  #[inline(always)]
  pub(crate) fn has_pending_buf(&self) -> bool {
    self.buf_len != 0
  }
  #[inline(always)]
  pub(crate) fn suppresses_nonce(&self) -> bool {
    self.mode != ScanMode::Data || self.raw_tag.is_some() || self.raw_elem_depth > 0 || !self.foreign_raw.is_empty() || self.escaped_plaintext
  }
  #[inline(always)]
  pub(crate) fn blocks_slot_markers(&self) -> bool {
    self.suppresses_nonce() || self.noscript_depth > 0
  }
  #[inline(always)]
  pub(crate) fn in_template(&self) -> bool {
    !self.tmpl_ns.is_empty() || !self.foreign_tmpl.is_empty()
  }
  #[inline]
  pub(super) fn prune_foreign(&mut self) {
    let cur = (self.ns.len, self.ns.overflow);
    while self.foreign_tmpl.last().is_some_and(|&top| top > cur) {
      self.foreign_tmpl.pop();
    }
    if !self.ns.in_foreign() {
      self.foreign_raw.clear();
    } else {
      while self.foreign_raw.last().is_some_and(|&(_, l, o)| (l, o) > cur) {
        self.foreign_raw.pop();
      }
    }
  }
  fn push_foreign_tag<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8]) {
    if tag.eq_ignore_ascii_case(b"template") {
      self.foreign_tmpl.push((self.ns.len, self.ns.overflow));
    } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"script") {
      self.foreign_raw.push(("script", self.ns.len, self.ns.overflow));
    } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"style") {
      self.foreign_raw.push(("style", self.ns.len, self.ns.overflow));
    }
  }
  pub(in crate::scan) fn apply_foreign_open<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8], pending: TagPending, self_closing: bool, attr_hit: bool) -> bool {
    let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attr_hit);
    if !self.foreign_raw.is_empty() {
      if is_breakout {
        self.ns.apply_ns_pending(pending, self_closing, attr_hit);
        self.prune_foreign();
        return true;
      }
      if !self_closing {
        if matches!(pending, TagPending::OpenNs(f) if f <= 3) {
          self.ns.apply_ns_pending(pending, false, false);
        } else {
          self.push_foreign_tag::<TRACK_FOREIGN_RAW>(tag);
        }
      }
      return false;
    }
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
  pub(in crate::scan) fn apply_close_tag<const TRACK_NOSCRIPT: bool>(&mut self, tag: &[u8]) -> bool {
    if !self.foreign_raw.is_empty()
      && let Some(idx) = self.foreign_raw.iter().rposition(|&(rt, _, _)| tag.eq_ignore_ascii_case(rt.as_bytes()))
    {
      self.foreign_raw.truncate(idx);
      return true;
    }
    if tag.eq_ignore_ascii_case(b"template") {
      if self.ns.in_foreign() && self.foreign_tmpl.last().is_some_and(|&(l, o)| (l, o) <= (self.ns.len, self.ns.overflow)) {
        self.foreign_tmpl.pop();
      } else if let Some((len, ov)) = self.tmpl_ns.pop() {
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
    if TRACK_NOSCRIPT && !self.ns.in_foreign() && tag.eq_ignore_ascii_case(b"noscript") {
      self.noscript_depth = self.noscript_depth.saturating_sub(1);
      return true;
    }
    false
  }
  #[inline]
  pub(crate) fn feed_raw(&mut self, s: &str) {
    self.feed_str::<false>(s, None);
  }
  #[cold]
  #[inline(never)]
  fn resolve_pending_before_lt(&mut self) {
    if self.buf_len == 0 {
      return;
    }
    let old = self.buf_len as usize;
    let mut tmp = [0u8; SCAN_LOOKAHEAD];
    tmp[..old].copy_from_slice(&self.buf[..old]);
    tmp[old] = b'<';
    let _ = self.scan_cand::<false>(&tmp[..old + 1], None, old, None);
    self.buf_len = 0;
  }
  #[inline(always)]
  pub(crate) fn check_foreign_breakout(&mut self, tag: &str, attrs: &[(Cow<'static, str>, Cow<'static, str>)]) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode == ScanMode::Data && self.raw_tag.is_none() && self.ns.in_foreign() {
      let pending = self.ns.hit(true, tag.as_bytes());
      let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())));
      if is_breakout {
        self.ns.apply_ns_pending(pending, false, true);
        self.prune_foreign();
      }
    }
  }
  #[inline(always)]
  pub(crate) fn on_open_element(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], skip_close: bool) {
    if self.is_root_data() && !flags.has(TagFlags::SPECIAL_TMPL) {
      return;
    }
    self.on_open_element_slow(tag, flags, attrs, skip_close);
  }
  #[cold]
  #[inline(never)]
  fn on_open_element_slow(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], skip_close: bool) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode != ScanMode::Data {
      self.feed_raw("<");
      self.feed_raw(tag);
      self.feed_raw(">");
      return;
    }
    if let Some(rt) = self.raw_tag {
      if !skip_close && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
        self.raw_elem_depth += 1;
      }
      if rt == "script" && self.script_esc > 0 {
        self.feed_raw("<");
        self.feed_raw(tag);
        self.feed_raw(">");
      }
      return;
    }
    if self.raw_elem_depth > 0 {
      if !skip_close && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
        self.raw_elem_depth += 1;
      }
      return;
    }
    if self.ns.in_foreign() {
      let pending = self.ns.hit(true, tag.as_bytes());
      let attr_hit = match pending {
        TagPending::ForeignFont => attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())),
        TagPending::MathAnnotationXml => attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("encoding")).is_some_and(|(_, v)| is_html_annotation_encoding(v.as_bytes())),
        _ => false,
      };
      if !self.apply_foreign_open::<true>(tag.as_bytes(), pending, false, attr_hit) {
        return;
      }
    }
    if flags.has(TagFlags::PLAINTEXT) {
      (self.raw_tag, self.script_esc) = (Some("plaintext"), 0);
      return;
    }
    if skip_close {
      return;
    }
    if flags.has(TagFlags::NOSCRIPT) {
      self.noscript_depth += 1;
      return;
    }
    let pending = self.ns.hit(true, tag.as_bytes());
    match pending {
      TagPending::OpenRaw(rt) => {
        (self.raw_tag, self.script_esc) = (Some(rt), 0);
        self.raw_elem_depth += 1;
      }
      TagPending::OpenTemplate => self.tmpl_ns.push((self.ns.len, self.ns.overflow)),
      TagPending::OpenNs(_) => self.ns.apply_ns_pending(pending, false, false),
      _ => {}
    }
  }
  #[inline(always)]
  pub(crate) fn on_close_element(&mut self, tag: &str, flags: TagFlags) {
    if self.is_root_data() && self.raw_elem_depth == 0 && !flags.has(TagFlags::SPECIAL_TMPL) {
      return;
    }
    self.on_close_element_slow(tag, flags);
  }
  #[cold]
  #[inline(never)]
  fn on_close_element_slow(&mut self, tag: &str, flags: TagFlags) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode != ScanMode::Data {
      self.feed_raw("</");
      self.feed_raw(tag);
      self.feed_raw(">");
      return;
    }
    if self.raw_elem_depth > 0 && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
      self.raw_elem_depth -= 1;
    }
    if let Some(rt) = self.raw_tag {
      if rt == "plaintext" {
        return;
      }
      if rt == "script" && self.script_esc > 0 {
        self.feed_raw("</");
        self.feed_raw(tag);
        self.feed_raw(">");
      } else if tag.eq_ignore_ascii_case(rt) {
        (self.raw_tag, self.script_esc) = (None, 0);
      }
      return;
    }
    if self.raw_elem_depth > 0 {
      return;
    }
    let _ = self.apply_close_tag::<true>(tag.as_bytes());
  }
  #[inline(always)]
  fn scan_lt<const ESCAPE_TMPL: bool>(&mut self, s: &str, pos: usize, out: Option<&mut String>) -> Option<usize> {
    self.scan_cand::<ESCAPE_TMPL>(&s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)], Some(&s[pos..]), 0, out).map(|adv| pos + adv)
  }
  #[cold]
  #[inline(never)]
  pub(super) fn flush_non_empty(&mut self, out: Option<&mut String>) {
    let (buf, n) = (self.buf, self.buf_len as usize);
    self.buf_len = 0;
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
      step_script_esc_u8(&mut self.script_esc, &buf[..n]);
    }
    if let Some(out) = out {
      push_bytes_str(out, &buf[..n], buf[0] == b'<');
    }
  }
  pub(super) fn finish_template(&mut self, out: &mut String) {
    if self.buf_len != 0 {
      self.flush_non_empty(Some(out));
    }
    match std::mem::take(&mut self.mode) {
      ScanMode::Data => {}
      ScanMode::Tag(st, q, p) => {
        if q != 0 {
          out.push(q as char);
        }
        out.push('>');
        self.finish_tag::<true>(p, st == 6 && q == 0);
      }
      ScanMode::Comment((_, d)) => out.push_str(["-->", "->", ">"][d.min(2) as usize]),
      ScanMode::BogusDecl => out.push('>'),
      ScanMode::Cdata(cd) => out.push_str(["]]>", "]>", ">"][cd.min(2) as usize]),
    }
    match self.raw_tag.take() {
      Some("script") => {
        out.push_str(if self.script_esc >= 6 { "</script></script>" } else { "</script>" });
        self.script_esc = 0;
      }
      Some("plaintext") | None => {}
      Some(rt) => out.extend(["</", rt, ">"]),
    }
    if self.noscript_depth > 0 {
      out.push_str("</noscript>");
    }
    let depth = self.tmpl_ns.len();
    (0..depth).for_each(|_| out.push_str("</template>"));
    self.reset();
  }
  #[inline]
  fn classify<const ESCAPE_TMPL: bool>(&self, cand: &[u8]) -> Classify {
    if cand.len() < 2 {
      return Classify::Partial;
    }
    let (c1, mut partial) = (cand[1], false);
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: ClassifyKind| {
      let (total, n) = (pre.len() + name.len(), cand.len().min(pre.len() + name.len()));
      let p = n.min(pre.len());
      if cand[..p] != pre[..p] || (!exact && !cand[p..n].eq_ignore_ascii_case(&name[..n - p])) {
        return None;
      }
      if cand.len() < total || (!exact && cand.len() == total) {
        partial = true;
        return None;
      }
      (exact || is_boundary_byte(cand[total])).then_some(Classify::Hit(kind, total))
    };
    if ESCAPE_TMPL
      && c1 == b'/'
      && let Some(m) = check(b"</", b"template", false, ClassifyKind::CloseTemplate)
    {
      return m;
    }
    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }
    if let Some(rt) = self.raw_tag {
      let m = match rt {
        "script" if self.script_esc == 0 => check(b"<!--", b"", true, ClassifyKind::Comment).or_else(|| check(b"</", b"script", false, ClassifyKind::Tag(TagPending::CloseRaw))),
        "script" if self.script_esc < 6 => check(b"</", b"script", false, ClassifyKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, ClassifyKind::ScriptEsc(6))),
        "script" => check(b"</", b"script", false, ClassifyKind::ScriptEsc(3)),
        "plaintext" => None,
        _ => check(b"</", rt.as_bytes(), false, ClassifyKind::Tag(TagPending::CloseRaw)),
      };
      return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
    }
    if c1 == b'!'
      && let Some(m) = check(b"<!--", b"", true, ClassifyKind::Comment).or_else(|| self.in_foreign().then(|| check(b"<![CDATA[", b"", true, ClassifyKind::Cdata)).flatten())
    {
      return m;
    }
    if partial {
      return Classify::Partial;
    }
    let (is_open, start) = match c1 {
      b'/' => match cand.get(2).copied() {
        Some(b) if b.is_ascii_alphabetic() => (false, 2),
        Some(_) => return Classify::Hit(ClassifyKind::BogusDecl, 2),
        None => return Classify::Partial,
      },
      b'!' | b'?' => return Classify::Hit(ClassifyKind::BogusDecl, 2),
      b if b.is_ascii_alphabetic() => (true, 1),
      _ => return Classify::None,
    };
    let end = start + cand[start..].iter().take_while(|&&c| !is_boundary_byte(c)).count();
    let complete = end < cand.len();
    if complete || cand.len() < SCAN_LOOKAHEAD {
      let tag = &cand[start..end];
      let chk = |t: &[u8], p: TagPending| match complete {
        true if tag.eq_ignore_ascii_case(t) => TagMatch::Hit(p),
        false if tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag) => TagMatch::Partial,
        _ => TagMatch::None,
      };
      let extra = if !is_open {
        let fr = if !self.foreign_raw.is_empty() { chk(b"script", TagPending::CloseForeignRaw("script")).or_else(|| chk(b"style", TagPending::CloseForeignRaw("style"))) } else { TagMatch::None };
        fr.or_else(|| if !ESCAPE_TMPL { chk(b"template", TagPending::CloseTemplate) } else { TagMatch::None })
          .or_else(|| if !self.in_foreign() { chk(b"noscript", TagPending::CloseNoscript) } else { TagMatch::None })
      } else if self.in_foreign() {
        (if !ESCAPE_TMPL { chk(b"template", TagPending::OpenTemplate) } else { TagMatch::None })
          .or_else(|| chk(b"script", TagPending::OpenForeignRaw("script")))
          .or_else(|| chk(b"style", TagPending::OpenForeignRaw("style")))
      } else {
        TagMatch::None
      };
      match extra {
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
      match self.ns.classify_tag(is_open, tag, complete) {
        TagMatch::Hit(TagPending::OpenRaw("noscript")) => return Classify::Hit(ClassifyKind::Tag(TagPending::OpenNoscript), end),
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
    }
    Classify::Hit(ClassifyKind::GenericTag, 2)
  }
  fn finish_tag<const ESCAPE_TMPL: bool>(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => {
        if !ESCAPE_TMPL && self.ns.in_foreign() {
          if !self_closing {
            self.foreign_tmpl.push((self.ns.len, self.ns.overflow));
          }
        } else if !ESCAPE_TMPL || self.noscript_depth == 0 {
          self.tmpl_ns.push((self.ns.len, self.ns.overflow));
        }
      }
      TagPending::CloseTemplate => {
        let _ = self.apply_close_tag::<true>(b"template");
      }
      TagPending::OpenRaw(rt) => {
        if rt == "noscript" {
          self.noscript_depth += 1;
        } else {
          (self.raw_tag, self.script_esc) = (Some(rt), 0);
        }
      }
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, 0),
      TagPending::OpenNoscript => self.noscript_depth += 1,
      TagPending::CloseNoscript => self.noscript_depth = self.noscript_depth.saturating_sub(1),
      TagPending::OpenForeignRaw(rt) => {
        if !self_closing && self.ns.in_foreign() {
          self.foreign_raw.push((rt, self.ns.len, self.ns.overflow));
        }
      }
      TagPending::CloseForeignRaw(rt) => {
        let _ = self.apply_close_tag::<true>(rt.as_bytes());
      }
      TagPending::OpenNs(frame) if !self.foreign_raw.is_empty() && self.ns.in_foreign() => {
        if !self_closing && frame <= 3 {
          self.ns.apply_ns_pending(TagPending::OpenNs(frame), false, false);
        }
      }
      p => {
        let attr_matched = matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) && {
          self.attr_track.finish(p);
          self.attr_track.matched
        };
        if !self.foreign_raw.is_empty() && p == TagPending::MathAnnotationXml {
          return;
        }
        self.ns.apply_ns_pending(p, self_closing, attr_matched);
        self.prune_foreign();
      }
    }
  }
  fn scan_cand<const ESCAPE_TMPL: bool>(&mut self, cand: &[u8], direct_str: Option<&str>, old: usize, out: Option<&mut String>) -> Option<usize> {
    let (kind, len) = match self.classify::<ESCAPE_TMPL>(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        return None;
      }
      Classify::None => {
        let lit = if old > 0 { &cand[..old] } else { b"<" };
        if let Some(out) = out {
          if old == 0 {
            out.push('<');
          } else {
            push_bytes_str(out, lit, false);
          }
        }
        self.buf_len = 0;
        if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
          step_script_esc_u8(&mut self.script_esc, lit);
        }
        return Some(usize::from(old == 0));
      }
      Classify::Hit(kind, n) => (kind, n),
    };
    self.buf_len = 0;
    let is_escaped_plaintext = ESCAPE_TMPL && matches!(kind, ClassifyKind::Tag(TagPending::OpenRaw("plaintext")));
    let escaped = is_escaped_plaintext || (ESCAPE_TMPL && matches!(kind, ClassifyKind::CloseTemplate) && !(self.is_html_data() && self.noscript_depth == 0 && !self.tmpl_ns.is_empty()));
    if is_escaped_plaintext {
      self.escaped_plaintext = true;
    }
    if let Some(out) = out {
      let emit_len = len.max(old);
      if let Some(s) = direct_str
        && old == 0
      {
        if escaped {
          out.push_str("&lt;");
          out.push_str(&s[1..emit_len]);
        } else {
          out.push_str(&s[..emit_len]);
        }
      } else {
        push_bytes_str(out, &cand[..emit_len], escaped);
      }
    }
    if !escaped {
      match kind {
        ClassifyKind::CloseTemplate => {
          self.tmpl_ns.pop();
          self.mode = ScanMode::Tag(1, 0, TagPending::None);
        }
        ClassifyKind::Tag(p) => {
          if matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) {
            self.attr_track = TagAttrTrack::default();
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ClassifyKind::ScriptEsc(v) => self.script_esc = v,
        ClassifyKind::Comment if self.raw_tag == Some("script") => self.script_esc = 1,
        ClassifyKind::Comment => self.mode = ScanMode::Comment((0, 0)),
        ClassifyKind::Cdata => self.mode = ScanMode::Cdata(0),
        ClassifyKind::BogusDecl => self.mode = ScanMode::BogusDecl,
        ClassifyKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
      }
    }
    Some(len.saturating_sub(old))
  }
  fn step_delim<const ESCAPE_TMPL: bool>(&mut self, s: &str, i: usize, delim: u8, mut out: Option<&mut String>) -> Option<usize> {
    let b = s.as_bytes();
    let res = if ESCAPE_TMPL || (self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0) {
      memchr2(b'<', delim, &b[i..]).map(|rel| (i + rel, b[i + rel] == delim))
    } else {
      memchr(delim, &b[i..]).map(|rel| (i + rel, true))
    };
    let end = res.map_or(b.len(), |(pos, _)| pos);
    if let Some(o) = out.as_deref_mut() {
      o.push_str(&s[i..end]);
    }
    let seg = &b[i..end];
    match &mut self.mode {
      ScanMode::Data => step_script_esc_u8(&mut self.script_esc, seg),
      ScanMode::Comment(st) => step_comment(st, seg),
      ScanMode::Cdata(cd) => {
        let (tail, reset) = tail_window(seg, 2);
        *cd = tail.iter().fold(if reset { 0 } else { *cd }, |st, &c| if c == b']' { (st + 1).min(2) } else { 0 });
      }
      ScanMode::Tag(_, q, _) if *q != 0 && self.attr_track.capture_val => seg.iter().for_each(|&c| self.attr_track.push_val_byte(c)),
      ScanMode::Tag(..) | ScanMode::BogusDecl => {}
    }
    let (pos, hit) = res?;
    if hit {
      if let Some(o) = out {
        o.push(delim as char);
      }
      match self.mode {
        ScanMode::Data => gt_script_esc_u8(&mut self.script_esc),
        ScanMode::Tag(_, _, p) => {
          if self.attr_track.capture_val {
            self.attr_track.finish(p);
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ScanMode::Comment((a, d)) => self.mode = if a < 2 || d >= 2 { ScanMode::Data } else { ScanMode::Comment((2, 0)) },
        ScanMode::BogusDecl => self.mode = ScanMode::Data,
        ScanMode::Cdata(cd) => self.mode = if cd >= 2 { ScanMode::Data } else { ScanMode::Cdata(0) },
      }
      Some(pos + 1)
    } else {
      match &mut self.mode {
        ScanMode::Comment(st) => *st = (2, 0),
        ScanMode::Cdata(cd) => *cd = 0,
        ScanMode::Tag(_, q, _) if *q != 0 && self.attr_track.capture_val => self.attr_track.push_val_byte(b'<'),
        _ => {}
      }
      self.scan_lt::<ESCAPE_TMPL>(s, pos, out)
    }
  }
  pub(super) fn feed_str<const ESCAPE_TMPL: bool>(&mut self, s: &str, mut out: Option<&mut String>) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    if let Some(o) = out.as_deref_mut() {
      o.reserve(b.len());
    }
    let mut i = 0usize;
    if self.buf_len > 0 {
      let (old, take) = (self.buf_len as usize, (SCAN_LOOKAHEAD - self.buf_len as usize).min(b.len()));
      let mut tmp = [0u8; SCAN_LOOKAHEAD];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      let Some(adv) = self.scan_cand::<ESCAPE_TMPL>(&tmp[..old + take], None, old, out.as_deref_mut()) else { return };
      i = adv;
    }
    let mut copy_start = i;
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || self.script_esc == 0 => {
          let Some(rel) = memchr(b'<', &b[i..]) else {
            if let Some(o) = out {
              o.push_str(&s[copy_start..]);
            }
            return;
          };
          let pos = i + rel;
          if self.raw_tag.is_none() && self.ns.is_root() && pos + 2 < b.len() {
            let (b1, b2) = (b[pos + 1], b[pos + 2]);
            if b1 == b'/' && b2 == b'>' {
              i = pos + 3;
              continue;
            }
            if (b1 == b'/' && b2.is_ascii_alphabetic() && (b2 | 0x20) != b't' && (b2 | 0x20) != b'n')
              || (b1.is_ascii_alphabetic()
                && !matches!((b1 | 0x20, b2 | 0x20), (b't', b'e' | b'i') | (b's', b'v' | b't' | b'c') | (b'm', b'a') | (b'x', b'm') | (b'i', b'f') | (b'n', b'o') | (b'p', b'l')))
            {
              let (mut q, q_end) = (pos + 2, (pos + 18).min(b.len()));
              while q < q_end && !matches!(b[q], b'>' | b'<' | b'=') {
                q += 1;
              }
              if q < q_end && b[q] == b'>' {
                i = q + 1;
                continue;
              }
              if let TagScanStop::Gt(gt, _) = scan_tag_unquoted_kernel::<true, false>(b, pos + 2, &mut 0u8) {
                i = gt + 1;
                continue;
              }
            }
          }
          if copy_start < pos
            && let Some(o) = out.as_deref_mut()
          {
            o.push_str(&s[copy_start..pos]);
          }
          let Some(n) = self.scan_lt::<ESCAPE_TMPL>(s, pos, out.as_deref_mut()) else { return };
          (i, copy_start) = (n, n);
        }
        ScanMode::Tag(mut st, 0, p) => {
          match if matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) {
            scan_tag_unquoted_tracked(b, i, &mut st, p, &mut self.attr_track)
          } else {
            scan_tag_unquoted_kernel::<true, false>(b, i, &mut st)
          } {
            TagScanStop::Gt(pos, sc) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..=pos]);
              }
              self.finish_tag::<ESCAPE_TMPL>(p, sc);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Lt(pos) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..pos]);
              }
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              if ESCAPE_TMPL {
                let Some(n) = self.scan_lt::<ESCAPE_TMPL>(s, pos, out.as_deref_mut()) else { return };
                (i, copy_start) = (n, n);
              } else {
                (i, copy_start) = (pos + 1, pos + 1);
              }
            }
            TagScanStop::Quote(pos, c) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..=pos]);
              }
              self.mode = ScanMode::Tag(1, c, p);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Eof | TagScanStop::Brace(_) => {
              if let Some(o) = out {
                o.push_str(&s[i..]);
              }
              self.mode = ScanMode::Tag(st, 0, p);
              return;
            }
          }
        }
        mode => {
          let delim = if let ScanMode::Tag(_, q, _) = mode { q } else { b'>' };
          let Some(n) = self.step_delim::<ESCAPE_TMPL>(s, i, delim, out.as_deref_mut()) else { return };
          (i, copy_start) = (n, n);
        }
      }
    }
    if copy_start < b.len()
      && let Some(o) = out
    {
      o.push_str(&s[copy_start..]);
    }
  }
}
