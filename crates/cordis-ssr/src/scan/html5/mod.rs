mod attr;
mod clean;

pub use clean::{CleanHtmlScanState, CleanHtmlValidator, scan_clean_html_chunk};

use super::{
  NsScope, TagMatch, TagPending, TagScanStop, foreign_raw_kind, gt_script_esc_u8, html_tag_name_len, is_boundary_byte, is_foreign_font_breakout_attr, is_html_annotation_encoding,
  scan_tag_unquoted_kernel, step_comment, step_script_esc_u8, tail_window,
};
use crate::sanitize::{TagFlag, TagFlags};
use attr::{TagAttrTrack, scan_tag_unquoted_tracked};
use memchr::{memchr, memchr2};
use std::{borrow::Cow, prelude::v1::*};

const SCAN_BUF_CAP: usize = 16;
const SCAN_LOOKAHEAD: usize = SCAN_BUF_CAP + 1;

#[derive(Clone, Copy)]
struct ActiveTag {
  is_open: bool,
  pos: usize,
  name_start: usize,
  attr_start: usize,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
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

#[derive(Clone, Copy)]
pub(crate) struct Html5State {
  pub in_foreign: bool,
  pub is_html_data: bool,
  pub is_root_data: bool,
  pub needs_text_scan: bool,
  pub suppresses_nonce: bool,
  pub blocks_slot_markers: bool,
  pub in_template: bool,
}
impl From<&Html5Scanner> for Html5State {
  #[inline(always)]
  fn from(s: &Html5Scanner) -> Self {
    let suppresses_nonce = s.suppresses_nonce();
    Self {
      in_foreign: s.in_foreign(),
      is_html_data: s.is_html_data(),
      is_root_data: s.is_root_data(),
      needs_text_scan: s.needs_text_scan(),
      suppresses_nonce,
      blocks_slot_markers: suppresses_nonce || s.noscript_depth > 0,
      in_template: s.in_template(),
    }
  }
}
#[must_use]
pub(crate) struct OpenElementToken(());
pub(crate) enum Html5Op<'a> {
  Reset,
  FeedRaw(&'a str),
  Open { token: OpenElementToken, tag: &'a str, flags: TagFlags, attrs: &'a [(Cow<'static, str>, Cow<'static, str>)], rendered_tag: &'a str, skip_close: bool },
  Close { tag: &'a str, flags: TagFlags },
}

#[derive(Default, Clone)]
pub(crate) struct Html5Scanner {
  scope: NsScope,
  raw_tag: Option<&'static str>,
  script_esc: u8,
  mode: ScanMode,
  attr_track: TagAttrTrack,
  noscript_depth: usize,
  raw_elem_depth: usize,
  escaped_plaintext: bool,
  buf: [u8; SCAN_BUF_CAP],
  buf_len: u8,
}
impl Html5Scanner {
  #[inline(always)]
  pub(crate) fn begin_element(&mut self, tag: &str, attrs: &[(Cow<'static, str>, Cow<'static, str>)]) -> OpenElementToken {
    self.check_foreign_breakout(tag, attrs);
    OpenElementToken(())
  }
  #[inline(always)]
  #[allow(clippy::needless_pass_by_value)] // Consumes move-only OpenElementToken linear witness
  pub(crate) fn apply(&mut self, op: Html5Op<'_>) {
    match op {
      Html5Op::Reset => self.reset(),
      Html5Op::FeedRaw(s) => self.feed_raw(s),
      Html5Op::Open { token: OpenElementToken(()), tag, flags, attrs, rendered_tag, skip_close } => self.on_open_element(tag, flags, attrs, rendered_tag, skip_close),
      Html5Op::Close { tag, flags } => self.on_close_element(tag, flags),
    }
  }
  #[inline(always)]
  fn reset(&mut self) {
    self.scope.reset();
    self.raw_tag = None;
    self.script_esc = 0;
    self.mode = ScanMode::Data;
    self.noscript_depth = 0;
    self.raw_elem_depth = 0;
    self.escaped_plaintext = false;
    self.buf_len = 0;
  }
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.scope.in_foreign()
  }
  #[inline(always)]
  fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  #[inline(always)]
  pub(super) fn is_root_data(&self) -> bool {
    self.buf_len == 0 && self.mode == ScanMode::Data && self.raw_tag.is_none() && self.raw_elem_depth == 0 && self.noscript_depth == 0 && !self.escaped_plaintext && self.scope.is_root()
  }
  #[inline(always)]
  fn needs_text_scan(&self) -> bool {
    self.buf_len != 0 || self.mode != ScanMode::Data || self.script_esc != 0
  }
  #[inline(always)]
  fn suppresses_nonce(&self) -> bool {
    self.mode != ScanMode::Data || self.raw_tag.is_some() || self.raw_elem_depth > 0 || self.scope.suppresses_foreign_raw() || self.escaped_plaintext
  }
  #[inline(always)]
  fn in_template(&self) -> bool {
    self.scope.in_template()
  }
  fn apply_close_tag(&mut self, tag: &[u8]) -> bool {
    if self.scope.apply_close_tag(tag) {
      return true;
    }
    if !self.scope.in_foreign() && tag.eq_ignore_ascii_case(b"noscript") {
      self.noscript_depth = self.noscript_depth.saturating_sub(1);
      return true;
    }
    false
  }
  #[inline]
  fn feed_raw(&mut self, s: &str) {
    let _ = self.scan_str::<false, false, false, ()>(s, None, |_, _, _, _, _, _| None);
  }
  pub(in crate::scan) fn scan_tags<const SKIP_TEMPLATE: bool, const VISIT_FOREIGN_AND_NOSCRIPT: bool, T>(
    src: &str, mut on_tag: impl FnMut(bool, &str, usize, usize, usize, bool) -> Option<T>,
  ) -> Option<T> {
    let mut scanner = Self::default();
    let cb = |sc: &Self, was_foreign: bool, was_foreign_raw: bool, active: ActiveTag, gt_pos: usize, self_closing: bool| {
      if SKIP_TEMPLATE && !sc.scope.tmpl_ns.is_empty() {
        return None;
      }
      let tag = &src[active.name_start..active.attr_start];
      if !active.is_open {
        return (!was_foreign && !sc.in_foreign() && !was_foreign_raw).then(|| on_tag(false, tag, active.pos, active.attr_start, gt_pos, false)).flatten();
      }
      if !sc.in_foreign() || (VISIT_FOREIGN_AND_NOSCRIPT && !was_foreign_raw) {
        return on_tag(true, tag, active.pos, active.attr_start, gt_pos - usize::from(self_closing), self_closing);
      }
      None
    };
    if VISIT_FOREIGN_AND_NOSCRIPT { scanner.scan_str::<false, false, true, T>(src, None, cb) } else { scanner.scan_str::<false, true, true, T>(src, None, cb) }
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
    let _ = self.scan_cand::<false, false>(&tmp[..old + 1], None, old, None);
    self.buf_len = 0;
  }
  #[inline(always)]
  fn check_foreign_breakout(&mut self, tag: &str, attrs: &[(Cow<'static, str>, Cow<'static, str>)]) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode == ScanMode::Data && self.raw_tag.is_none() && self.scope.in_foreign() {
      let pending = self.scope.ns.hit(true, tag.as_bytes());
      let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())));
      if is_breakout {
        self.scope.ns.apply_ns_pending(pending, false, true);
        self.scope.prune_foreign();
      }
    }
  }
  #[inline(always)]
  fn on_open_element(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], rendered_tag: &str, skip_close: bool) {
    if self.is_root_data() && !flags.has(TagFlag::SpecialTmpl) {
      return;
    }
    self.on_open_element_slow(tag, flags, attrs, rendered_tag, skip_close);
  }
  #[cold]
  #[inline(never)]
  fn on_open_element_slow(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], rendered_tag: &str, skip_close: bool) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode != ScanMode::Data {
      self.feed_raw(rendered_tag);
      return;
    }
    if let Some(rt) = self.raw_tag {
      if !skip_close && flags.has(TagFlag::RawtextOrRcdata) && !flags.has(TagFlag::Plaintext) {
        self.raw_elem_depth += 1;
      }
      if rt == "script" && self.script_esc > 0 {
        self.feed_raw(rendered_tag);
      }
      return;
    }
    if self.raw_elem_depth > 0 {
      if !skip_close && flags.has(TagFlag::RawtextOrRcdata) && !flags.has(TagFlag::Plaintext) {
        self.raw_elem_depth += 1;
      }
      return;
    }
    if self.scope.in_foreign() {
      let pending = self.scope.ns.hit(true, tag.as_bytes());
      let attr_hit = match pending {
        TagPending::ForeignFont => attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())),
        TagPending::MathAnnotationXml => attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("encoding")).is_some_and(|(_, v)| is_html_annotation_encoding(v.as_bytes())),
        _ => false,
      };
      if !self.scope.apply_foreign_open::<true>(tag.as_bytes(), pending, false, attr_hit) {
        return;
      }
    }
    if flags.has(TagFlag::Plaintext) {
      (self.raw_tag, self.script_esc) = (Some("plaintext"), 0);
      return;
    }
    if skip_close {
      return;
    }
    if flags.has(TagFlag::Noscript) {
      self.noscript_depth += 1;
      return;
    }
    let pending = self.scope.ns.hit(true, tag.as_bytes());
    match pending {
      TagPending::OpenRaw(rt) => {
        (self.raw_tag, self.script_esc) = (Some(rt), 0);
        self.raw_elem_depth += 1;
      }
      TagPending::OpenTemplate => self.scope.tmpl_ns.push(self.scope.ns.len()),
      TagPending::OpenNs(_) => self.scope.ns.apply_ns_pending(pending, false, false),
      _ => {}
    }
  }
  #[inline(always)]
  fn on_close_element(&mut self, tag: &str, flags: TagFlags) {
    if self.is_root_data() && self.raw_elem_depth == 0 && !flags.has(TagFlag::SpecialTmpl) {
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
    if self.raw_elem_depth > 0 && flags.has(TagFlag::RawtextOrRcdata) && !flags.has(TagFlag::Plaintext) {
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
    let _ = self.apply_close_tag(tag.as_bytes());
  }
  #[inline(always)]
  fn scan_lt<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool>(&mut self, s: &str, pos: usize, out: Option<&mut String>) -> Option<usize> {
    self.scan_cand::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(&s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)], Some(&s[pos..]), 0, out).map(|adv| pos + adv)
  }
  #[cold]
  #[inline(never)]
  fn flush_non_empty(&mut self, out: Option<&mut String>) {
    let (buf, n) = (self.buf, self.buf_len as usize);
    self.buf_len = 0;
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
      step_script_esc_u8(&mut self.script_esc, &buf[..n]);
    }
    if let Some(out) = out {
      push_bytes_str(out, &buf[..n], buf[0] == b'<');
    }
  }
  fn finish_template(&mut self, out: &mut String) {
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
        self.finish_tag::<true, false>(p, st == 6 && q == 0);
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
    (0..self.scope.open_template_count()).for_each(|_| out.push_str("</template>"));
    self.reset();
  }
  #[inline]
  fn classify<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool>(&self, cand: &[u8]) -> Classify {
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
        let fr =
          if self.scope.suppresses_foreign_raw() { chk(b"script", TagPending::CloseForeignRaw("script")).or_else(|| chk(b"style", TagPending::CloseForeignRaw("style"))) } else { TagMatch::None };
        fr.or_else(|| if !ESCAPE_TMPL { chk(b"template", TagPending::CloseTemplate) } else { TagMatch::None })
          .or_else(|| if !NOSCRIPT_IS_RAW && !self.in_foreign() { chk(b"noscript", TagPending::CloseNoscript) } else { TagMatch::None })
      } else if self.in_foreign() {
        chk(b"template", TagPending::OpenTemplate).or_else(|| chk(b"script", TagPending::OpenForeignRaw("script"))).or_else(|| chk(b"style", TagPending::OpenForeignRaw("style")))
      } else {
        TagMatch::None
      };
      match extra {
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
      match self.scope.ns.classify_tag(is_open, tag, complete) {
        TagMatch::Hit(TagPending::OpenRaw("noscript")) if !NOSCRIPT_IS_RAW => return Classify::Hit(ClassifyKind::Tag(TagPending::OpenNoscript), end),
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
    }
    Classify::Hit(ClassifyKind::GenericTag, 2)
  }
  fn finish_tag<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool>(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => {
        if self.scope.in_foreign() {
          if !self_closing {
            self.scope.foreign_tmpl.push((self.scope.ns.len(), self.scope.foreign_raw.len()));
          }
        } else if !ESCAPE_TMPL || self.noscript_depth == 0 {
          self.scope.tmpl_ns.push(self.scope.ns.len());
        }
      }
      TagPending::CloseTemplate => {
        let _ = self.apply_close_tag(b"template");
      }
      TagPending::OpenRaw(rt) => {
        if !NOSCRIPT_IS_RAW && rt == "noscript" {
          self.noscript_depth += 1;
        } else {
          (self.raw_tag, self.script_esc) = (Some(rt), 0);
        }
      }
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, 0),
      TagPending::OpenNoscript => self.noscript_depth += 1,
      TagPending::CloseNoscript => self.noscript_depth = self.noscript_depth.saturating_sub(1),
      TagPending::OpenForeignRaw(rt) => {
        if !self_closing && self.scope.in_foreign() {
          self.scope.foreign_raw.push((foreign_raw_kind(rt.as_bytes()), self.scope.ns.len()));
        }
      }
      TagPending::CloseForeignRaw(rt) => {
        let _ = self.apply_close_tag(rt.as_bytes());
      }
      p => {
        let attr_matched = matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) && {
          self.attr_track.finish(p);
          self.attr_track.matched
        };
        self.scope.ns.apply_ns_pending(p, self_closing, attr_matched);
        self.scope.prune_foreign();
      }
    }
  }
  fn scan_cand<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool>(&mut self, cand: &[u8], direct_str: Option<&str>, old: usize, out: Option<&mut String>) -> Option<usize> {
    let (kind, len) = match self.classify::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(cand) {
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
    let escaped = is_escaped_plaintext || (ESCAPE_TMPL && matches!(kind, ClassifyKind::CloseTemplate) && !(self.is_html_data() && self.noscript_depth == 0 && !self.scope.tmpl_ns.is_empty()));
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
          if let Some(saved) = self.scope.tmpl_ns.pop() {
            self.scope.ns.truncate(self.scope.ns.len().min(saved));
            self.scope.prune_foreign();
          }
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
  fn step_delim<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool>(&mut self, s: &str, i: usize, delim: u8, mut out: Option<&mut String>) -> Option<usize> {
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
      self.scan_lt::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(s, pos, out)
    }
  }
  fn scan_str<const ESCAPE_TMPL: bool, const NOSCRIPT_IS_RAW: bool, const VISIT_TAGS: bool, T>(
    &mut self, s: &str, mut out: Option<&mut String>, mut on_tag: impl FnMut(&Self, bool, bool, ActiveTag, usize, bool) -> Option<T>,
  ) -> Option<T> {
    let b = s.as_bytes();
    if b.is_empty() {
      return None;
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
      let adv = self.scan_cand::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(&tmp[..old + take], None, old, out.as_deref_mut())?;
      i = adv;
    }
    let mut copy_start = i;
    let mut active_tag: Option<ActiveTag> = None;
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || self.script_esc == 0 => {
          if VISIT_TAGS && self.raw_tag == Some("plaintext") {
            return None;
          }
          let Some(rel) = memchr(b'<', &b[i..]) else {
            if let Some(o) = out {
              o.push_str(&s[copy_start..]);
            }
            return None;
          };
          let pos = i + rel;
          if !VISIT_TAGS && self.raw_tag.is_none() && self.scope.ns.is_root() && pos + 2 < b.len() {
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
          let was_raw = self.raw_tag.is_some();
          let n = self.scan_lt::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(s, pos, out.as_deref_mut())?;
          if VISIT_TAGS && !was_raw && matches!(self.mode, ScanMode::Tag(..)) {
            let is_open = b.get(pos + 1) != Some(&b'/');
            let name_start = pos + 1 + usize::from(!is_open);
            let attr_start = name_start + html_tag_name_len(&s[name_start..]);
            active_tag = Some(ActiveTag { is_open, pos, name_start, attr_start });
          }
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
              let (was_foreign, was_foreign_raw) = if VISIT_TAGS { (self.in_foreign(), self.scope.suppresses_foreign_raw()) } else { (false, false) };
              self.finish_tag::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(p, sc);
              if VISIT_TAGS
                && let Some(active) = active_tag.take()
                && let Some(hit) = on_tag(self, was_foreign, was_foreign_raw, active, pos, sc)
              {
                return Some(hit);
              }
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Lt(pos) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..pos]);
              }
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              if ESCAPE_TMPL {
                let n = self.scan_lt::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(s, pos, out.as_deref_mut())?;
                (i, copy_start) = (n, n);
              } else {
                (i, copy_start) = (pos + 1, pos + 1);
              }
            }
            TagScanStop::Quote(pos, c) => {
              if VISIT_TAGS
                && let Some(active) = active_tag
                && !active.is_open
                && memchr(c, &b[pos + 1..]).is_none()
                && let Some(rel) = memchr(b'>', &b[pos + 1..])
              {
                let gt = pos + 1 + rel;
                let (was_foreign, was_foreign_raw) = (self.in_foreign(), self.scope.suppresses_foreign_raw());
                self.finish_tag::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(p, false);
                active_tag = None;
                if let Some(hit) = on_tag(self, was_foreign, was_foreign_raw, active, gt, false) {
                  return Some(hit);
                }
                (i, copy_start) = (gt + 1, gt + 1);
                continue;
              }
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
              return None;
            }
          }
        }
        mode => {
          let delim = if let ScanMode::Tag(_, q, _) = mode { q } else { b'>' };
          let n = self.step_delim::<ESCAPE_TMPL, NOSCRIPT_IS_RAW>(s, i, delim, out.as_deref_mut())?;
          (i, copy_start) = (n, n);
        }
      }
    }
    if copy_start < b.len()
      && let Some(o) = out
    {
      o.push_str(&s[copy_start..]);
    }
    None
  }
}

#[derive(Default)]
pub(crate) struct TemplateScanState(Html5Scanner);
impl std::ops::Deref for TemplateScanState {
  type Target = Html5Scanner;
  #[inline(always)]
  fn deref(&self) -> &Html5Scanner {
    &self.0
  }
}
impl TemplateScanState {
  #[inline(always)]
  pub(crate) fn emit_direct(&mut self, out: &mut String, scratch: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    if self.0.buf_len != 0 {
      self.0.flush_non_empty(Some(out));
    }
    let track_raw_elem = elem.filter(|&(_, flags, _)| flags.has(TagFlag::RawtextOrRcdata) && !flags.has(TagFlag::Plaintext));
    if let Some((_, _, false)) = track_raw_elem {
      self.0.raw_elem_depth = self.0.raw_elem_depth.saturating_sub(1);
    }
    let direct = match elem {
      Some((tag, flags, is_open)) => self.try_direct_element(tag, flags, is_open),
      None if plain_text => self.0.mode == ScanMode::Data && self.0.script_esc == 0,
      None => self.0.mode == ScanMode::Data && self.0.raw_tag.is_none() && self.0.scope.ns.is_root(),
    };
    if direct {
      return write_fn(out, 0);
    }
    scratch.clear();
    if !write_fn(scratch, out.len()) {
      return false;
    }
    let inc_raw = matches!(track_raw_elem, Some((_, _, true))) && (self.0.raw_elem_depth > 0 || !self.0.in_foreign());
    self.push_raw(scratch, out);
    if inc_raw {
      self.0.raw_elem_depth += 1;
    }
    true
  }
  #[inline(always)]
  fn try_direct_element(&mut self, tag: &str, flags: TagFlags, is_open: bool) -> bool {
    if self.0.mode != ScanMode::Data || self.0.raw_tag.is_some() {
      return false;
    }
    if self.0.scope.ns.is_root() {
      if !flags.has(TagFlag::SpecialTmpl) {
        return true;
      }
      if self.0.noscript_depth == 0 && flags.has(TagFlag::Template) {
        return if is_open {
          self.0.scope.tmpl_ns.push(0);
          true
        } else {
          self.0.scope.tmpl_ns.pop().is_some()
        };
      }
      return is_open && tag.eq_ignore_ascii_case("svg") && {
        self.0.scope.ns.push(0);
        true
      };
    }
    if !is_open && self.0.scope.in_foreign() && tag.eq_ignore_ascii_case("svg") {
      self.0.scope.ns.pop(0);
      self.0.scope.prune_foreign();
      return true;
    }
    !flags.has(TagFlag::SpecialTmpl) && self.0.scope.ns.classify_tag(is_open, tag.as_bytes(), true) == TagMatch::None
  }
  fn push_raw(&mut self, s: &str, out: &mut String) {
    let _ = self.0.scan_str::<true, false, false, ()>(s, Some(out), |_, _, _, _, _, _| None);
  }
  #[inline(always)]
  pub(crate) fn push<'a>(&mut self, chunk: Option<(Cow<'a, str>, crate::html::TemplateChunkFlags)>, out: &mut String) {
    let Some((s, flags)) = chunk else {
      self.0.finish_template(out);
      return;
    };
    if flags.is_clean() && self.0.is_root_data() {
      match s {
        Cow::Owned(owned) if out.is_empty() => *out = owned,
        other => out.push_str(&other),
      }
      return;
    }
    self.push_raw(&s, out);
  }
}
