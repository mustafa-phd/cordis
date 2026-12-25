use crate::{
  sanitize::is_boundary_byte,
  scan::{CdataState, CommentState, ScriptEsc, advance_tag_state_no_eq, find_byte_fast, find_byte2_fast, find_byte3_fast, is_self_closing_before_gt, step_tag_attr_state},
};
use std::{borrow::Cow, prelude::v1::*};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum NsFrame {
  #[default]
  Svg,
  Math,
  MathMglyph,
  MathMalignmark,
  SvgForeignObject,
  SvgDesc,
  SvgTitle,
  MathAnnotationXml,
  MathMi,
  MathMo,
  MathMn,
  MathMs,
  MathMtext,
}

impl NsFrame {
  const fn is_foreign(self) -> bool {
    matches!(self, Self::Svg | Self::Math | Self::MathMglyph | Self::MathMalignmark)
  }
  const fn is_math_text_ip(self) -> bool {
    matches!(self, Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  const fn is_math_ns(self) -> bool {
    matches!(self, Self::Math | Self::MathMglyph | Self::MathMalignmark | Self::MathAnnotationXml | Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  const fn tag_bytes(self) -> &'static [u8] {
    match self {
      Self::Svg => b"svg",
      Self::Math => b"math",
      Self::MathMglyph => b"mglyph",
      Self::MathMalignmark => b"malignmark",
      Self::SvgForeignObject => b"foreignobject",
      Self::SvgDesc => b"desc",
      Self::SvgTitle => b"title",
      Self::MathAnnotationXml => b"annotation-xml",
      Self::MathMi => b"mi",
      Self::MathMo => b"mo",
      Self::MathMn => b"mn",
      Self::MathMs => b"ms",
      Self::MathMtext => b"mtext",
    }
  }
}

const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
const SVG_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::SvgForeignObject, NsFrame::SvgDesc, NsFrame::SvgTitle];
const MATH_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::MathMi, NsFrame::MathMo, NsFrame::MathMn, NsFrame::MathMs, NsFrame::MathMtext];
const SCAN_BUF_CAP: usize = 16;
const SCAN_LOOKAHEAD: usize = SCAN_BUF_CAP + 1;
const NS_STACK_CAP: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagPending {
  None,
  OpenTemplate,
  OpenNs(NsFrame),
  CloseNs(NsFrame),
  BreakoutForeign,
  ForeignFont,
  MathAnnotationXml,
  OpenRaw(&'static str),
  CloseRaw,
}

impl TagPending {
  const fn tracks_attrs(self) -> bool {
    matches!(self, Self::ForeignFont | Self::MathAnnotationXml)
  }
}

#[derive(Clone, Copy)]
struct FixedLower<const N: usize> {
  buf: [u8; N],
  len: u8,
  overflow: bool,
}
impl<const N: usize> Default for FixedLower<N> {
  fn default() -> Self {
    Self { buf: [0; N], len: 0, overflow: false }
  }
}
impl<const N: usize> FixedLower<N> {
  fn reset(&mut self) {
    (self.len, self.overflow) = (0, false);
  }
  fn push(&mut self, c: u8) {
    if (self.len as usize) < N {
      self.buf[self.len as usize] = c.to_ascii_lowercase();
      self.len += 1;
    } else {
      self.overflow = true;
    }
  }
  fn valid(&self) -> Option<&[u8]> {
    (!self.overflow).then_some(&self.buf[..self.len as usize])
  }
}

#[derive(Default, Clone, Copy)]
struct TagAttrTrack {
  name: FixedLower<10>,
  val: FixedLower<24>,
  capture_val: bool,
  encoding_seen: bool,
  matched: bool,
}

impl TagAttrTrack {
  fn reset(&mut self) {
    *self = Self::default();
  }
  fn finish_name(&mut self, pending: TagPending) {
    if self.name.len == 0 && !self.name.overflow {
      return;
    }
    if let Some(name) = self.name.valid() {
      match pending {
        TagPending::ForeignFont if matches!(name, b"color" | b"face" | b"size") => self.matched = true,
        TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => {
          (self.encoding_seen, self.capture_val) = (true, true);
          self.val.reset();
        }
        _ => {}
      }
    }
    self.name.reset();
  }
  fn push_val_slice(&mut self, seg: &[u8]) {
    if self.capture_val {
      for &c in seg {
        self.val.push(c);
      }
    }
  }
  fn finish_val(&mut self) {
    if self.capture_val {
      if self.val.valid().is_some_and(|v| matches!(v, b"text/html" | b"application/xhtml+xml")) {
        self.matched = true;
      }
      self.capture_val = false;
      self.val.reset();
    }
  }
  fn step_unquoted(&mut self, prev_st: u8, next_st: u8, c: u8, pending: TagPending) {
    if prev_st == 2 && next_st != 2 {
      self.finish_name(pending);
    }
    if prev_st == 5 && next_st != 5 {
      self.finish_val();
    }
    if prev_st == 3 && next_st != 4 {
      self.capture_val = false;
    }
    match next_st {
      2 => self.name.push(c),
      5 if self.capture_val => self.val.push(c),
      _ => {}
    }
  }
  fn finish(&mut self, pending: TagPending) -> bool {
    self.finish_name(pending);
    self.finish_val();
    self.matched
  }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
  #[default]
  Data,
  Tag(u8, u8, TagPending),
  Comment(CommentState),
  BogusDecl,
  Cdata(CdataState),
}

#[derive(Clone, Copy)]
enum TokKind {
  CloseTemplate,
  Tag(TagPending),
  ScriptEsc(ScriptEsc),
  Comment,
  Cdata,
  BogusDecl,
  GenericTag,
}

#[derive(Clone, Copy)]
enum Classify {
  None,
  Partial,
  Match(TokKind, usize),
}

enum TagStop {
  Gt(usize, bool),
  Quote(usize, u8),
  Lt(usize),
  Eof,
}

fn scan_tag_unquoted_fast(b: &[u8], mut i: usize, st: &mut u8) -> TagStop {
  while i < b.len() {
    if *st == 4 {
      while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
      }
      if i >= b.len() {
        return TagStop::Eof;
      }
      match b[i] {
        b'>' => return TagStop::Gt(i, false),
        b'<' => return TagStop::Lt(i),
        c @ (b'"' | b'\'') => {
          if let Some(q_rel) = find_byte2_fast(b'<', c, &b[i + 1..])
            && b[i + 1 + q_rel] == c
          {
            *st = 1;
            i += q_rel + 2;
            continue;
          }
          return TagStop::Quote(i, c);
        }
        _ => {
          *st = 5;
          i += 1;
        }
      }
      continue;
    }
    let Some(rel) = find_byte3_fast(b'>', b'<', b'=', &b[i..]) else {
      *st = advance_tag_state_no_eq(*st, &b[i..]);
      return TagStop::Eof;
    };
    let pos = i + rel;
    match b[pos] {
      b'>' => return TagStop::Gt(pos, is_self_closing_before_gt(*st, &b[i..pos])),
      b'<' => {
        *st = advance_tag_state_no_eq(*st, &b[i..pos]);
        return TagStop::Lt(pos);
      }
      _ => {
        *st = step_tag_attr_state(advance_tag_state_no_eq(*st, &b[i..pos]), b'=');
        i = pos + 1;
      }
    }
  }
  TagStop::Eof
}

fn scan_tag_unquoted(b: &[u8], mut i: usize, st: &mut u8, track: Option<(TagPending, &mut TagAttrTrack)>) -> TagStop {
  let Some((pending, t)) = track else {
    return scan_tag_unquoted_fast(b, i, st);
  };
  while i < b.len() {
    let prev = *st;
    let next = match b[i] {
      b'>' => return TagStop::Gt(i, prev == 6),
      b'<' => return TagStop::Lt(i),
      c @ (b'"' | b'\'') if prev == 4 => return TagStop::Quote(i, c),
      b'/' if prev <= 3 => 6,
      c => step_tag_attr_state(prev, c),
    };
    *st = next;
    t.step_unquoted(prev, next, b[i], pending);
    i += 1;
  }
  TagStop::Eof
}

fn match_tag_prefix(cand: &[u8], pre: &[u8], tag: &[u8]) -> Option<bool> {
  let total = pre.len() + tag.len();
  let n = cand.len().min(total);
  let p = n.min(pre.len());
  if cand[..p] != pre[..p] || !cand[p..n].eq_ignore_ascii_case(&tag[..n - p]) {
    return None;
  }
  if cand.len() <= total { Some(false) } else { is_boundary_byte(cand[total]).then_some(true) }
}

fn match_exact(cand: &[u8], target: &[u8]) -> Option<bool> {
  let n = cand.len().min(target.len());
  (cand[..n] == target[..n]).then_some(cand.len() >= target.len())
}

fn advance(s: &str, i: usize, delim: u8, out: &mut String) -> Option<(usize, bool)> {
  let b = s.as_bytes();
  let Some(rel) = find_byte2_fast(b'<', delim, &b[i..]) else {
    out.push_str(&s[i..]);
    return None;
  };
  let pos = i + rel;
  out.push_str(&s[i..pos]);
  Some((pos, b[pos] == delim))
}

#[inline(always)]
const fn is_special_open_prefix(b1: u8, b2: u8) -> bool {
  matches!((b1 | 0x20, b2 | 0x20), (b't', b'e' | b'i') | (b's', b'v' | b't' | b'c') | (b'm', b'a') | (b'x', b'm') | (b'i', b'f') | (b'n', b'o') | (b'p', b'l'))
}

pub(crate) struct TemplateScanState {
  depth: usize,
  ns_stack: [NsFrame; NS_STACK_CAP],
  ns_len: u8,
  ns_overflow: usize,
  raw_tag: Option<&'static str>,
  script_esc: ScriptEsc,
  mode: ScanMode,
  attr_track: TagAttrTrack,
  buf: [u8; SCAN_BUF_CAP],
  buf_len: u8,
}

impl Default for TemplateScanState {
  fn default() -> Self {
    Self {
      depth: 0,
      ns_stack: [NsFrame::Svg; NS_STACK_CAP],
      ns_len: 0,
      ns_overflow: 0,
      raw_tag: None,
      script_esc: ScriptEsc::NONE,
      mode: ScanMode::Data,
      attr_track: TagAttrTrack::default(),
      buf: [0; SCAN_BUF_CAP],
      buf_len: 0,
    }
  }
}

impl TemplateScanState {
  fn top_ns(&self) -> Option<NsFrame> {
    self.ns_len.checked_sub(1).map(|i| self.ns_stack[i as usize])
  }
  pub(crate) fn in_foreign(&self) -> bool {
    self.ns_overflow > 0 || self.top_ns().is_some_and(NsFrame::is_foreign)
  }
  pub(crate) fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  pub(crate) fn is_root_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && self.ns_len == 0 && self.ns_overflow == 0
  }
  pub(crate) fn can_emit_plain_text(&self) -> bool {
    self.mode == ScanMode::Data && !self.script_esc.is_active()
  }
  fn push_ns(&mut self, frame: NsFrame) {
    let len = self.ns_len as usize;
    if self.ns_overflow == 0 && len < NS_STACK_CAP {
      self.ns_stack[len] = frame;
      self.ns_len += 1;
    } else if frame.is_foreign() {
      self.ns_overflow = self.ns_overflow.saturating_add(1);
    }
  }
  fn pop_ns(&mut self, frame: NsFrame) {
    if self.ns_overflow > 0 {
      if frame.is_foreign() {
        self.ns_overflow -= 1;
      }
      return;
    }
    if self.top_ns() == Some(frame) {
      self.ns_len -= 1;
      return;
    }
    if frame.is_math_ns() && self.in_foreign() {
      let mut idx = self.ns_len as usize;
      while idx > 0 {
        idx -= 1;
        let cur = self.ns_stack[idx];
        if cur == frame {
          self.ns_len = idx as u8;
          return;
        }
        if !cur.is_math_ns() {
          break;
        }
      }
    }
  }
  fn pop_foreign(&mut self) {
    self.ns_overflow = 0;
    while self.top_ns().is_some_and(NsFrame::is_foreign) {
      self.ns_len -= 1;
    }
  }
  fn step_script_esc(&mut self, bytes: &[u8]) {
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
      self.script_esc.step(bytes);
    }
  }
  pub(crate) fn flush(&mut self, out: &mut String) {
    let n = self.buf_len as usize;
    if n == 0 {
      return;
    }
    let buf = self.buf;
    let slice = &buf[..n];
    self.buf_len = 0;
    self.step_script_esc(slice);
    let text = std::str::from_utf8(slice).map_or_else(|_| String::from_utf8_lossy(slice), Cow::Borrowed);
    if let Some(rest) = text.strip_prefix('<') {
      out.extend(["&lt;", rest]);
    } else {
      out.push_str(&text);
    }
  }
  pub(crate) fn finish(&mut self, out: &mut String) {
    self.flush(out);
    match self.mode {
      ScanMode::Data => {}
      ScanMode::Tag(st, q, p) => {
        if q != 0 {
          out.push(q as char);
        }
        out.push('>');
        self.finish_tag(p, st == 6 && q == 0);
      }
      ScanMode::Comment(c) => out.push_str(c.close_suffix()),
      ScanMode::BogusDecl => out.push('>'),
      ScanMode::Cdata(cd) => out.push_str(cd.close_suffix()),
    }
    self.mode = ScanMode::Data;
    if let Some(rt) = self.raw_tag.take() {
      if rt == "script" {
        out.push_str(if self.script_esc.is_double() { "</script></script>" } else { "</script>" });
        self.script_esc = ScriptEsc::NONE;
      } else if rt != "plaintext" {
        out.extend(["</", rt, ">"]);
      }
    }
    while self.depth > 0 {
      out.push_str("</template>");
      self.depth -= 1;
    }
  }
  fn classify(&self, cand: &[u8]) -> Classify {
    let mut partial = false;
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: TokKind| {
      let (res, len) = if exact { (match_exact(cand, pre), pre.len()) } else { (match_tag_prefix(cand, pre, name), pre.len() + name.len()) };
      match res {
        Some(true) => Some(Classify::Match(kind, len)),
        Some(false) => {
          partial = true;
          None
        }
        None => None,
      }
    };
    if let Some(m) = check(b"</", b"template", false, TokKind::CloseTemplate) {
      return m;
    }
    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }
    if let Some(rt) = self.raw_tag {
      let m = match rt {
        "script" if !self.script_esc.is_active() => check(b"<!--", b"", true, TokKind::Comment).or_else(|| check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw))),
        "script" if !self.script_esc.is_double() => check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, TokKind::ScriptEsc(ScriptEsc::DOUBLE))),
        "script" => check(b"</", b"script", false, TokKind::ScriptEsc(ScriptEsc::ESCAPED)),
        "plaintext" => None,
        _ => check(b"</", rt.as_bytes(), false, TokKind::Tag(TagPending::CloseRaw)),
      };
      return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
    }
    let foreign = self.in_foreign();
    let top = self.top_ns();
    if let Some(m) = check(b"<!--", b"", true, TokKind::Comment)
      .or_else(|| foreign.then(|| check(b"<![CDATA[", b"", true, TokKind::Cdata)).flatten())
      .or_else(|| (!foreign).then(|| check(b"<", b"template", false, TokKind::Tag(TagPending::OpenTemplate))).flatten())
      .or_else(|| (!foreign || top == Some(NsFrame::Svg)).then(|| check(b"<", b"svg", false, TokKind::Tag(TagPending::OpenNs(NsFrame::Svg)))).flatten())
      .or_else(|| (!foreign || top == Some(NsFrame::Math)).then(|| check(b"<", b"math", false, TokKind::Tag(TagPending::OpenNs(NsFrame::Math)))).flatten())
    {
      return m;
    }
    if foreign {
      if let Some(m) = check(b"</", b"svg", false, TokKind::Tag(TagPending::CloseNs(NsFrame::Svg)))
        .or_else(|| check(b"</", b"math", false, TokKind::Tag(TagPending::CloseNs(NsFrame::Math))))
        .or_else(|| check(b"</", b"br", false, TokKind::Tag(TagPending::BreakoutForeign)))
        .or_else(|| check(b"</", b"p", false, TokKind::Tag(TagPending::BreakoutForeign)))
        .or_else(|| check(b"<", b"font", false, TokKind::Tag(TagPending::ForeignFont)))
      {
        return m;
      }
      if self.ns_overflow == 0 {
        if let Some(t @ (NsFrame::MathMglyph | NsFrame::MathMalignmark)) = top
          && let Some(m) = check(b"</", t.tag_bytes(), false, TokKind::Tag(TagPending::CloseNs(t)))
            .or_else(|| MATH_INTEGRATION_POINTS.iter().find_map(|&f| check(b"</", f.tag_bytes(), false, TokKind::Tag(TagPending::CloseNs(f)))))
        {
          return m;
        }
        if top == Some(NsFrame::Math)
          && let Some(m) = check(b"<", b"annotation-xml", false, TokKind::Tag(TagPending::MathAnnotationXml))
        {
          return m;
        }
        let ips = match top {
          Some(NsFrame::Svg) => SVG_INTEGRATION_POINTS,
          Some(NsFrame::Math) => MATH_INTEGRATION_POINTS,
          _ => &[],
        };
        if let Some(m) = ips.iter().find_map(|&f| check(b"<", f.tag_bytes(), false, TokKind::Tag(TagPending::OpenNs(f)))) {
          return m;
        }
      }
      if let Some(&b1) = cand.get(1) {
        let low = b1.to_ascii_lowercase();
        if let Some(m) = FOREIGN_BREAKOUT_TAGS.iter().filter(|t| t[0] == low).find_map(|&tag| check(b"<", tag, false, TokKind::Tag(TagPending::BreakoutForeign))) {
          return m;
        }
      }
    } else {
      if let Some(top) = top
        && !top.is_foreign()
      {
        if let Some(m) = check(b"</", top.tag_bytes(), false, TokKind::Tag(TagPending::CloseNs(top))) {
          return m;
        }
        if top.is_math_text_ip()
          && let Some(m) = check(b"<", b"mglyph", false, TokKind::Tag(TagPending::OpenNs(NsFrame::MathMglyph)))
            .or_else(|| check(b"<", b"malignmark", false, TokKind::Tag(TagPending::OpenNs(NsFrame::MathMalignmark))))
        {
          return m;
        }
      }
      if let Some(&b1) = cand.get(1) {
        let raw_cands: &[&'static str] = match b1.to_ascii_lowercase() {
          b't' => &["textarea", "title"],
          b's' => &["style", "script"],
          b'x' => &["xmp"],
          b'i' => &["iframe"],
          b'n' => &["noembed", "noframes", "noscript"],
          b'p' => &["plaintext"],
          _ => &[],
        };
        if let Some(m) = raw_cands.iter().find_map(|&rt| check(b"<", rt.as_bytes(), false, TokKind::Tag(TagPending::OpenRaw(rt)))) {
          return m;
        }
      }
    }
    if partial {
      return Classify::Partial;
    }
    match cand.get(1) {
      Some(b'!' | b'?') => Classify::Match(TokKind::BogusDecl, 2),
      Some(b) if b.is_ascii_alphabetic() => Classify::Match(TokKind::GenericTag, 2),
      _ => Classify::None,
    }
  }
  fn apply_match(&mut self, kind: TokKind, tok: &str, out: &mut String) {
    match kind {
      TokKind::CloseTemplate if self.is_html_data() && self.depth > 0 => {
        self.depth -= 1;
        out.push_str(tok);
        self.mode = ScanMode::Tag(1, 0, TagPending::None);
      }
      TokKind::CloseTemplate | TokKind::Tag(TagPending::OpenRaw("plaintext")) => out.extend(["&lt;", &tok[1..]]),
      _ => {
        out.push_str(tok);
        match kind {
          TokKind::Tag(p) => {
            if p.tracks_attrs() {
              self.attr_track.reset();
            }
            self.mode = ScanMode::Tag(1, 0, p);
          }
          TokKind::ScriptEsc(v) => self.script_esc = v,
          TokKind::Comment if self.raw_tag == Some("script") => self.script_esc = ScriptEsc::COMMENT_START,
          TokKind::Comment => self.mode = ScanMode::Comment(CommentState::default()),
          TokKind::Cdata => self.mode = ScanMode::Cdata(CdataState(0)),
          TokKind::BogusDecl => self.mode = ScanMode::BogusDecl,
          TokKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
          TokKind::CloseTemplate => {}
        }
      }
    }
  }
  fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => self.depth += 1,
      TagPending::OpenNs(frame) if !self_closing => self.push_ns(frame),
      TagPending::CloseNs(frame) => self.pop_ns(frame),
      TagPending::BreakoutForeign => self.pop_foreign(),
      TagPending::ForeignFont if self.attr_track.finish(pending) => self.pop_foreign(),
      TagPending::MathAnnotationXml if self.attr_track.finish(pending) && !self_closing => self.push_ns(NsFrame::MathAnnotationXml),
      TagPending::OpenRaw(rt) => (self.raw_tag, self.script_esc) = (Some(rt), ScriptEsc::NONE),
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, ScriptEsc::NONE),
      TagPending::None | TagPending::OpenNs(_) | TagPending::ForeignFont | TagPending::MathAnnotationXml => {}
    }
  }
  fn scan_lt(&mut self, s: &str, pos: usize, out: &mut String) -> Option<usize> {
    let cand = &s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)];
    match self.classify(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        None
      }
      Classify::Match(kind, len) => {
        self.apply_match(kind, &s[pos..pos + len], out);
        Some(pos + len)
      }
      Classify::None => {
        out.push('<');
        self.step_script_esc(b"<");
        Some(pos + 1)
      }
    }
  }
  fn step_delim(&mut self, s: &str, i: usize, delim: u8, out: &mut String) -> Option<usize> {
    let b = s.as_bytes();
    let res = advance(s, i, delim, out);
    let seg = &b[i..res.map_or(b.len(), |(pos, _)| pos)];
    match &mut self.mode {
      ScanMode::Data => self.script_esc.step(seg),
      ScanMode::Comment(c) => c.step(seg),
      ScanMode::Cdata(cd) => cd.step(seg),
      ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val_slice(seg),
      ScanMode::Tag(..) | ScanMode::BogusDecl => {}
    }
    let (pos, hit) = res?;
    if hit {
      out.push(delim as char);
      match self.mode {
        ScanMode::Data => self.script_esc.on_gt(),
        ScanMode::Tag(_, _, p) => {
          if p.tracks_attrs() {
            self.attr_track.finish_val();
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ScanMode::Comment(mut c) => self.mode = if c.on_gt() { ScanMode::Data } else { ScanMode::Comment(c) },
        ScanMode::BogusDecl => self.mode = ScanMode::Data,
        ScanMode::Cdata(mut cd) => self.mode = if cd.on_gt() { ScanMode::Data } else { ScanMode::Cdata(cd) },
      }
      Some(pos + 1)
    } else {
      match &mut self.mode {
        ScanMode::Comment(c) => c.reset_body(),
        ScanMode::Cdata(cd) => cd.0 = 0,
        ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val_slice(b"<"),
        _ => {}
      }
      self.scan_lt(s, pos, out)
    }
  }
  pub(crate) fn push_raw(&mut self, s: &str, out: &mut String) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    out.reserve(b.len());
    let mut i = 0usize;
    if self.buf_len > 0 {
      let old = self.buf_len as usize;
      let take = (SCAN_LOOKAHEAD - old).min(b.len());
      let mut tmp = [0u8; SCAN_LOOKAHEAD];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      match self.classify(&tmp[..old + take]) {
        Classify::Partial => {
          self.buf[..old + take].copy_from_slice(&tmp[..old + take]);
          self.buf_len = (old + take) as u8;
          return;
        }
        Classify::Match(kind, len) => {
          self.buf_len = 0;
          self.apply_match(kind, &String::from_utf8_lossy(&tmp[..len.max(old)]), out);
          i = len.saturating_sub(old);
        }
        Classify::None => {
          out.push_str(&String::from_utf8_lossy(&self.buf[..old]));
          self.buf_len = 0;
          self.step_script_esc(&tmp[..old]);
        }
      }
    }
    let mut copy_start = i;
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || !self.script_esc.is_active() => {
          let Some(rel) = find_byte_fast(b'<', &b[i..]) else {
            out.push_str(&s[copy_start..]);
            return;
          };
          let pos = i + rel;
          if self.raw_tag.is_none() && self.ns_len == 0 && self.ns_overflow == 0 && pos + 2 < b.len() {
            let b1 = b[pos + 1];
            let b2 = b[pos + 2];
            if b1 == b'/' && (b2 | 0x20) != b't' {
              i = pos + 2;
              continue;
            }
            if b1.is_ascii_alphabetic() && !is_special_open_prefix(b1, b2) {
              let mut st = 0u8;
              if let TagStop::Gt(gt, _) = scan_tag_unquoted_fast(b, pos + 2, &mut st) {
                i = gt + 1;
                continue;
              }
            }
          }
          if copy_start < pos {
            out.push_str(&s[copy_start..pos]);
          }
          let Some(n) = self.scan_lt(s, pos, out) else { return };
          i = n;
          copy_start = n;
        }
        ScanMode::Tag(mut st, 0, p) => {
          let stop = scan_tag_unquoted(b, i, &mut st, p.tracks_attrs().then_some((p, &mut self.attr_track)));
          match stop {
            TagStop::Gt(pos, self_closing) => {
              out.push_str(&s[i..=pos]);
              self.finish_tag(p, self_closing);
              i = pos + 1;
              copy_start = i;
            }
            TagStop::Lt(pos) => {
              out.push_str(&s[i..pos]);
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              let Some(n) = self.scan_lt(s, pos, out) else { return };
              i = n;
              copy_start = n;
            }
            TagStop::Quote(pos, c) => {
              out.push_str(&s[i..=pos]);
              self.mode = ScanMode::Tag(1, c, p);
              i = pos + 1;
              copy_start = i;
            }
            TagStop::Eof => {
              out.push_str(&s[i..]);
              self.mode = ScanMode::Tag(st, 0, p);
              return;
            }
          }
        }
        mode => {
          let delim = if let ScanMode::Tag(_, q, _) = mode { q } else { b'>' };
          let Some(n) = self.step_delim(s, i, delim, out) else { return };
          i = n;
          copy_start = n;
        }
      }
    }
    if copy_start < b.len() {
      out.push_str(&s[copy_start..]);
    }
  }
}
