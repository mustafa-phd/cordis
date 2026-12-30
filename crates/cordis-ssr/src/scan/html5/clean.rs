use super::super::{is_ascii_ws, is_tag_name_byte, step_tag_attr_state};
use crate::{html::TemplateChunkFlags, sanitize::TagFlags};
use memchr::memchr;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CleanHtmlScanState {
  tag_state: u8,
  quote: u8,
}
impl CleanHtmlScanState {
  #[inline(always)]
  pub const fn is_root_data(self) -> bool {
    self.tag_state == 0 && self.quote == 0
  }
  #[inline(always)]
  pub const fn in_unquoted_tag(self) -> bool {
    self.tag_state != 0 && self.quote == 0
  }
  #[inline(always)]
  pub const fn in_quoted_attr(self) -> bool {
    self.tag_state != 0 && self.quote != 0
  }
}

#[derive(Debug, Clone, Copy)]
pub struct CleanHtmlValidator {
  state: CleanHtmlScanState,
  clean: bool,
}
impl Default for CleanHtmlValidator {
  #[inline(always)]
  fn default() -> Self {
    Self { state: CleanHtmlScanState::default(), clean: true }
  }
}
impl CleanHtmlValidator {
  #[inline]
  pub fn feed_chunk(&mut self, s: &str) {
    if self.clean && !scan_clean_html_chunk(s, &mut self.state) {
      self.clean = false;
    }
  }
  #[inline(always)]
  pub fn mark_dirty(&mut self) {
    self.clean = false;
  }
  #[inline(always)]
  pub const fn is_clean(&self) -> bool {
    self.clean
  }
  #[inline(always)]
  pub const fn in_unquoted_tag(&self) -> bool {
    self.state.in_unquoted_tag()
  }
  #[inline(always)]
  pub const fn in_quoted_attr(&self) -> bool {
    self.state.in_quoted_attr()
  }
  #[inline(always)]
  pub const fn is_root_data(&self) -> bool {
    self.state.is_root_data()
  }
  #[inline(always)]
  pub const fn snapshot(&self) -> CleanHtmlScanState {
    self.state
  }
  #[inline(always)]
  pub fn restore(&mut self, state: CleanHtmlScanState) {
    self.state = state;
  }
  #[inline(always)]
  pub const fn finish(self) -> TemplateChunkFlags {
    if self.clean && self.state.is_root_data() { TemplateChunkFlags::CLEAN } else { TemplateChunkFlags::EMPTY }
  }
}

pub fn scan_clean_html_chunk(s: &str, state: &mut CleanHtmlScanState) -> bool {
  let b = s.as_bytes();
  let mut i = 0usize;
  'outer: while i < b.len() {
    if state.tag_state == 0 {
      let Some(rel) = memchr(b'<', &b[i..]) else { return true };
      i += rel + 1;
      if i >= b.len() {
        return false;
      }
      match b[i] {
        b'!' => {
          if b[i..].len() >= 14 && b[i..i + 14].eq_ignore_ascii_case(b"!doctype html>") {
            i += 14;
            continue;
          }
          return false;
        }
        b'?' => return false,
        b'/' => {
          i += 1;
          let start = i;
          while i < b.len() && is_tag_name_byte(b[i]) {
            i += 1;
          }
          if i == start || b[start..i].eq_ignore_ascii_case(b"template") {
            return false;
          }
          state.tag_state = 8;
          state.quote = 0;
        }
        c if c.is_ascii_alphabetic() => {
          let start = i;
          i += 1;
          while i < b.len() && is_tag_name_byte(b[i]) {
            i += 1;
          }
          if TagFlags::classify(&s[start..i]).has(TagFlags::SPECIAL_TMPL) {
            return false;
          }
          state.tag_state = 1;
          state.quote = 0;
        }
        _ => {}
      }
    } else if state.tag_state == 8 {
      while i < b.len() {
        let c = b[i];
        i += 1;
        if c == b'>' {
          state.tag_state = 0;
          continue 'outer;
        }
        if !is_ascii_ws(c) {
          return false;
        }
      }
    } else if state.quote != 0 {
      let Some(rel) = memchr(state.quote, &b[i..]) else { return true };
      i += rel + 1;
      state.quote = 0;
      state.tag_state = 2;
    } else {
      let mut st = state.tag_state - 1;
      while i < b.len() {
        let c = b[i];
        i += 1;
        match c {
          b'>' => {
            state.tag_state = 0;
            continue 'outer;
          }
          b'<' => return false,
          b'"' | b'\'' => {
            if st != 4 {
              return false;
            }
            state.quote = c;
            state.tag_state = 2;
            continue 'outer;
          }
          _ if st == 0 => {
            if is_ascii_ws(c) {
              st = 1;
            } else if c == b'/' {
              st = 6;
            } else {
              return false;
            }
          }
          b'/' if !matches!(st, 4 | 5) => st = 6,
          _ => st = step_tag_attr_state(st, c),
        }
      }
      state.tag_state = st + 1;
    }
  }
  true
}
