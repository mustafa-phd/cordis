use super::super::{is_ascii_ws, is_tag_name_byte, step_tag_attr_state};
use crate::{
  escape::{first_mask_offset, has_zero_byte},
  html::TemplateChunkFlags,
  sanitize::TagFlags,
};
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

const H80: u64 = 0x8080_8080_8080_8080;
const LOW7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
#[inline(always)]
const fn splat(b: u8) -> u64 {
  u64::from_ne_bytes([b; 8])
}
#[inline(always)]
fn scan_tag_name_end(b: &[u8], mut i: usize) -> usize {
  if i >= b.len() || !is_tag_name_byte(b[i]) {
    return i;
  }
  let (chunks, rem) = b[i..].as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let u = w & LOW7;
    let lo = u | 0x2020_2020_2020_2020;
    let is_alpha = (lo | H80).wrapping_sub(splat(b'a')) & !(lo.wrapping_add(splat(0x7F - b'z')));
    let is_digit = (u | H80).wrapping_sub(splat(b'0')) & !(u.wrapping_add(splat(0x7F - b'9')));
    let is_dash = has_zero_byte(w ^ splat(b'-'));
    let non_tag = (!w & (is_alpha | is_digit | is_dash) & H80) ^ H80;
    if non_tag != 0 {
      return i + first_mask_offset(non_tag);
    }
    i += 8;
  }
  for &c in rem {
    if !is_tag_name_byte(c) {
      return i;
    }
    i += 1;
  }
  i
}
#[inline(always)]
fn all_ascii_ws(b: &[u8]) -> bool {
  let (chunks, rem) = b.as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let ws = has_zero_byte(w ^ splat(b' ')) | has_zero_byte(w ^ splat(b'\t')) | has_zero_byte(w ^ splat(b'\n')) | has_zero_byte((w & 0xFEFE_FEFE_FEFE_FEFE) ^ splat(0x0C));
    if ws != H80 {
      return false;
    }
  }
  rem.iter().all(|&c| is_ascii_ws(c))
}
#[inline(always)]
fn scan_attr_name_stop(b: &[u8], mut i: usize) -> usize {
  let (chunks, _) = b[i..].as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = (w.wrapping_sub(splat(0x21)) & !w & H80)
      | has_zero_byte(w ^ splat(b'"'))
      | has_zero_byte(w ^ splat(b'\''))
      | has_zero_byte(w ^ splat(b'/'))
      | has_zero_byte((w & 0xFCFC_FCFC_FCFC_FCFC) ^ splat(0x3C));
    if m != 0 {
      return i + first_mask_offset(m);
    }
    i += 8;
  }
  i
}
#[inline(always)]
fn scan_unquoted_val_stop(b: &[u8], mut i: usize) -> usize {
  let (chunks, _) = b[i..].as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = (w.wrapping_sub(splat(0x21)) & !w & H80) | has_zero_byte(w ^ splat(b'"')) | has_zero_byte(w ^ splat(b'\'')) | has_zero_byte((w & 0xFDFD_FDFD_FDFD_FDFD) ^ splat(0x3C));
    if m != 0 {
      return i + first_mask_offset(m);
    }
    i += 8;
  }
  i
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
          i = scan_tag_name_end(b, i);
          if i == start || b[start..i].eq_ignore_ascii_case(b"template") {
            return false;
          }
          if b.get(i) == Some(&b'>') {
            i += 1;
            continue;
          }
          state.tag_state = 8;
          state.quote = 0;
        }
        c if c.is_ascii_alphabetic() => {
          let start = i;
          i = scan_tag_name_end(b, i + 1);
          if TagFlags::classify(&s[start..i]).has(TagFlags::SPECIAL_TMPL) {
            return false;
          }
          if b.get(i) == Some(&b'>') {
            i += 1;
            continue;
          }
          state.tag_state = 1;
          state.quote = 0;
        }
        _ => {}
      }
    } else if state.tag_state == 8 {
      if b[i] == b'>' {
        i += 1;
        state.tag_state = 0;
        continue 'outer;
      }
      match memchr(b'>', &b[i..]) {
        Some(rel) => {
          if !all_ascii_ws(&b[i..i + rel]) {
            return false;
          }
          i += rel + 1;
          state.tag_state = 0;
        }
        None => return all_ascii_ws(&b[i..]),
      }
    } else if state.quote != 0 {
      let Some(rel) = memchr(state.quote, &b[i..]) else { return true };
      i += rel + 1;
      state.quote = 0;
      state.tag_state = 2;
    } else {
      let mut st = state.tag_state - 1;
      while i < b.len() {
        if st == 2 {
          i = scan_attr_name_stop(b, i);
          if i >= b.len() {
            break;
          }
        } else if st == 5 {
          i = scan_unquoted_val_stop(b, i);
          if i >= b.len() {
            break;
          }
        }
        let c = b[i];
        i += 1;
        match c {
          b'>' => {
            state.tag_state = 0;
            continue 'outer;
          }
          b'<' => return false,
          b'=' if matches!(st, 2 | 3) => {
            if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
              i += 1;
              let Some(rel) = memchr(q, &b[i..]) else {
                state.quote = q;
                state.tag_state = 2;
                return true;
              };
              i += rel + 1;
              st = 1;
            } else {
              st = 4;
            }
          }
          b'"' | b'\'' => {
            if st != 4 {
              return false;
            }
            let Some(rel) = memchr(c, &b[i..]) else {
              state.quote = c;
              state.tag_state = 2;
              return true;
            };
            i += rel + 1;
            st = 1;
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
