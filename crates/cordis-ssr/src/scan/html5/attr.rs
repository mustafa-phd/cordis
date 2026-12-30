use super::super::{TagPending, TagScanStop, decode_entities, is_foreign_font_breakout_attr, is_html_annotation_encoding, step_tag_attr_state};

#[derive(Default, Clone, Copy)]
pub(super) struct TagAttrTrack {
  buf: [u8; 24],
  len: u8,
  pub(super) capture_val: bool,
  encoding_seen: bool,
  pub(super) matched: bool,
  ent_buf: [u8; 16],
  ent_len: u8,
}
impl TagAttrTrack {
  fn push_raw_byte(&mut self, c: u8, cap: usize) {
    if (self.len as usize) < cap {
      self.buf[self.len as usize] = c.to_ascii_lowercase();
      self.len += 1;
    } else {
      self.len = u8::MAX;
    }
  }
  fn push_raw_bytes(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.push_raw_byte(b, 24);
    }
  }
  fn push_name_byte(&mut self, c: u8) {
    self.push_raw_byte(c, 10);
  }
  pub(super) fn push_val_byte(&mut self, c: u8) {
    if self.ent_len == 0 {
      if c == b'&' {
        self.ent_buf[0] = b'&';
        self.ent_len = 1;
      } else {
        self.push_raw_byte(c, 24);
      }
      return;
    }
    if c == b'&' {
      self.flush_entity();
      self.ent_buf[0] = b'&';
      self.ent_len = 1;
      return;
    }
    let len = self.ent_len as usize;
    if len >= 2 && self.ent_buf[1] == b'#' && c == b'0' {
      let digits_start = 2 + usize::from(matches!(self.ent_buf.get(2), Some(b'x' | b'X')));
      if len > digits_start && self.ent_buf[digits_start..len].iter().all(|&b| b == b'0') {
        return;
      }
    }
    if len < self.ent_buf.len() {
      self.ent_buf[len] = c;
      self.ent_len += 1;
      if c == b';' || (!c.is_ascii_alphanumeric() && !(len == 1 && c == b'#')) {
        self.flush_entity();
      }
    } else {
      self.flush_entity();
      self.push_raw_byte(c, 24);
    }
  }
  fn flush_entity(&mut self) {
    let n = std::mem::take(&mut self.ent_len) as usize;
    if n == 0 {
      return;
    }
    let tmp = self.ent_buf;
    if let Ok(s) = std::str::from_utf8(&tmp[..n]) {
      for c in decode_entities(s).chars() {
        self.push_raw_byte(if c.is_ascii() { c as u8 } else { 0xFF }, 24);
      }
    } else {
      self.push_raw_bytes(&tmp[..n]);
    }
  }
  pub(super) fn finish(&mut self, pending: TagPending) {
    if self.capture_val {
      self.flush_entity();
    }
    let tok = (self.len != 0 && self.len != u8::MAX).then_some(&self.buf[..self.len as usize]);
    if self.capture_val {
      self.matched |= tok.is_some_and(is_html_annotation_encoding);
      self.capture_val = false;
    } else if let Some(name) = tok {
      match pending {
        TagPending::ForeignFont if is_foreign_font_breakout_attr(name) => self.matched = true,
        TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => (self.encoding_seen, self.capture_val) = (true, true),
        _ => {}
      }
    }
    self.len = 0;
  }
}

pub(super) fn scan_tag_unquoted_tracked(b: &[u8], i: usize, st: &mut u8, pending: TagPending, t: &mut TagAttrTrack) -> TagScanStop {
  for (p, &c) in b.iter().enumerate().skip(i) {
    let prev = *st;
    *st = match c {
      b'>' => return TagScanStop::Gt(p, prev == 6),
      b'"' | b'\'' if prev == 4 => return TagScanStop::Quote(p, c),
      b'/' if prev <= 3 || prev == 6 => 6,
      _ => step_tag_attr_state(prev, c),
    };
    if (prev == 2 && *st != 2) || (prev == 5 && *st != 5) {
      t.finish(pending);
    } else if prev == 3 && !matches!(*st, 3 | 4) {
      t.capture_val = false;
    }
    if *st == 2 {
      t.push_name_byte(c);
    } else if *st == 5 && t.capture_val {
      t.push_val_byte(c);
    }
    if c == b'<' {
      return TagScanStop::Lt(p);
    }
  }
  TagScanStop::Eof
}
