use super::super::TagMatch;
use super::{Html5Scanner, ScanMode};
use crate::{html::TemplateChunkFlags, sanitize::TagFlags};
use std::{borrow::Cow, prelude::v1::*};

#[derive(Default)]
pub(crate) struct TemplateScanState(Html5Scanner);
impl TemplateScanState {
  #[inline]
  pub(crate) fn in_foreign(&self) -> bool {
    self.0.in_foreign()
  }
  #[inline]
  pub(crate) fn is_html_data(&self) -> bool {
    self.0.is_html_data()
  }
  #[inline]
  pub(crate) fn is_root_data(&self) -> bool {
    self.0.is_root_data()
  }
  #[inline]
  pub(crate) fn suppresses_nonce(&self) -> bool {
    self.0.suppresses_nonce()
  }
  #[inline]
  pub(crate) fn blocks_slot_markers(&self) -> bool {
    self.0.blocks_slot_markers()
  }
  #[inline]
  pub(crate) fn in_template(&self) -> bool {
    self.0.in_template()
  }
  #[inline(always)]
  pub(crate) fn emit_direct(&mut self, out: &mut String, scratch: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    if self.0.buf_len != 0 {
      self.0.flush_non_empty(Some(out));
    }
    let track_raw_elem = elem.filter(|&(_, flags, _)| flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT));
    if let Some((_, _, false)) = track_raw_elem {
      self.0.raw_elem_depth = self.0.raw_elem_depth.saturating_sub(1);
    }
    let direct = match elem {
      Some((tag, flags, is_open)) => self.try_direct_element(tag, flags, is_open),
      None if plain_text => self.0.mode == ScanMode::Data && self.0.script_esc == 0,
      None => self.0.mode == ScanMode::Data && self.0.raw_tag.is_none() && self.0.ns.is_root(),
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
    if self.0.ns.is_root() {
      if !flags.has(TagFlags::SPECIAL_TMPL) {
        return true;
      }
      if self.0.noscript_depth == 0 && flags.has(TagFlags::TEMPLATE) {
        return if is_open {
          self.0.tmpl_ns.push((0, 0));
          true
        } else {
          self.0.tmpl_ns.pop().is_some()
        };
      }
      return is_open && tag.eq_ignore_ascii_case("svg") && {
        self.0.ns.push(0);
        true
      };
    }
    if !is_open && self.0.ns.in_foreign() && tag.eq_ignore_ascii_case("svg") {
      self.0.ns.pop(0);
      self.0.prune_foreign();
      return true;
    }
    !flags.has(TagFlags::SPECIAL_TMPL) && self.0.ns.classify_tag(is_open, tag.as_bytes(), true) == TagMatch::None
  }
  pub(crate) fn finish(&mut self, out: &mut String) {
    self.0.finish_template(out);
  }
  pub(crate) fn push_raw(&mut self, s: &str, out: &mut String) {
    self.0.feed_str::<true>(s, Some(out));
  }
  #[inline(always)]
  pub(crate) fn push_typed_chunk(&mut self, s: Cow<'static, str>, flags: TemplateChunkFlags, out: &mut String) {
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
