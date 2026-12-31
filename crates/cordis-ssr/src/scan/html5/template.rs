use super::super::TagMatch;
use super::{Html5Scanner, ScanMode};
use crate::{html::TemplateChunkFlags, sanitize::TagFlags};
use std::{borrow::Cow, ops::Deref, prelude::v1::*};

#[derive(Default)]
pub(crate) struct TemplateScanState(Html5Scanner);
impl Deref for TemplateScanState {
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
    let track_raw_elem = elem.filter(|&(_, flags, _)| flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT));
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
      if !flags.has(TagFlags::SPECIAL_TMPL) {
        return true;
      }
      if self.0.noscript_depth == 0 && flags.has(TagFlags::TEMPLATE) {
        return if is_open {
          self.0.scope.tmpl_ns.push((0, 0));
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
    !flags.has(TagFlags::SPECIAL_TMPL) && self.0.scope.ns.classify_tag(is_open, tag.as_bytes(), true) == TagMatch::None
  }
  pub(crate) fn finish(&mut self, out: &mut String) {
    self.0.finish_template(out);
  }
  pub(crate) fn push_raw(&mut self, s: &str, out: &mut String) {
    let _ = self.0.scan_str::<true, false, false, ()>(s, Some(out), |_, _, _, _, _, _| None);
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
