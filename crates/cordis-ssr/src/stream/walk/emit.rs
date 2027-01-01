use super::{HeadShell, Seg, TmplSink, WalkBudget};
use crate::{
  escape::{write_attr, write_escaped_attr},
  html::{ClientDirective, Html, Island, ServerIsland},
  sanitize::{AttrKind, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  stream::{DeferFut, PendItem, PendKind, SuspFut, write_tpl_open},
};
use cordis_integrity::ascii::push_u64;
use std::{borrow::Cow, collections::VecDeque, prelude::v1::*};

pub(in crate::stream) fn shell_bytes(s: &HeadShell) -> usize {
  s.0.as_ref().map_or(0, String::len).saturating_add(s.1.map_or(0, |t| t.len() + 3))
}
pub(in crate::stream) fn deferred_entry_bytes(key: &str, payload: &Result<crate::html::DeferredPayload, crate::stream::DeferredErrPayload>) -> usize {
  key.len().saturating_add(match payload {
    Ok(crate::html::DeferredPayload::Json(j)) => j.len(),
    Ok(crate::html::DeferredPayload::Bytes(b)) => b.len(),
    Err(err) => err.message.len().saturating_add(err.digest.as_deref().map_or(0, str::len)),
  })
}
pub(in crate::stream) fn segs_bytes(segs: &[Seg]) -> usize {
  segs
    .iter()
    .map(|s| match s {
      Seg::Html(h) | Seg::CleanHtml(h) => h.len(),
      Seg::DeferredData(k, p) => deferred_entry_bytes(k, p),
      _ => 0,
    })
    .fold(0usize, usize::saturating_add)
}
pub(super) fn take_prefix_keeping_cap(out: &mut String) -> String {
  if out.capacity() >= 512 && out.len().saturating_mul(4) <= out.capacity() {
    let s = out.as_str().to_owned();
    out.clear();
    s
  } else {
    std::mem::take(out)
  }
}
pub(super) fn push_seg(segs: &mut Vec<Seg>, out: &mut String, seg: Seg, budget: &mut WalkBudget, clean: bool) {
  if !out.is_empty() {
    budget.set_base_bytes(budget.base_bytes.saturating_add(out.len()));
    let prefix = take_prefix_keeping_cap(out);
    segs.push(if clean { Seg::CleanHtml(prefix) } else { Seg::Html(prefix) });
  }
  segs.push(seg);
}
pub(in crate::stream) fn alloc_slot_id(nid: &mut u64, budget: &mut WalkBudget) -> Option<u64> {
  if !budget.check_suspense(*nid) {
    return None;
  }
  let id = *nid;
  let Some(next) = id.checked_add(1).filter(|_| usize::try_from(id).is_ok()) else {
    budget.fail_limit("suspense boundaries", usize::MAX);
    return None;
  };
  *nid = next;
  Some(id)
}
pub(in crate::stream) fn emit_slot_marker<T: TmplSink>(tmpl: &mut T, out: &mut String, prefix: &str, id: u64) {
  let suffix = if tmpl.state().is_some_and(|s| crate::scan::Html5State::from(&**s).in_foreign) { "\"/>" } else { "\"></template>" };
  tmpl.emit_ok(out, None, false, |o| write_tpl_open(o, "cordis-s-", prefix, id, Some("data-cordis-s"), suffix));
}
pub(super) fn push_pend(v: &mut Vec<PendItem>, nid: &mut u64, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  let id = alloc_slot_id(nid, budget)?;
  v.push((id, PendKind::Slot(err_fb.map(|b| *b), content)));
  Some(id)
}
pub(super) fn push_defer(v: &mut Vec<PendItem>, nid: &mut u64, key: Cow<'static, str>, fut: DeferFut, budget: &mut WalkBudget) -> Option<u64> {
  let id = alloc_slot_id(nid, budget)?;
  v.push((id, PendKind::Deferred(key, fut)));
  Some(id)
}
pub(in crate::stream) fn take_single_html_tagged(mut segs: Vec<Seg>) -> Result<(String, bool), Vec<Seg>> {
  match segs.as_slice() {
    [Seg::Html(_)] => Ok((if let Some(Seg::Html(h)) = segs.pop() { h } else { String::new() }, false)),
    [Seg::CleanHtml(_)] => Ok((if let Some(Seg::CleanHtml(h)) = segs.pop() { h } else { String::new() }, true)),
    _ => Err(segs),
  }
}
pub(in crate::stream) fn push_segs_front(q: &mut VecDeque<Seg>, buffered: &mut usize, segs: Vec<Seg>) {
  *buffered = buffered.saturating_add(segs_bytes(&segs));
  segs.into_iter().rev().for_each(|s| q.push_front(s));
}
pub(super) fn write_island_open_prefix(n: &str, d: Option<&ClientDirective>, mod_url: Option<&str>, o: &mut String) {
  o.push_str("<cordis-island");
  write_attr(o, "data-cordis-island", n);
  if let Some(d) = d {
    o.extend([" data-cordis-client=\"", d.as_str(), "\""]);
    match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => {
        o.push_str(" data-cordis-timeout=\"");
        push_u64(o, u64::from(*ms));
        o.push('"');
      }
      ClientDirective::Visible(Some(m)) if !m.is_empty() => write_attr(o, "data-cordis-margin", m),
      ClientDirective::Media(q) => write_attr(o, "data-cordis-media", q),
      ClientDirective::Only(Some(h)) => write_attr(o, "data-cordis-only", h),
      ClientDirective::Interaction(Some(ev)) if !ev.is_empty() => write_attr(o, "data-cordis-events", ev),
      _ => {}
    }
  }
  if let Some(u) = mod_url {
    write_attr(o, "data-cordis-url", u);
  }
}
pub(in crate::stream) fn initial_capacity(html: &Html) -> usize {
  match html {
    Html::Text(s) | Html::Raw(s) => s.len(),
    Html::TypedChunk(c) => c.as_str().len(),
    Html::Fragment(v) => {
      let sum = v
        .iter()
        .take(16)
        .map(|x| match x {
          Html::Raw(s) | Html::Text(s) => s.len(),
          Html::TypedChunk(c) => c.as_str().len(),
          _ => 0,
        })
        .fold(0usize, usize::saturating_add);
      sum.saturating_add(
        if matches!(v.first(), Some(Html::Raw(r)) if has_ascii_prefix(r, b"<!doctype html>")) || matches!(v.first(), Some(Html::TypedChunk(c)) if has_ascii_prefix(c.as_str(), b"<!doctype html>")) {
          4096
        } else {
          0
        },
      )
    }
    Html::Element(tag, _, _) if tag.eq_ignore_ascii_case("html") => 4096,
    _ => 0,
  }
}
fn directive_open_extra(directive: Option<&ClientDirective>) -> usize {
  directive.map_or(0, |d| {
    22usize.saturating_add(d.as_str().len()).saturating_add(match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => 24 + ms.checked_ilog10().unwrap_or(0) as usize,
      ClientDirective::Visible(Some(m)) if !m.is_empty() => 22 + m.len(),
      ClientDirective::Media(q) => 21 + q.len(),
      ClientDirective::Only(Some(h)) => 20 + h.len(),
      ClientDirective::Interaction(Some(ev)) if !ev.is_empty() => 22 + ev.len(),
      _ => 0,
    })
  })
}
pub(super) fn island_open_min_bytes(island: &Island, mod_url: Option<&str>) -> usize {
  58usize
    .saturating_add(island.name.len())
    .saturating_add(island.props.len().div_ceil(3).saturating_mul(4))
    .saturating_add(directive_open_extra(island.directive.as_ref()))
    .saturating_add(mod_url.map_or(0, |u| 19usize.saturating_add(u.len())))
}
pub(super) fn server_island_open_min_bytes(island: &ServerIsland, endpoint: &str, enc_props_len: Option<usize>) -> usize {
  60usize
    .saturating_add(island.name.len())
    .saturating_add(19usize.saturating_add(endpoint.len()))
    .saturating_add(enc_props_len.map_or(0, |len| 21usize.saturating_add(len)))
    .saturating_add(directive_open_extra(island.directive.as_ref()))
}
#[inline(always)]
pub(super) fn write_budgeted_attr(out: &mut String, name: &str, val: &str, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  let min_end = prefix_len.saturating_add(out.len()).saturating_add(name.len()).saturating_add(val.len()).saturating_add(4);
  if min_end > budget.limit && !budget.check_bytes(min_end) {
    return false;
  }
  write_attr(out, name, val);
  prefix_len.saturating_add(out.len()) <= budget.limit || budget.check_bytes(prefix_len.saturating_add(out.len()))
}
#[inline(always)]
pub(in crate::stream) fn write_one_elem_attr<const RESERVED: bool>(n: &str, v: &str, out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  let val = match classify_attr(n) {
    AttrKind::Blocked => return true,
    AttrKind::DomId if is_blocked_fragment_id(v) => return true,
    AttrKind::Url => sanitize_url_slice(v),
    AttrKind::Style => match sanitize_style_attr(v) {
      Some(s) => s,
      None => return true,
    },
    AttrKind::DomId | AttrKind::Normal => v,
    AttrKind::Srcset => {
      if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(n.len()).saturating_add(4)) {
        return false;
      }
      let need = n.len() + v.len() + 4;
      if !RESERVED && out.capacity() - out.len() < need {
        out.reserve(need);
      }
      out.push(' ');
      out.push_str(n);
      out.push_str("=\"");
      let ok = visit_sanitized_srcset_attr::<()>(v, |seg| {
        if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(seg.len()).saturating_add(1)) {
          return Err(());
        }
        write_escaped_attr(seg, out);
        Ok(())
      })
      .is_ok();
      out.push('"');
      return ok && budget.check_bytes(prefix_len.saturating_add(out.len()));
    }
  };
  write_budgeted_attr(out, n, val, prefix_len, budget)
}
