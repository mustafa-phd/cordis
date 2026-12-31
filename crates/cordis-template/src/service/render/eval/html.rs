use super::{
  STR_CMP_CHUNK, SlotVal, VmBudget,
  expr::{FastVal, FmtVal, fast_field, format_compound_value},
};
use crate::{
  error::TemplateError,
  ir::{EscapeContext, ExecProgram, SanitizedAttrKind},
};
use cordis_ssr::{TemplateValue, is_blocked_fragment_id, write_escaped_attr, write_escaped_text};

pub(super) struct HtmlOut<'a> {
  pub(super) budget: &'a mut VmBudget,
  pub(super) prog: &'a ExecProgram,
  pub(super) span: u32,
  pub(super) buf: &'a mut String,
}

#[cold]
#[inline(never)]
fn write_escaped_slow(affix: (&str, &str), s: &str, precharged: usize, out: &mut HtmlOut<'_>, escape_fn: fn(&str, &mut String)) -> Result<(), TemplateError> {
  let (prefix, suffix) = affix;
  let (sp, min_len) = (out.prog.span(out.span), prefix.len().saturating_add(s.len()).saturating_add(suffix.len()));
  if min_len > precharged && min_len - precharged > out.budget.alloc_remaining {
    return out.budget.charge_alloc(min_len - precharged, sp);
  }
  let before = out.buf.len();
  out.buf.push_str(prefix);
  escape_fn(s, out.buf);
  out.buf.push_str(suffix);
  let need = out.buf.len() - before;
  if need > precharged { out.budget.charge_alloc(need - precharged, sp).inspect_err(|_| out.buf.truncate(before)) } else { Ok(()) }
}

#[inline(always)]
fn write_optimistic_charged(
  max_out: usize, precharged: usize, out: &mut HtmlOut<'_>, fast: impl FnOnce(&mut String), slow: impl FnOnce(&mut HtmlOut<'_>) -> Result<(), TemplateError>,
) -> Result<(), TemplateError> {
  if max_out <= out.budget.alloc_remaining.saturating_add(precharged) {
    let before = out.buf.len();
    fast(out.buf);
    out.budget.alloc_remaining = out.budget.alloc_remaining.saturating_sub((out.buf.len() - before).saturating_sub(precharged));
    Ok(())
  } else {
    slow(out)
  }
}

#[inline(always)]
pub(super) fn write_escaped_fast<const ATTR: bool, const QUOTE: bool>(s: &str, precharged: usize, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  if !QUOTE && s.is_empty() {
    return Ok(());
  }
  let q = if QUOTE { "\"" } else { "" };
  let esc = if ATTR { write_escaped_attr } else { write_escaped_text };
  write_optimistic_charged(
    s.len().saturating_mul(6).saturating_add(usize::from(QUOTE) * 2),
    precharged,
    out,
    |buf| {
      if QUOTE {
        buf.push('"');
      }
      esc(s, buf);
      if QUOTE {
        buf.push('"');
      }
    },
    |out| write_escaped_slow((q, q), s, precharged, out, esc),
  )
}

#[cold]
#[inline(never)]
fn write_sanitized_slow(s: &str, kind: SanitizedAttrKind, precharged: usize, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  let (before, mut credit) = (out.buf.len(), precharged);
  kind
    .visit(s, &mut |seg| {
      let seg_start = out.buf.len();
      write_escaped_slow(("", ""), seg, credit, out, write_escaped_attr)?;
      credit = credit.saturating_sub(out.buf.len() - seg_start);
      Ok(())
    })
    .inspect_err(|_| out.buf.truncate(before))
}

#[inline(never)]
fn write_sanitized_other(s: &str, kind: SanitizedAttrKind, precharged: usize, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  let max_out = match kind {
    SanitizedAttrKind::Url => s.len().saturating_mul(6).max("about:blank".len()),
    SanitizedAttrKind::Srcset => s.len().saturating_mul("about:blank".len()),
    SanitizedAttrKind::Style => s.len().saturating_mul(6),
  };
  write_optimistic_charged(
    max_out,
    precharged,
    out,
    |buf| {
      let _ = kind.visit(s, &mut |seg| (cordis_ssr::write_escaped_attr(seg, buf), Ok::<(), std::convert::Infallible>(())).1);
    },
    |out| write_sanitized_slow(s, kind, precharged, out),
  )
}

#[inline]
pub(super) fn write_sanitized_charged<const FAST: bool>(s: &str, kind: SanitizedAttrKind, precharged: usize, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  if !FAST {
    out.budget.charge_str_fuel_lazy(s.len(), || out.prog.span(out.span))?;
  } else if s.len() > STR_CMP_CHUNK {
    out.budget.charge_str_fuel_lazy(s.len() - STR_CMP_CHUNK, || out.prog.span(out.span))?;
  }
  if kind == SanitizedAttrKind::Url && (s.starts_with("https://") || s.starts_with("http://")) && !s.as_bytes().last().is_some_and(u8::is_ascii_whitespace) {
    return write_escaped_fast::<true, false>(s, precharged, out);
  }
  write_sanitized_other(s, kind, precharged, out)
}

#[inline]
pub(super) fn write_str_ctx<const FAST: bool>(s: &str, out: &mut HtmlOut<'_>, ctx: Option<EscapeContext>, precharged: usize) -> Result<(), TemplateError> {
  match ctx {
    Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, precharged, out),
    Some(EscapeContext::AttrQuoted) => write_escaped_fast::<true, false>(s, precharged, out),
    Some(EscapeContext::AttrUnquoted) => write_escaped_fast::<true, true>(s, precharged, out),
    Some(c) => SanitizedAttrKind::try_from(c).ok().map_or(Ok(()), |k| write_sanitized_charged::<FAST>(s, k, precharged, out)),
    None if !s.is_empty() => {
      if s.len() > precharged {
        out.budget.charge_alloc(s.len() - precharged, out.prog.span(out.span))?;
      }
      (out.buf.push_str(s), Ok(())).1
    }
    None => Ok(()),
  }
}

#[inline]
pub(super) fn write_raw_charged(s: &str, quote: bool, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  let need = s.len() + usize::from(quote) * 2;
  if need > out.budget.alloc_remaining {
    return out.budget.alloc_exceeded(out.prog.span(out.span));
  }
  out.budget.alloc_remaining -= need;
  if quote {
    out.buf.push('"');
  }
  out.buf.push_str(s);
  if quote {
    out.buf.push('"');
  }
  Ok(())
}

#[inline]
pub(super) fn write_null(out: &mut HtmlOut<'_>, ctx: Option<EscapeContext>) -> Result<(), TemplateError> {
  if ctx == Some(EscapeContext::AttrUnquoted) { write_raw_charged("\"\"", false, out) } else { Ok(()) }
}

#[inline]
pub(super) fn write_i64(n: i64, out: &mut HtmlOut<'_>, ctx: Option<EscapeContext>) -> Result<(), TemplateError> {
  let mut buf = [0u8; 21];
  let bytes = cordis_integrity::ascii::fmt_i64(n, &mut buf);
  let quote = ctx == Some(EscapeContext::AttrUnquoted);
  let need = bytes.len() + usize::from(quote) * 2;
  if need > out.budget.alloc_remaining {
    return out.budget.alloc_exceeded(out.prog.span(out.span));
  }
  out.budget.alloc_remaining -= need;
  out.buf.reserve(need);
  if quote {
    out.buf.push('"');
  }
  for &b in bytes {
    out.buf.push((b & 0x7f) as char);
  }
  if quote {
    out.buf.push('"');
  }
  Ok(())
}

#[inline]
pub(super) fn write_guarded_str(pq: &str, quote: char, s: &str, precharged: usize, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  out.budget.charge_str_fuel_lazy(s.len(), || out.prog.span(out.span))?;
  if is_blocked_fragment_id(s) {
    return Ok(());
  }
  let mut qb = [0u8; 4];
  let q = if quote == '"' { "\"" } else { quote.encode_utf8(&mut qb) };
  write_optimistic_charged(
    pq.len().saturating_add(q.len()).saturating_add(s.len().saturating_mul(6)),
    precharged,
    out,
    |buf| {
      buf.push_str(pq);
      write_escaped_attr(s, buf);
      buf.push_str(q);
    },
    |out| write_escaped_slow((pq, q), s, precharged, out, write_escaped_attr),
  )
}

#[cold]
#[inline(never)]
fn write_val_slow<const FAST: bool>(w: Option<EscapeContext>, v: &TemplateValue, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  let (s, pre) = if matches!(v, TemplateValue::Float(_)) {
    (format!("{v}"), 0)
  } else {
    let s = format_compound_value(v, out.budget, out.prog.span(out.span))?;
    let l = s.len();
    (s, l)
  };
  write_str_ctx::<FAST>(&s, out, w, pre)
}

#[inline]
pub(super) fn write_val<const FAST: bool>(w: Option<EscapeContext>, v: &TemplateValue, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  write_fast_val::<FAST>(w, &FastVal::from_local(v), out)
}

#[inline]
pub(super) fn write_fast_val<const FAST: bool>(w: Option<EscapeContext>, v: &FastVal<'_, '_>, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  match v.fmt_kind() {
    FmtVal::Null => write_null(out, w),
    FmtVal::Scalar(s) => write_raw_charged(s, w == Some(EscapeContext::AttrUnquoted), out),
    FmtVal::Int(n) => write_i64(n, out, w),
    FmtVal::Float(f) => write_val_slow::<FAST>(w, &TemplateValue::Float(f), out),
    FmtVal::Str(s) => write_str_ctx::<FAST>(s, out, w, 0),
    FmtVal::Compound(other) => write_val_slow::<FAST>(w, other, out),
  }
}

#[inline]
pub(super) fn write_guarded_simple(pq: &str, quote: char, v: SlotVal<'_>, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  let (sp, mut num) = (out.prog.span(out.span), [0u8; 21]);
  let bytes: &[u8] = match v.to_fast().fmt_kind() {
    FmtVal::Null => return Ok(()),
    FmtVal::Str(s) => return write_guarded_str(pq, quote, s, 0, out),
    FmtVal::Scalar(s) => s.as_bytes(),
    FmtVal::Int(n) => cordis_integrity::ascii::fmt_i64(n, &mut num),
    FmtVal::Float(f) => return write_guarded_str(pq, quote, &format!("{f}"), 0, out),
    FmtVal::Compound(tv) => {
      let s = format_compound_value(tv, out.budget, sp)?;
      return write_guarded_str(pq, quote, &s, s.len(), out);
    }
  };
  out.budget.charge_fuel(1, sp)?;
  let need = pq.len().saturating_add(bytes.len()).saturating_add(quote.len_utf8());
  out.budget.charge_alloc(need, sp)?;
  out.buf.reserve(need);
  out.buf.push_str(pq);
  for &b in bytes {
    out.buf.push((b & 0x7f) as char);
  }
  out.buf.push(quote);
  Ok(())
}

#[cold]
#[inline(never)]
pub(super) fn write_slot_field_slow<const FAST: bool>(sv: SlotVal<'_>, field: (u32, u32), ctx: Option<EscapeContext>, out: &mut HtmlOut<'_>) -> Result<(), TemplateError> {
  write_fast_val::<FAST>(ctx, &fast_field(sv.to_fast(), out.prog.pool_str(field), out.prog.span(out.span))?, out)
}

#[cold]
#[inline(never)]
pub(super) fn slot_field_truthy_slow(sv: SlotVal<'_>, field: (u32, u32), prog: &ExecProgram, span: u32) -> Result<bool, TemplateError> {
  Ok(fast_field(sv.to_fast(), prog.pool_str(field), prog.span(span))?.is_truthy())
}
