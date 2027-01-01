use super::super::{
  EvalEnv, HostLookup, SlotVal, VmBudget,
  expr::{eval_expr_prog, eval_simple_ref},
  fmt_i64_str,
  html::{
    HtmlOut, push_maybe_quoted, slot_field_truthy_slow, write_escaped_fast, write_fast_val, write_guarded_simple, write_i64, write_null, write_raw_charged, write_slot_field_slow, write_str_ctx,
    write_val,
  },
};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{EscapeContext, ExecOp, ExecProgram, GuardedExec, GuardedTarget, SimpleRef, TernaryFieldExec},
};
use cordis_ssr::{TemplateValue, write_escaped_attr, write_escaped_text};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(super) struct LeafCtx<'a, 'e> {
  pub(super) prog: &'a ExecProgram,
  pub(super) env: &'e EvalEnv<'a, 'e>,
  pub(super) hosts: HostLookup<'a>,
  pub(super) raw_attr: bool,
}

pub(super) struct StraightLine<'a, 'e> {
  pub(super) prog: &'a ExecProgram,
  pub(super) env: &'e EvalEnv<'a, 'e>,
  pub(super) hosts: HostLookup<'a>,
  pub(super) budget: &'e mut VmBudget,
  pub(super) buf: &'e mut String,
  pub(super) tag_has_nonce: &'e mut bool,
}

impl<'a, 'e> StraightLine<'a, 'e> {
  #[inline(always)]
  pub(super) fn new(prog: &'a ExecProgram, env: &'e EvalEnv<'a, 'e>, hosts: HostLookup<'a>, budget: &'e mut VmBudget, buf: &'e mut String, tag_has_nonce: &'e mut bool) -> Self {
    Self { prog, env, hosts, budget, buf, tag_has_nonce }
  }
}

#[cold]
#[inline(never)]
fn exec_leaf_cold<const FAST: bool>(op: ExecOp, lctx: LeafCtx<'_, '_>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool) -> Result<(), TemplateError> {
  let LeafCtx { prog, env, .. } = lctx;
  let slot_slice = env.slots;
  match op {
    ExecOp::CspNonceMark(v) => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      *tag_has_nonce = v;
    }
    ExecOp::CspNonceAttr | ExecOp::CspNonceAttrIfMissing => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      if matches!(op, ExecOp::CspNonceAttrIfMissing) && std::mem::replace(tag_has_nonce, false) {
        return Ok(());
      }
      if let Some(nonce) = env.nonce {
        let need = 9 + nonce.len();
        budget.charge_alloc(need, SourceSpan::default())?;
        budget.charge_output(need, SourceSpan::default())?;
        buf.reserve(need);
        buf.push_str(" nonce=\"");
        buf.push_str(nonce);
        buf.push('"');
      } else if env.require_nonce {
        return Err(TemplateError::Render("missing CSP nonce for NoncePolicy::PerRequest".into()));
      }
    }
    ExecOp::GuardedAttr(idx) => {
      let GuardedExec { prefix_quote: pq_sp, quote, target, span } = prog.view().guarded[idx as usize];
      if let GuardedTarget::Ref(r) = target {
        let v = if FAST { eval_simple_ref::<1, false>(budget, r, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, r, prog, env, slot_slice, span)? };
        write_guarded_simple(prog.pool_str(pq_sp), quote, v, &mut HtmlOut { budget, prog, span, buf })?;
      }
    }
    _ => {}
  }
  Ok(())
}

#[cold]
#[inline(never)]
fn write_add_int_fallback<const FAST: bool>(fallback_prog: u32, wctx: Option<EscapeContext>, span: u32, lctx: LeafCtx<'_, '_>, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  let LeafCtx { prog, env, hosts, .. } = lctx;
  (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
  let val = eval_expr_prog(prog, fallback_prog, env, hosts, budget, prog.span(span), FAST)?;
  write_fast_val::<FAST>(wctx, &val, &mut HtmlOut { budget, prog, span, buf })
}

#[cold]
#[inline(never)]
fn write_ternary_fallback<const FAST: bool>(prog_idx: u32, wctx: Option<EscapeContext>, span: u32, lctx: LeafCtx<'_, '_>, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  let LeafCtx { prog, env, hosts, .. } = lctx;
  let val = eval_expr_prog(prog, prog_idx, env, hosts, budget, prog.span(span), true)?;
  write_fast_val::<FAST>(wctx, &val, &mut HtmlOut { budget, prog, span, buf })
}

#[inline]
pub(super) fn exec_leaf_op<const FAST: bool>(op: ExecOp, lctx: LeafCtx<'_, '_>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool) -> Result<(), TemplateError> {
  let LeafCtx { prog, env, raw_attr, .. } = lctx;
  let slot_slice = env.slots;
  let eff = |ctx| if FAST || !raw_attr { ctx } else { None };
  match op {
    ExecOp::StaticHtml(span) => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      if span.1 > 0 {
        if !FAST {
          budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
          budget.charge_output(span.1 as usize, SourceSpan::default())?;
        }
        buf.push_str(prog.pool_str(span));
      }
    }
    ExecOp::WriteLocalField { slot, field, ctx, span } => {
      let wctx = eff(ctx);
      if !FAST && !budget.try_commit_batch(3, 0, 2) {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(3, sp)?;
      }
      let out = &mut HtmlOut { budget, prog, span, buf };
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => match m.get(prog.pool_str(field)) {
          Some(TemplateValue::String(s)) => write_str_ctx::<FAST>(s, out, wctx, 0)?,
          Some(TemplateValue::Int(n)) => write_i64(*n, out, wctx)?,
          Some(v) => write_val::<FAST>(wctx, v, out)?,
          None => write_null(out, wctx)?,
        },
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(out, wctx)?,
        other => write_slot_field_slow::<FAST>(other, field, wctx, out)?,
      }
    }
    ExecOp::WriteRef { target: SimpleRef::Local(slot), ctx: Some(EscapeContext::Text), span } if FAST => {
      let out = &mut HtmlOut { budget, prog, span, buf };
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::String(s)) => write_escaped_fast::<false, false>(s, 0, out)?,
        SlotVal::Int(n) | SlotVal::Ref(&TemplateValue::Int(n)) => write_i64(n, out, None)?,
        SlotVal::Ref(v) => write_val::<true>(Some(EscapeContext::Text), v, out)?,
        SlotVal::Empty => {}
      }
    }
    ExecOp::WriteRef { target: SimpleRef::PropField(idx, check_props_key), ctx: Some(EscapeContext::Text), span } if FAST || !raw_attr => {
      let name = prog.pool_str(prog.view().prop_names[idx as usize]);
      if let Some(s) = eval_prop_field_text(env.props, env.prop_schema, name, check_props_key)
        && (FAST || budget.try_commit_batch(2, 0, 1))
        && s.len().saturating_mul(6) <= budget.alloc_remaining.min(budget.output_remaining)
      {
        if !s.is_empty() {
          let before = buf.len();
          write_escaped_text(s, buf);
          let written = buf.len() - before;
          budget.alloc_remaining -= written;
          budget.sub_output_unchecked(written);
        }
        return Ok(());
      }
      let sv = if FAST {
        eval_simple_ref::<1, false>(budget, SimpleRef::PropField(idx, check_props_key), prog, env, slot_slice, span)?
      } else {
        eval_simple_ref::<1, true>(budget, SimpleRef::PropField(idx, check_props_key), prog, env, slot_slice, span)?
      };
      let out = &mut HtmlOut { budget, prog, span, buf };
      match sv {
        SlotVal::Ref(v) => write_val::<FAST>(Some(EscapeContext::Text), v, out)?,
        SlotVal::Int(n) => write_i64(n, out, Some(EscapeContext::Text))?,
        SlotVal::Empty => write_null(out, Some(EscapeContext::Text))?,
      }
    }
    ExecOp::WriteRef { target, ctx, span } => {
      let wctx = eff(ctx);
      let sv = if FAST { eval_simple_ref::<1, false>(budget, target, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, target, prog, env, slot_slice, span)? };
      let out = &mut HtmlOut { budget, prog, span, buf };
      match sv {
        SlotVal::Ref(v) => write_val::<FAST>(wctx, v, out)?,
        SlotVal::Int(n) => write_i64(n, out, wctx)?,
        SlotVal::Empty => write_null(out, wctx)?,
      }
    }
    ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
      let wctx = eff(ctx);
      if let Some(sum) = slot_int(slot_slice, slot).and_then(|n| n.checked_add(i64::from(imm))) {
        (!FAST).then(|| (budget.check_depth(2, prog.span(span)), budget.charge_fuel(4, prog.span(span)))).map(|(a, b)| a.and(b)).transpose()?;
        write_i64(sum, &mut HtmlOut { budget, prog, span, buf }, wctx)?;
      } else {
        write_add_int_fallback::<FAST>(fallback_prog, wctx, span, lctx, budget, buf)?;
      }
    }
    ExecOp::WriteLocalFieldTernary(idx) => {
      let t = prog.view().ternaries[idx as usize];
      if !FAST {
        let sp = prog.span(t.span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(5, sp)?;
      }
      let truthy = match slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => m.get(prog.pool_str(t.field)).is_some_and(TemplateValue::is_truthy),
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
        other => slot_field_truthy_slow(other, t.field, prog, t.span)?,
      };
      if t.has_pre && (FAST || !raw_attr) {
        let chosen = prog.pool_str(if truthy { t.then_str } else { t.else_str });
        if !chosen.is_empty() {
          write_raw_charged(chosen, false, &mut HtmlOut { budget, prog, span: t.span, buf })?;
        }
      } else {
        write_ternary_fallback::<FAST>(if truthy { t.then_prog } else { t.else_prog }, eff(t.ctx), t.span, lctx, budget, buf)?;
      }
    }
    ExecOp::WriteExpr { prog_idx, ctx, span } => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      let val = eval_expr_prog(prog, prog_idx, env, lctx.hosts, budget, prog.span(span), FAST)?;
      write_fast_val::<FAST>(eff(ctx), &val, &mut HtmlOut { budget, prog, span, buf })?;
    }
    other => exec_leaf_cold::<FAST>(other, lctx, budget, buf, tag_has_nonce)?,
  }
  Ok(())
}

#[inline(always)]
fn slot_int(slots: &[SlotVal<'_>], slot: u32) -> Option<i64> {
  match slots.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
    SlotVal::Int(n) => Some(n),
    SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
    _ => None,
  }
}

#[inline(always)]
fn sync_rem_to_budget(budget: &mut VmBudget, rem: (usize, usize)) {
  budget.alloc_remaining = rem.0;
  if budget.max_output_bytes.is_some() {
    budget.output_remaining = rem.1;
  }
}

#[inline(always)]
fn push_i64_alloc(n: i64, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut (usize, usize)) -> bool {
  let mut ibuf = [0u8; 21];
  if let Some(s) = fmt_i64_str(n, &mut ibuf) {
    let quote = ctx == Some(EscapeContext::AttrUnquoted);
    let need = s.len() + usize::from(quote) * 2;
    if need > rem.0.min(rem.1) {
      return false;
    }
    rem.0 -= need;
    rem.1 -= need;
    push_maybe_quoted(buf, s, quote);
  }
  true
}

#[inline(always)]
fn push_escaped_rem(s: &str, esc: fn(&str, &mut String), buf: &mut String, rem: &mut (usize, usize)) -> bool {
  if s.len().saturating_mul(6) > rem.0.min(rem.1) {
    return false;
  }
  if !s.is_empty() {
    let before = buf.len();
    esc(s, buf);
    let written = buf.len() - before;
    rem.0 -= written;
    rem.1 -= written;
  }
  true
}

#[cold]
#[inline(never)]
fn straight_line_fallback(op: ExecOp, st: &mut StraightLine<'_, '_>, rem: &mut (usize, usize)) -> Result<(), TemplateError> {
  sync_rem_to_budget(st.budget, *rem);
  let lctx = LeafCtx { prog: st.prog, env: st.env, hosts: st.hosts, raw_attr: false };
  let res = exec_leaf_op::<true>(op, lctx, st.budget, st.buf, st.tag_has_nonce);
  *rem = (st.budget.alloc_remaining, st.budget.output_remaining);
  res
}

#[inline(always)]
fn eval_prop_field_text<'a>(props: super::super::Props<'a>, prop_schema: Option<&'a crate::ir::PropSchema>, name: &str, check_props_key: bool) -> Option<&'a str> {
  let val = match props {
    super::super::Props::Single(k, v) if k == name && (!check_props_key || (prop_schema.is_none() && k != "props")) => Some(v),
    super::super::Props::Root(m) if !check_props_key || (prop_schema.is_none() && !m.contains_key("props")) => m.get(name),
    _ => None,
  };
  if let Some(TemplateValue::String(s)) = val { Some(s) } else { None }
}

#[inline(always)]
fn write_map_field_fast(m: &BTreeMap<String, TemplateValue>, field: &str, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut (usize, usize)) -> bool {
  match m.get(field) {
    Some(TemplateValue::String(s)) => match ctx {
      Some(EscapeContext::Text) => push_escaped_rem(s, write_escaped_text, buf, rem),
      Some(EscapeContext::AttrQuoted) => push_escaped_rem(s, write_escaped_attr, buf, rem),
      Some(EscapeContext::UrlAttr) if s.len() <= 64 && (s.starts_with("https://") || s.starts_with("http://")) && !s.as_bytes().last().is_some_and(u8::is_ascii_whitespace) => {
        push_escaped_rem(s, write_escaped_attr, buf, rem)
      }
      _ => false,
    },
    Some(TemplateValue::Int(n)) => push_i64_alloc(*n, ctx, buf, rem),
    None if ctx != Some(EscapeContext::AttrUnquoted) => true,
    _ => false,
  }
}

#[inline(always)]
fn write_add_int_fast(fast_int: Option<i64>, imm: i32, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut (usize, usize)) -> bool {
  fast_int.and_then(|n| n.checked_add(i64::from(imm))).is_some_and(|sum| push_i64_alloc(sum, ctx, buf, rem))
}

#[inline(always)]
fn write_map_ternary_fast(m: &BTreeMap<String, TemplateValue>, t: TernaryFieldExec, prog: &ExecProgram, buf: &mut String, rem: &mut (usize, usize)) -> bool {
  let truthy = m.get(prog.pool_str(t.field)).is_some_and(TemplateValue::is_truthy);
  let chosen = prog.pool_str(if truthy { t.then_str } else { t.else_str });
  if chosen.len() > rem.0.min(rem.1) {
    return false;
  }
  if !chosen.is_empty() {
    rem.0 -= chosen.len();
    rem.1 -= chosen.len();
    buf.push_str(chosen);
  }
  true
}

#[inline(always)]
fn write_prop_field_fast(env: &EvalEnv<'_, '_>, prog: &ExecProgram, name_span: (u32, u32), check_props_key: bool, buf: &mut String, rem: &mut (usize, usize)) -> bool {
  eval_prop_field_text(env.props, env.prop_schema, prog.pool_str(name_span), check_props_key).is_some_and(|s| push_escaped_rem(s, write_escaped_text, buf, rem))
}

#[inline(always)]
fn resolve_loop_map<'s>(
  slot: u32, item_slot: Option<u32>, idx_slot: Option<u32>, elem_map: Option<&'s BTreeMap<String, TemplateValue>>, slot_buf: &[SlotVal<'s>],
) -> Option<&'s BTreeMap<String, TemplateValue>> {
  if item_slot == Some(slot) {
    elem_map
  } else if idx_slot == Some(slot) {
    None
  } else if let SlotVal::Ref(TemplateValue::Map(m)) = slot_buf.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
    Some(m)
  } else {
    None
  }
}

#[inline]
pub(super) fn exec_straight_line(ops: &[ExecOp], st: &mut StraightLine<'_, '_>) -> Result<(), TemplateError> {
  let prog = st.prog;
  let pv = prog.view();
  let env = st.env;
  let (slot_slice, ternaries, prop_names) = (env.slots, pv.ternaries, pv.prop_names);
  let mut rem = (st.budget.alloc_remaining, st.budget.output_remaining);
  for &op in ops {
    match op {
      ExecOp::StaticHtml(span) => {
        if span.1 > 0 {
          st.buf.push_str(prog.pool_str(span));
        }
      }
      ExecOp::WriteLocalField { slot, field, ctx, .. } => {
        if let SlotVal::Ref(TemplateValue::Map(m)) = slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty)
          && write_map_field_fast(m, prog.pool_str(field), ctx, st.buf, &mut rem)
        {
          continue;
        }
        straight_line_fallback(op, st, &mut rem)?;
      }
      ExecOp::WriteLocalAddInt { slot, imm, ctx, .. } => {
        if write_add_int_fast(slot_int(slot_slice, slot), imm, ctx, st.buf, &mut rem) {
          continue;
        }
        straight_line_fallback(op, st, &mut rem)?;
      }
      ExecOp::WriteLocalFieldTernary(idx) => {
        let t = ternaries[idx as usize];
        if t.has_pre
          && let SlotVal::Ref(TemplateValue::Map(m)) = slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty)
          && write_map_ternary_fast(m, t, prog, st.buf, &mut rem)
        {
          continue;
        }
        straight_line_fallback(op, st, &mut rem)?;
      }
      ExecOp::WriteRef { target: SimpleRef::PropField(idx, check_props_key), ctx: Some(EscapeContext::Text), .. } => {
        if write_prop_field_fast(env, prog, prop_names[idx as usize], check_props_key, st.buf, &mut rem) {
          continue;
        }
        straight_line_fallback(op, st, &mut rem)?;
      }
      other => straight_line_fallback(other, st, &mut rem)?,
    }
  }
  sync_rem_to_budget(st.budget, rem);
  Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn loop_straight_line_fallback<'a, 's>(
  op: ExecOp, prog: &'a ExecProgram, base_env: &EvalEnv<'a, 's>, slot_buf: &mut [SlotVal<'s>], item_bind: Option<(usize, &'s TemplateValue)>, idx_bind: Option<(usize, i64)>, hosts: HostLookup<'a>,
  budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool, rem: &mut (usize, usize),
) -> Result<(), TemplateError> {
  if let Some((s, v)) = idx_bind {
    slot_buf[s] = SlotVal::Int(v);
  }
  if let Some((s, v)) = item_bind {
    slot_buf[s] = SlotVal::Ref(v);
  }
  let iter_env = EvalEnv { props: base_env.props, prop_schema: base_env.prop_schema, slots: slot_buf, nonce: base_env.nonce, require_nonce: base_env.require_nonce };
  sync_rem_to_budget(budget, *rem);
  let lctx = LeafCtx { prog, env: &iter_env, hosts, raw_attr: false };
  let res = exec_leaf_op::<true>(op, lctx, budget, buf, tag_has_nonce);
  *rem = (budget.alloc_remaining, budget.output_remaining);
  res
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn exec_straight_line_loop<'a, 's>(
  ops: &[ExecOp], slice: &'s [TemplateValue], start_idx: usize, item_slot: Option<u32>, idx_slot: Option<u32>, slot_buf: &mut [SlotVal<'s>], base_env: &EvalEnv<'a, 's>, prog: &'a ExecProgram,
  hosts: HostLookup<'a>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool,
) -> Result<(), TemplateError> {
  let pv = prog.view();
  let (ternaries, prop_names) = (pv.ternaries, pv.prop_names);
  let mut rem = (budget.alloc_remaining, budget.output_remaining);
  let mut idx = start_idx;
  let first_before = if slice.len() >= 16 { Some(buf.len()) } else { None };
  for (iter_n, elem) in slice.iter().enumerate() {
    if iter_n == 1
      && let Some(b0) = first_before
    {
      let row_bytes = buf.len().saturating_sub(b0);
      let want = row_bytes.saturating_mul(slice.len() - 1).min(budget.limits.max_allocations).min(rem.1);
      if buf.capacity().saturating_sub(buf.len()) < want {
        buf.reserve(want);
      }
    }
    let idx_val = idx as i64;
    let elem_map = if let TemplateValue::Map(m) = elem { Some(m) } else { None };
    for &op in ops {
      match op {
        ExecOp::StaticHtml(span) => {
          if span.1 > 0 {
            buf.push_str(prog.pool_str(span));
          }
          continue;
        }
        ExecOp::WriteLocalField { slot, field, ctx, .. } => {
          if let Some(m) = resolve_loop_map(slot, item_slot, idx_slot, elem_map, slot_buf)
            && write_map_field_fast(m, prog.pool_str(field), ctx, buf, &mut rem)
          {
            continue;
          }
        }
        ExecOp::WriteLocalAddInt { slot, imm, ctx, .. } => {
          let fast_int = if idx_slot == Some(slot) {
            Some(idx_val)
          } else if item_slot == Some(slot) {
            if let TemplateValue::Int(n) = elem { Some(*n) } else { None }
          } else {
            slot_int(slot_buf, slot)
          };
          if write_add_int_fast(fast_int, imm, ctx, buf, &mut rem) {
            continue;
          }
        }
        ExecOp::WriteLocalFieldTernary(tidx) => {
          let t = ternaries[tidx as usize];
          if t.has_pre
            && let Some(m) = resolve_loop_map(t.slot, item_slot, idx_slot, elem_map, slot_buf)
            && write_map_ternary_fast(m, t, prog, buf, &mut rem)
          {
            continue;
          }
        }
        ExecOp::WriteRef { target: SimpleRef::PropField(pidx, check_props_key), ctx: Some(EscapeContext::Text), .. }
          if write_prop_field_fast(base_env, prog, prop_names[pidx as usize], check_props_key, buf, &mut rem) =>
        {
          continue;
        }
        _ => {}
      }
      if let Err(err) =
        loop_straight_line_fallback(op, prog, base_env, slot_buf, item_slot.map(|s| (s as usize, elem)), idx_slot.map(|s| (s as usize, idx_val)), hosts, budget, buf, tag_has_nonce, &mut rem)
      {
        sync_rem_to_budget(budget, rem);
        return Err(err);
      }
    }
    idx += 1;
  }
  sync_rem_to_budget(budget, rem);
  Ok(())
}
