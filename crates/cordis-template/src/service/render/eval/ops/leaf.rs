use super::super::{
  EvalEnv, HostLookup, SlotVal, VmBudget,
  expr::{eval_expr_prog, eval_simple_ref},
  html::{HtmlOut, slot_field_truthy_slow, write_escaped_fast, write_fast_val, write_guarded_simple, write_i64, write_null, write_raw_charged, write_slot_field_slow, write_str_ctx, write_val},
  i64_decimal_len, push_i64_str,
};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{EscapeContext, ExecOp, ExecProgram, GuardedExec, GuardedTarget, SimpleRef},
};
use cordis_ssr::{TemplateValue, write_escaped_attr, write_escaped_text};
use std::collections::BTreeMap;

const FAST_LOOP_OPS: usize = 32;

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
    ExecOp::WriteRef { target, ctx, span } => {
      let wctx = eff(ctx);
      if let SimpleRef::PropField(idx, check_props_key) = target
        && wctx == Some(EscapeContext::Text)
      {
        let name = prog.pool_str(prog.view().prop_names[idx as usize]);
        if let Some(s) = eval_prop_field_text(env.props, env.prop_schema, name, check_props_key)
          && s.len().saturating_mul(6) <= budget.alloc_remaining.min(budget.output_remaining)
          && (FAST || budget.try_commit_batch(2, 0, 1))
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
      }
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
fn sync_spent_to_budget(budget: &mut VmBudget, start_rem: usize, rem: usize) {
  let spent = start_rem - rem;
  budget.alloc_remaining -= spent;
  budget.sub_output_unchecked(spent);
}

#[inline(always)]
fn push_i64_rem(n: i64, quote: bool, buf: &mut String, rem: &mut usize) -> bool {
  let need = i64_decimal_len(n) + usize::from(quote) * 2;
  if need > *rem {
    return false;
  }
  *rem -= need;
  if quote {
    buf.push('"');
  }
  push_i64_str(buf, n);
  if quote {
    buf.push('"');
  }
  true
}

#[inline(always)]
fn push_escaped_rem<const ATTR: bool, const QUOTE: bool>(s: &str, buf: &mut String, rem: &mut usize) -> bool {
  if s.len().saturating_mul(6).saturating_add(usize::from(QUOTE) * 2) > *rem {
    return false;
  }
  if QUOTE || !s.is_empty() {
    let before = buf.len();
    if QUOTE {
      buf.push('"');
    }
    if !s.is_empty() {
      if ATTR {
        write_escaped_attr(s, buf);
      } else {
        write_escaped_text(s, buf);
      }
    }
    if QUOTE {
      buf.push('"');
    }
    *rem -= buf.len() - before;
  }
  true
}

#[inline(always)]
fn is_fast_http_url(s: &str) -> bool {
  s.len() <= 64 && (s.starts_with("https://") || s.starts_with("http://")) && !s.as_bytes().last().is_some_and(u8::is_ascii_whitespace)
}

#[cold]
#[inline(never)]
fn straight_line_fallback(op: ExecOp, st: &mut StraightLine<'_, '_>, start_rem: &mut usize, rem: &mut usize) -> Result<(), TemplateError> {
  sync_spent_to_budget(st.budget, *start_rem, *rem);
  let lctx = LeafCtx { prog: st.prog, env: st.env, hosts: st.hosts, raw_attr: false };
  let res = exec_leaf_op::<true>(op, lctx, st.budget, st.buf, st.tag_has_nonce);
  let next = st.budget.alloc_remaining.min(st.budget.output_remaining);
  *start_rem = next;
  *rem = next;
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
fn write_map_val_fast(val: Option<&TemplateValue>, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut usize) -> bool {
  match val {
    Some(TemplateValue::String(s)) => match ctx {
      Some(EscapeContext::Text) => push_escaped_rem::<false, false>(s, buf, rem),
      Some(EscapeContext::AttrQuoted) => push_escaped_rem::<true, false>(s, buf, rem),
      Some(EscapeContext::AttrUnquoted) => push_escaped_rem::<true, true>(s, buf, rem),
      Some(EscapeContext::UrlAttr) if is_fast_http_url(s) => push_escaped_rem::<true, false>(s, buf, rem),
      _ => false,
    },
    Some(TemplateValue::Int(n)) => push_i64_rem(*n, ctx == Some(EscapeContext::AttrUnquoted), buf, rem),
    None | Some(TemplateValue::Null) => {
      if ctx == Some(EscapeContext::AttrUnquoted) {
        if *rem < 2 {
          return false;
        }
        *rem -= 2;
        buf.push_str("\"\"");
      }
      true
    }
    _ => false,
  }
}

#[inline(always)]
fn write_map_field_fast(m: &BTreeMap<String, TemplateValue>, field: &str, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut usize) -> bool {
  write_map_val_fast(m.get(field), ctx, buf, rem)
}

#[inline(always)]
fn write_add_int_fast(fast_int: Option<i64>, imm: i32, ctx: Option<EscapeContext>, buf: &mut String, rem: &mut usize) -> bool {
  fast_int.and_then(|n| n.checked_add(i64::from(imm))).is_some_and(|sum| push_i64_rem(sum, ctx == Some(EscapeContext::AttrUnquoted), buf, rem))
}

#[inline(always)]
fn write_ternary_val_fast(val: Option<&TemplateValue>, then_str: &str, else_str: &str, buf: &mut String, rem: &mut usize) -> bool {
  let chosen = if val.is_some_and(TemplateValue::is_truthy) { then_str } else { else_str };
  if chosen.len() > *rem {
    return false;
  }
  if !chosen.is_empty() {
    *rem -= chosen.len();
    buf.push_str(chosen);
  }
  true
}

#[inline(always)]
fn write_map_ternary_fast(m: &BTreeMap<String, TemplateValue>, field: &str, then_str: &str, else_str: &str, buf: &mut String, rem: &mut usize) -> bool {
  write_ternary_val_fast(m.get(field), then_str, else_str, buf, rem)
}

#[inline(always)]
fn write_prop_field_fast(env: &EvalEnv<'_, '_>, prog: &ExecProgram, name_span: (u32, u32), check_props_key: bool, buf: &mut String, rem: &mut usize) -> bool {
  eval_prop_field_text(env.props, env.prop_schema, prog.pool_str(name_span), check_props_key).is_some_and(|s| push_escaped_rem::<false, false>(s, buf, rem))
}

#[inline]
pub(super) fn exec_straight_line(ops: &[ExecOp], st: &mut StraightLine<'_, '_>) -> Result<(), TemplateError> {
  let prog = st.prog;
  let pv = prog.view();
  let env = st.env;
  let (slot_slice, ternaries, prop_names) = (env.slots, pv.ternaries, pv.prop_names);
  let mut start_rem = st.budget.alloc_remaining.min(st.budget.output_remaining);
  let mut rem = start_rem;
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
        straight_line_fallback(op, st, &mut start_rem, &mut rem)?;
      }
      ExecOp::WriteLocalAddInt { slot, imm, ctx, .. } => {
        if write_add_int_fast(slot_int(slot_slice, slot), imm, ctx, st.buf, &mut rem) {
          continue;
        }
        straight_line_fallback(op, st, &mut start_rem, &mut rem)?;
      }
      ExecOp::WriteLocalFieldTernary(idx) => {
        let t = ternaries[idx as usize];
        if t.has_pre
          && let SlotVal::Ref(TemplateValue::Map(m)) = slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty)
          && write_map_ternary_fast(m, prog.pool_str(t.field), prog.pool_str(t.then_str), prog.pool_str(t.else_str), st.buf, &mut rem)
        {
          continue;
        }
        straight_line_fallback(op, st, &mut start_rem, &mut rem)?;
      }
      ExecOp::WriteRef { target: SimpleRef::PropField(idx, check_props_key), ctx: Some(EscapeContext::Text), .. } => {
        if write_prop_field_fast(env, prog, prop_names[idx as usize], check_props_key, st.buf, &mut rem) {
          continue;
        }
        straight_line_fallback(op, st, &mut start_rem, &mut rem)?;
      }
      other => straight_line_fallback(other, st, &mut start_rem, &mut rem)?,
    }
  }
  sync_spent_to_budget(st.budget, start_rem, rem);
  Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn loop_straight_line_fallback<'a, 's>(
  op: ExecOp, prog: &'a ExecProgram, base_env: &EvalEnv<'a, 's>, slot_buf: &mut [SlotVal<'s>], item_bind: Option<(usize, &'s TemplateValue)>, idx_bind: Option<(usize, i64)>, hosts: HostLookup<'a>,
  budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool, start_rem: &mut usize, rem: &mut usize,
) -> Result<(), TemplateError> {
  if let Some((s, v)) = idx_bind {
    slot_buf[s] = SlotVal::Int(v);
  }
  if let Some((s, v)) = item_bind {
    slot_buf[s] = SlotVal::Ref(v);
  }
  let iter_env = EvalEnv { props: base_env.props, prop_schema: base_env.prop_schema, slots: slot_buf, nonce: base_env.nonce, require_nonce: base_env.require_nonce };
  sync_spent_to_budget(budget, *start_rem, *rem);
  let lctx = LeafCtx { prog, env: &iter_env, hosts, raw_attr: false };
  let res = exec_leaf_op::<true>(op, lctx, budget, buf, tag_has_nonce);
  let next = budget.alloc_remaining.min(budget.output_remaining);
  *start_rem = next;
  *rem = next;
  res
}

const MAX_CACHED_FIELDS: usize = 16;

#[derive(Clone, Copy)]
enum ItemFieldSrc<'a> {
  Direct(&'a str),
  Load(&'a str, u8),
  Cached(u8),
}

#[derive(Clone, Copy)]
enum LoopFastOp<'a, 's> {
  Static(&'a str),
  ItemField(ItemFieldSrc<'a>, Option<EscapeContext>),
  OuterField(&'s BTreeMap<String, TemplateValue>, &'a str, Option<EscapeContext>),
  IdxAddInt(i64, bool),
  ItemAddInt(i64, bool),
  OuterAddInt(i64, bool),
  ItemTernary(ItemFieldSrc<'a>, &'a str, &'a str),
  OuterTernary(&'s BTreeMap<String, TemplateValue>, &'a str, &'a str, &'a str),
  PropText(&'a str),
  Fallback,
}

impl<'a, 's> LoopFastOp<'a, 's> {
  #[inline(always)]
  fn item_field_src_mut(&mut self) -> Option<&mut ItemFieldSrc<'a>> {
    match self {
      Self::ItemField(src, _) | Self::ItemTernary(src, _, _) => Some(src),
      _ => None,
    }
  }
}

fn assign_repeated_field_slots(fast_ops: &mut [LoopFastOp<'_, '_>]) {
  let mut next_slot = 0u8;
  for i in 0..fast_ops.len() {
    if usize::from(next_slot) >= MAX_CACHED_FIELDS {
      break;
    }
    let Some(ItemFieldSrc::Direct(field)) = fast_ops[i].item_field_src_mut().copied() else {
      continue;
    };
    let mut matched = false;
    for op in &mut fast_ops[i + 1..] {
      if let Some(src) = op.item_field_src_mut()
        && matches!(*src, ItemFieldSrc::Direct(other) if other == field)
      {
        *src = ItemFieldSrc::Cached(next_slot);
        matched = true;
      }
    }
    if matched {
      if let Some(src) = fast_ops[i].item_field_src_mut() {
        *src = ItemFieldSrc::Load(field, next_slot);
      }
      next_slot += 1;
    }
  }
}

#[inline(always)]
fn resolve_item_field<'s>(src: ItemFieldSrc<'_>, m: &'s BTreeMap<String, TemplateValue>, cache: &mut [Option<&'s TemplateValue>; MAX_CACHED_FIELDS]) -> Option<&'s TemplateValue> {
  match src {
    ItemFieldSrc::Direct(field) => m.get(field),
    ItemFieldSrc::Load(field, slot) => {
      let v = m.get(field);
      cache[usize::from(slot)] = v;
      v
    }
    ItemFieldSrc::Cached(slot) => cache[usize::from(slot)],
  }
}

#[inline(always)]
fn pre_resolve_loop_op<'a, 's>(op: ExecOp, item_slot: Option<u32>, idx_slot: Option<u32>, slot_buf: &[SlotVal<'s>], base_env: &EvalEnv<'a, 's>, prog: &'a ExecProgram) -> LoopFastOp<'a, 's> {
  let pv = prog.view();
  match op {
    ExecOp::StaticHtml(span) => LoopFastOp::Static(if span.1 > 0 { prog.pool_str(span) } else { "" }),
    ExecOp::WriteLocalField { slot, field, ctx, .. } => {
      let field_str = prog.pool_str(field);
      if item_slot == Some(slot) {
        LoopFastOp::ItemField(ItemFieldSrc::Direct(field_str), ctx)
      } else if idx_slot == Some(slot) {
        LoopFastOp::Fallback
      } else if let SlotVal::Ref(TemplateValue::Map(m)) = slot_buf.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        LoopFastOp::OuterField(m, field_str, ctx)
      } else {
        LoopFastOp::Fallback
      }
    }
    ExecOp::WriteLocalAddInt { slot, imm, ctx, .. } => {
      let quote = ctx == Some(EscapeContext::AttrUnquoted);
      if idx_slot == Some(slot) {
        LoopFastOp::IdxAddInt(i64::from(imm), quote)
      } else if item_slot == Some(slot) {
        LoopFastOp::ItemAddInt(i64::from(imm), quote)
      } else if let Some(sum) = slot_int(slot_buf, slot).and_then(|n| n.checked_add(i64::from(imm))) {
        LoopFastOp::OuterAddInt(sum, quote)
      } else {
        LoopFastOp::Fallback
      }
    }
    ExecOp::WriteLocalFieldTernary(tidx) => {
      let t = pv.ternaries[tidx as usize];
      if !t.has_pre {
        return LoopFastOp::Fallback;
      }
      let (field, then_str, else_str) = (prog.pool_str(t.field), prog.pool_str(t.then_str), prog.pool_str(t.else_str));
      if item_slot == Some(t.slot) {
        LoopFastOp::ItemTernary(ItemFieldSrc::Direct(field), then_str, else_str)
      } else if idx_slot == Some(t.slot) {
        LoopFastOp::Fallback
      } else if let SlotVal::Ref(TemplateValue::Map(m)) = slot_buf.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty) {
        LoopFastOp::OuterTernary(m, field, then_str, else_str)
      } else {
        LoopFastOp::Fallback
      }
    }
    ExecOp::WriteRef { target: SimpleRef::PropField(pidx, check_props_key), ctx: Some(EscapeContext::Text), .. } => {
      if let Some(s) = eval_prop_field_text(base_env.props, base_env.prop_schema, prog.pool_str(pv.prop_names[pidx as usize]), check_props_key) {
        LoopFastOp::PropText(s)
      } else {
        LoopFastOp::Fallback
      }
    }
    _ => LoopFastOp::Fallback,
  }
}

#[inline(always)]
fn maybe_reserve_loop_buf(iter_n: usize, first_before: Option<usize>, slice_len: usize, rem: usize, buf: &mut String) {
  if iter_n == 1
    && let Some(b0) = first_before
  {
    let row_bytes = buf.len().saturating_sub(b0);
    let est_row = row_bytes.saturating_add(row_bytes >> 2);
    let want = est_row.saturating_mul(slice_len - 1).min(rem);
    if buf.capacity().saturating_sub(buf.len()) < want {
      buf.reserve(want);
    }
  }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn exec_loop_fast_ops<'a, 's>(
  ops: &[ExecOp], fast_slice: &[LoopFastOp<'a, 's>], slice: &'s [TemplateValue], start_idx: usize, item_slot: Option<u32>, idx_slot: Option<u32>, slot_buf: &mut [SlotVal<'s>],
  base_env: &EvalEnv<'a, 's>, prog: &'a ExecProgram, hosts: HostLookup<'a>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool,
) -> Result<(), TemplateError> {
  let mut start_rem = budget.alloc_remaining.min(budget.output_remaining);
  let mut rem = start_rem;
  let first_before = if slice.len() >= 16 { Some(buf.len()) } else { None };
  let mut field_cache = [None::<&'s TemplateValue>; MAX_CACHED_FIELDS];
  for (iter_n, elem) in slice.iter().enumerate() {
    maybe_reserve_loop_buf(iter_n, first_before, slice.len(), rem, buf);
    let idx_val = (start_idx + iter_n) as i64;
    let elem_map = if let TemplateValue::Map(m) = elem { Some(m) } else { None };
    for (op_idx, &fop) in fast_slice.iter().enumerate() {
      let ok = match fop {
        LoopFastOp::Static(s) => {
          if !s.is_empty() {
            buf.push_str(s);
          }
          true
        }
        LoopFastOp::ItemField(src, ctx) => match elem_map {
          Some(m) => write_map_val_fast(resolve_item_field(src, m, &mut field_cache), ctx, buf, &mut rem),
          None => false,
        },
        LoopFastOp::OuterField(m, field, ctx) => write_map_field_fast(m, field, ctx, buf, &mut rem),
        LoopFastOp::IdxAddInt(imm, quote) => match idx_val.checked_add(imm) {
          Some(sum) => push_i64_rem(sum, quote, buf, &mut rem),
          None => false,
        },
        LoopFastOp::ItemAddInt(imm, quote) => match elem {
          TemplateValue::Int(n) => match n.checked_add(imm) {
            Some(sum) => push_i64_rem(sum, quote, buf, &mut rem),
            None => false,
          },
          _ => false,
        },
        LoopFastOp::OuterAddInt(sum, quote) => push_i64_rem(sum, quote, buf, &mut rem),
        LoopFastOp::ItemTernary(src, then_str, else_str) => match elem_map {
          Some(m) => write_ternary_val_fast(resolve_item_field(src, m, &mut field_cache), then_str, else_str, buf, &mut rem),
          None => false,
        },
        LoopFastOp::OuterTernary(m, field, then_str, else_str) => write_map_ternary_fast(m, field, then_str, else_str, buf, &mut rem),
        LoopFastOp::PropText(s) => push_escaped_rem::<false, false>(s, buf, &mut rem),
        LoopFastOp::Fallback => false,
      };
      if !ok
        && let Err(err) = loop_straight_line_fallback(
          ops[op_idx],
          prog,
          base_env,
          slot_buf,
          item_slot.map(|s| (s as usize, elem)),
          idx_slot.map(|s| (s as usize, idx_val)),
          hosts,
          budget,
          buf,
          tag_has_nonce,
          &mut start_rem,
          &mut rem,
        )
      {
        sync_spent_to_budget(budget, start_rem, rem);
        return Err(err);
      }
    }
  }
  sync_spent_to_budget(budget, start_rem, rem);
  Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_loop_fast_ops_heap<'a, 's>(
  ops: &[ExecOp], slice: &'s [TemplateValue], start_idx: usize, item_slot: Option<u32>, idx_slot: Option<u32>, slot_buf: &mut [SlotVal<'s>], base_env: &EvalEnv<'a, 's>, prog: &'a ExecProgram,
  hosts: HostLookup<'a>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool,
) -> Result<(), TemplateError> {
  let mut heap_ops: Vec<LoopFastOp<'a, 's>> = ops.iter().map(|&op| pre_resolve_loop_op(op, item_slot, idx_slot, slot_buf, base_env, prog)).collect();
  if item_slot.is_some() {
    assign_repeated_field_slots(&mut heap_ops);
  }
  exec_loop_fast_ops(ops, &heap_ops, slice, start_idx, item_slot, idx_slot, slot_buf, base_env, prog, hosts, budget, buf, tag_has_nonce)
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn exec_straight_line_loop<'a, 's>(
  ops: &[ExecOp], slice: &'s [TemplateValue], start_idx: usize, item_slot: Option<u32>, idx_slot: Option<u32>, slot_buf: &mut [SlotVal<'s>], base_env: &EvalEnv<'a, 's>, prog: &'a ExecProgram,
  hosts: HostLookup<'a>, budget: &mut VmBudget, buf: &mut String, tag_has_nonce: &mut bool,
) -> Result<(), TemplateError> {
  if ops.len() <= FAST_LOOP_OPS {
    let mut fast_ops = [LoopFastOp::Fallback; FAST_LOOP_OPS];
    for (dst, &op) in fast_ops.iter_mut().zip(ops) {
      *dst = pre_resolve_loop_op(op, item_slot, idx_slot, slot_buf, base_env, prog);
    }
    if item_slot.is_some() {
      assign_repeated_field_slots(&mut fast_ops[..ops.len()]);
    }
    exec_loop_fast_ops(ops, &fast_ops[..ops.len()], slice, start_idx, item_slot, idx_slot, slot_buf, base_env, prog, hosts, budget, buf, tag_has_nonce)
  } else {
    exec_loop_fast_ops_heap(ops, slice, start_idx, item_slot, idx_slot, slot_buf, base_env, prog, hosts, budget, buf, tag_has_nonce)
  }
}
