use super::super::{
  EvalEnv, HostLookup, SlotVal, VmBudget,
  expr::{eval_expr_prog, eval_simple_ref},
  html::{HtmlOut, slot_field_truthy_slow, write_escaped_fast, write_fast_val, write_guarded_simple, write_i64, write_null, write_raw_charged, write_slot_field_slow, write_str_ctx, write_val},
};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{EscapeContext, ExecOp, ExecProgram, GuardedExec, GuardedTarget, SimpleRef},
};
use cordis_ssr::{TemplateValue, write_escaped_attr, write_escaped_text};

#[derive(Clone, Copy)]
pub(super) struct LeafCtx<'a, 'e> {
  pub(super) prog: &'a ExecProgram,
  pub(super) env: &'e EvalEnv<'a, 'e>,
  pub(super) hosts: HostLookup<'a>,
  pub(super) raw_attr: bool,
}

pub(super) struct StraightLine<'a, 'e> {
  pub(super) prog: &'a ExecProgram,
  pub(super) pool: &'a str,
  pub(super) env: &'e EvalEnv<'a, 'e>,
  pub(super) hosts: HostLookup<'a>,
  pub(super) budget: &'e mut VmBudget,
  pub(super) buf: &'e mut String,
  pub(super) tag_has_nonce: &'e mut bool,
  pub(super) loop_item: Option<(u32, &'e TemplateValue)>,
  pub(super) loop_index: Option<(u32, i64)>,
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
        (!FAST).then(|| budget.charge_alloc(span.1 as usize, SourceSpan::default())).transpose()?;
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
      let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Int(n) => Some(n),
        SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
        _ => None,
      };
      if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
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
fn slice_pool(pool: &str, (off, len): (u32, u32)) -> &str {
  &pool[off as usize..off as usize + len as usize]
}

#[inline(always)]
fn push_i64_alloc(n: i64, ctx: Option<EscapeContext>, buf: &mut String, alloc_rem: &mut usize) -> bool {
  let mut ibuf = [0u8; 21];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut ibuf)) {
    let quote = ctx == Some(EscapeContext::AttrUnquoted);
    let need = s.len() + usize::from(quote) * 2;
    if need > *alloc_rem {
      return false;
    }
    *alloc_rem -= need;
    if quote {
      buf.push('"');
    }
    buf.push_str(s);
    if quote {
      buf.push('"');
    }
  }
  true
}

#[cold]
#[inline(never)]
fn straight_line_fallback(op: ExecOp, st: &mut StraightLine<'_, '_>, alloc_rem: &mut usize) -> Result<(), TemplateError> {
  st.budget.alloc_remaining = *alloc_rem;
  let lctx = LeafCtx { prog: st.prog, env: st.env, hosts: st.hosts, raw_attr: false };
  let res = exec_leaf_op::<true>(op, lctx, st.budget, st.buf, st.tag_has_nonce);
  *alloc_rem = st.budget.alloc_remaining;
  res
}

#[inline]
pub(super) fn exec_straight_line(ops: &[ExecOp], st: &mut StraightLine<'_, '_>) -> Result<(), TemplateError> {
  let mut alloc_rem = st.budget.alloc_remaining;
  let res = exec_straight_line_with_alloc(ops, st, &mut alloc_rem);
  st.budget.alloc_remaining = alloc_rem;
  res
}

#[inline]
pub(super) fn exec_straight_line_with_alloc(ops: &[ExecOp], st: &mut StraightLine<'_, '_>, alloc_rem_ref: &mut usize) -> Result<(), TemplateError> {
  let (prog, pool, env, loop_item, loop_index) = (st.prog, st.pool, st.env, st.loop_item, st.loop_index);
  let slot_slice = env.slots;
  let ternaries = prog.view().ternaries;
  let mut alloc_rem = *alloc_rem_ref;
  for &op in ops {
    match op {
      ExecOp::StaticHtml(span) => {
        if span.1 > 0 {
          st.buf.push_str(slice_pool(pool, span));
        }
      }
      ExecOp::WriteLocalField { slot, field, ctx, span } => {
        let sv = if let Some((item_slot, item_val)) = loop_item
          && slot == item_slot
        {
          SlotVal::Ref(item_val)
        } else {
          slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty)
        };
        if let SlotVal::Ref(TemplateValue::Map(m)) = sv {
          match m.get(slice_pool(pool, field)) {
            Some(TemplateValue::String(s)) if matches!(ctx, Some(EscapeContext::Text | EscapeContext::AttrQuoted)) && s.len().saturating_mul(6) <= alloc_rem => {
              if !s.is_empty() {
                let before = st.buf.len();
                if ctx == Some(EscapeContext::AttrQuoted) {
                  write_escaped_attr(s, st.buf);
                } else {
                  write_escaped_text(s, st.buf);
                }
                alloc_rem -= st.buf.len() - before;
              }
              continue;
            }
            Some(TemplateValue::String(s))
              if ctx == Some(EscapeContext::UrlAttr)
                && s.len() <= 64
                && s.len().saturating_mul(6) <= alloc_rem
                && (s.starts_with("https://") || s.starts_with("http://"))
                && !s.as_bytes().last().is_some_and(u8::is_ascii_whitespace) =>
            {
              let before = st.buf.len();
              write_escaped_attr(s, st.buf);
              alloc_rem -= st.buf.len() - before;
              continue;
            }
            Some(TemplateValue::Int(n)) => {
              if push_i64_alloc(*n, ctx, st.buf, &mut alloc_rem) {
                continue;
              }
              *alloc_rem_ref = alloc_rem;
              st.budget.alloc_remaining = alloc_rem;
              return st.budget.alloc_exceeded(prog.span(span));
            }
            None if ctx != Some(EscapeContext::AttrUnquoted) => continue,
            _ => {}
          }
        }
        straight_line_fallback(op, st, &mut alloc_rem)?;
      }
      ExecOp::WriteLocalAddInt { slot, imm, ctx, span, .. } => {
        let fast_int = if let Some((idx_slot, idx_val)) = loop_index
          && slot == idx_slot
        {
          Some(idx_val)
        } else {
          match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Int(n) => Some(n),
            SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
            _ => None,
          }
        };
        if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
          if push_i64_alloc(sum, ctx, st.buf, &mut alloc_rem) {
            continue;
          }
          *alloc_rem_ref = alloc_rem;
          st.budget.alloc_remaining = alloc_rem;
          return st.budget.alloc_exceeded(prog.span(span));
        }
        straight_line_fallback(op, st, &mut alloc_rem)?;
      }
      ExecOp::WriteLocalFieldTernary(idx) => {
        let t = ternaries[idx as usize];
        if t.has_pre {
          let sv = if let Some((item_slot, item_val)) = loop_item
            && t.slot == item_slot
          {
            SlotVal::Ref(item_val)
          } else {
            slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty)
          };
          if let SlotVal::Ref(TemplateValue::Map(m)) = sv {
            let truthy = m.get(slice_pool(pool, t.field)).is_some_and(TemplateValue::is_truthy);
            let chosen = slice_pool(pool, if truthy { t.then_str } else { t.else_str });
            if !chosen.is_empty() {
              if chosen.len() > alloc_rem {
                *alloc_rem_ref = alloc_rem;
                st.budget.alloc_remaining = alloc_rem;
                return st.budget.alloc_exceeded(prog.span(t.span));
              }
              alloc_rem -= chosen.len();
              st.buf.push_str(chosen);
            }
            continue;
          }
        }
        straight_line_fallback(op, st, &mut alloc_rem)?;
      }
      ExecOp::WriteRef { target: SimpleRef::PropField(idx, _), ctx: Some(EscapeContext::Text), .. } => {
        let name = slice_pool(pool, prog.view().prop_names[idx as usize]);
        let val = match env.props {
          super::super::Props::Single(k, v) if k == name => Some(v),
          super::super::Props::Root(m) => m.get(name),
          _ => None,
        };
        if let Some(TemplateValue::String(s)) = val
          && s.len().saturating_mul(6) <= alloc_rem
        {
          if !s.is_empty() {
            let before = st.buf.len();
            write_escaped_text(s, st.buf);
            alloc_rem -= st.buf.len() - before;
          }
          continue;
        }
        straight_line_fallback(op, st, &mut alloc_rem)?;
      }
      other => straight_line_fallback(other, st, &mut alloc_rem)?,
    }
  }
  *alloc_rem_ref = alloc_rem;
  Ok(())
}
