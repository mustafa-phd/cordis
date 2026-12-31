use super::super::{
  EvalEnv, HostLookup, SlotVal, VmBudget,
  expr::{eval_expr_prog, eval_simple_ref},
  html::{HtmlOut, slot_field_truthy_slow, write_escaped_fast, write_fast_val, write_guarded_simple, write_i64, write_null, write_raw_charged, write_slot_field_slow, write_str_ctx, write_val},
};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{EscapeContext, ExecOp, ExecProgram, GuardedExec, GuardedTarget, SimpleRef},
};
use cordis_ssr::TemplateValue;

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

#[inline]
pub(super) fn exec_straight_line(ops: &[ExecOp], st: &mut StraightLine<'_, '_>) -> Result<(), TemplateError> {
  let lctx = LeafCtx { prog: st.prog, env: st.env, hosts: st.hosts, raw_attr: false };
  for &op in ops {
    exec_leaf_op::<true>(op, lctx, st.budget, st.buf, st.tag_has_nonce)?;
  }
  Ok(())
}
