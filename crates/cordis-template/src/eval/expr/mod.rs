mod host;
mod val;

use self::{
  host::call_postcard_host,
  val::{eval_bin_slow, eval_int_binop, fast_index, field_err, tv_field},
};
pub(super) use self::{
  host::encode_slot_props,
  val::{FastVal, FmtVal, fast_field, format_compound_value, vm_err},
};
use super::{EvalEnv, HostLookup, InlineSlots, NULL_VALUE, Props, SlotVal, VmBudget};
use crate::{
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{ExecProgram, ExprInstr, HostEntry, MAX_EXPR_STACK, PropSchema, SimpleRef},
};
use cordis_ssr::TemplateValue;
use std::{borrow::Cow, collections::BTreeMap};

#[derive(Clone, Copy)]
enum ExprSlots<'e> {
  Table(&'e [SlotVal<'e>]),
  Frontmatter(&'e [Option<Cow<'e, TemplateValue>>]),
}

impl<'e> ExprSlots<'e> {
  #[inline(always)]
  fn get(self, slot: u32) -> SlotVal<'e> {
    match self {
      Self::Table(s) => s.get(slot as usize).copied().unwrap_or(SlotVal::Empty),
      Self::Frontmatter(s) => s.get(slot as usize).and_then(Option::as_deref).map_or(SlotVal::Empty, SlotVal::Ref),
    }
  }
}

pub(super) fn fill_slot_table<'s>(dst: &mut [SlotVal<'s>], src: &'s [Option<Cow<'_, TemplateValue>>]) {
  dst.iter_mut().zip(src).filter_map(|(d, s)| s.as_ref().map(|v| (d, v))).for_each(|(d, v)| *d = SlotVal::Ref(v.as_ref()));
}

#[inline(never)]
pub(super) fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, (nonce, require_nonce): (Option<&'a str>, bool), hosts: HostLookup<'_>, budget: &mut VmBudget,
) -> Result<InlineSlots<Option<Cow<'a, TemplateValue>>, 4>, TemplateError> {
  let mut slots = InlineSlots::new_with(fm_slots as usize, size_of::<Option<Cow<'a, TemplateValue>>>(), || None, budget, SourceSpan::default())?;
  let env = EvalEnv { props, prop_schema, slots: &[], nonce, require_nonce };
  for &(slot, prog_idx, sp_idx) in &prog.fm_bindings {
    let sp = prog.span(sp_idx);
    budget.charge_fuel(1, sp)?;
    let val = eval_expr_prog_inner(prog, prog_idx, (&env, ExprSlots::Frontmatter(slots.as_slice())), hosts, budget, sp, false)?.into_cow_cloned(budget, sp)?;
    if let Some(c) = slots.as_mut_slice().get_mut(slot as usize) {
      *c = Some(val);
    }
  }
  Ok(slots)
}

#[inline(always)]
pub(super) fn eval_simple_ref<'p, 'e, const EXTRA_FUEL: u64, const CHARGE: bool>(
  budget: &mut VmBudget, target: SimpleRef, prog: &'p ExecProgram, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>], span: u32,
) -> Result<SlotVal<'e>, TemplateError>
where
  'p: 'e,
{
  if CHARGE {
    let (d, f) = if matches!(target, SimpleRef::LocalField(..)) { (2, 2) } else { (1, 1) };
    if !budget.try_commit_batch(f + EXTRA_FUEL, 0, d) {
      let sp = prog.span(span);
      budget.check_depth(d, sp)?;
      budget.charge_fuel(f + EXTRA_FUEL, sp)?;
    }
  }
  match target {
    SimpleRef::Local(slot) => Ok(slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty)),
    SimpleRef::LocalField(slot, field_span) => match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
      SlotVal::Ref(v) => tv_field(v, prog.pool_str(field_span), prog, span),
      SlotVal::Empty => Ok(SlotVal::Empty),
      SlotVal::Int(_) => Err(field_err(prog.pool_str(field_span), "int", prog.span(span))),
    },
    SimpleRef::PropField(prop_id, check_props_key) => match env.get_prop_field(prop_id, prog, check_props_key) {
      (Some(pv), true) => {
        if CHARGE {
          let sp = prog.span(span);
          budget.check_depth(1, sp)?;
          budget.charge_fuel(1, sp)?;
        }
        tv_field(pv, prog.prop_name(prop_id), prog, span)
      }
      (Some(v), false) => Ok(SlotVal::Ref(v)),
      (None, _) => Ok(SlotVal::Empty),
    },
  }
}

#[inline(always)]
fn stack_push<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, val: FastVal<'a, 'e>, sp: SourceSpan) -> Result<(), TemplateError> {
  let Some(slot) = stack.get_mut(*top) else { return Err(vm_err(VmErrorKind::DepthExceeded { limit: stack.len().min(MAX_EXPR_STACK) }, sp)) };
  (*slot = val, *top += 1, Ok(())).2
}

#[inline(always)]
fn stack_top_mut<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan) -> Result<&'s mut FastVal<'a, 'e>, TemplateError> {
  let lim = stack.len().min(MAX_EXPR_STACK);
  top.checked_sub(1).and_then(|i| stack.get_mut(i)).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))
}

#[inline(always)]
fn stack_pop<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: &mut usize, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let slot = stack_top_mut(stack, *top, sp)?;
  (*top -= 1, Ok(std::mem::replace(slot, FastVal::Null))).1
}

#[inline(always)]
fn map_top<'a, 'e>(stack: &mut [FastVal<'a, 'e>], top: usize, sp: SourceSpan, f: impl FnOnce(FastVal<'a, 'e>) -> Result<FastVal<'a, 'e>, TemplateError>) -> Result<(), TemplateError> {
  let slot = stack_top_mut(stack, top, sp)?;
  let val = std::mem::replace(slot, FastVal::Null);
  (*slot = f(val)?, Ok(())).1
}

#[inline(always)]
fn stack_pop_slice<'a, 'e, 's>(stack: &'s mut [FastVal<'a, 'e>], top: &mut usize, n: usize, sp: SourceSpan) -> Result<&'s mut [FastVal<'a, 'e>], TemplateError> {
  let (lim, end) = (stack.len().min(MAX_EXPR_STACK), *top);
  let base = end.checked_sub(n).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))?;
  (*top = base, stack.get_mut(base..end).ok_or_else(|| vm_err(VmErrorKind::DepthExceeded { limit: lim }, sp))).1
}

fn drain_owned(slice: &mut [FastVal<'_, '_>], budget: &mut VmBudget, sp: SourceSpan) -> Result<Vec<TemplateValue>, TemplateError> {
  slice.iter_mut().map(|x| std::mem::replace(x, FastVal::Null).into_owned_budgeted(budget, sp)).collect()
}

pub(super) fn eval_expr_prog<'a, 'e>(
  prog: &'a ExecProgram, prog_idx: u32, env: &'e EvalEnv<'a, 'e>, hosts: HostLookup<'_>, budget: &mut VmBudget, sp: SourceSpan, precharged: bool,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  eval_expr_prog_inner(prog, prog_idx, (env, ExprSlots::Table(env.slots)), hosts, budget, sp, precharged)
}

fn eval_expr_prog_inner<'a, 'e>(
  prog: &'a ExecProgram, prog_idx: u32, env_slots: (&'e EvalEnv<'a, 'e>, ExprSlots<'e>), hosts: HostLookup<'_>, budget: &mut VmBudget, sp: SourceSpan, precharged: bool,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (instrs, static_fuel, max_depth, max_stack) = prog.expr_prog(prog_idx);
  if !precharged {
    budget.check_depth(max_depth as usize, sp)?;
    budget.charge_fuel(u64::from(static_fuel), sp)?;
  }
  match max_stack as usize {
    0..=4 => eval_expr_prog_with_stack(&mut [const { FastVal::Null }; 4], prog, instrs, env_slots, hosts, budget, sp),
    5..=16 => eval_expr_prog_with_stack(&mut [const { FastVal::Null }; 16], prog, instrs, env_slots, hosts, budget, sp),
    n if n <= MAX_EXPR_STACK => (budget.charge_alloc(n, sp)?, eval_expr_prog_with_stack(&mut (0..n).map(|_| FastVal::Null).collect::<Vec<_>>(), prog, instrs, env_slots, hosts, budget, sp)).1,
    _ => Err(vm_err(VmErrorKind::DepthExceeded { limit: MAX_EXPR_STACK }, sp)),
  }
}

fn eval_expr_prog_with_stack<'a, 'e>(
  stack: &mut [FastVal<'a, 'e>], prog: &'a ExecProgram, instrs: &[ExprInstr], (env, slots): (&'e EvalEnv<'a, 'e>, ExprSlots<'e>), hosts: HostLookup<'_>, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (mut top, mut pc) = (0usize, 0usize);
  while let Some(&instr) = instrs.get(pc) {
    match instr {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr(s) => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(s)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => stack_push(stack, &mut top, slots.get(slot).to_fast(), sp)?,
      ExprInstr::LoadLocalField(slot, fspan) => {
        let v = match slots.get(slot) {
          SlotVal::Ref(TemplateValue::Map(m)) => m.get(prog.pool_str(fspan)).map_or(FastVal::Null, FastVal::from_local),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => FastVal::Null,
          other => fast_field(other.to_fast(), prog.pool_str(fspan), sp)?,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadPropsMap => {
        let v = if let Some(v) = env.get_prop("props") {
          FastVal::from_borrowed(v)
        } else {
          let (mut total, limit, mut merged) = (1usize, budget.alloc_remaining, BTreeMap::new());
          env.props.for_each_merged(env.prop_schema, |k, v| {
            total = total.saturating_add(k.len().max(1)).saturating_add(v.alloc_weight_capped(limit.saturating_sub(total)));
            total > limit
          });
          budget.charge_alloc(total, sp)?;
          env.props.for_each_merged(env.prop_schema, |k, v| (merged.insert(k.to_owned(), v.clone()), false).1);
          FastVal::Owned(Box::new(TemplateValue::Map(merged)))
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::LoadCspNonce => {
        if env.nonce.is_none() && env.require_nonce {
          return Err(TemplateError::Render("missing CSP nonce for NoncePolicy::PerRequest".into()));
        }
        stack_push(stack, &mut top, env.nonce.map_or(FastVal::Null, FastVal::Str), sp)?;
      }
      ExprInstr::LoadPropField(prop_id, check_props_key) => {
        let v = match env.get_prop_field(prop_id, prog, check_props_key) {
          (Some(pv), true) => ((budget.check_depth(1, sp)?, budget.charge_fuel(1, sp)?), fast_field(FastVal::from_borrowed(pv), prog.prop_name(prop_id), sp)?).1,
          (Some(v), false) => FastVal::from_borrowed(v),
          (None, _) => FastVal::Null,
        };
        stack_push(stack, &mut top, v, sp)?;
      }
      ExprInstr::Field(fspan) => map_top(stack, top, sp, |base| fast_field(base, prog.pool_str(fspan), sp))?,
      ExprInstr::Index => {
        let idx = stack_pop(stack, &mut top, sp)?;
        map_top(stack, top, sp, |base| fast_index(base, &idx, sp))?;
      }
      ExprInstr::PropIndex => map_top(stack, top, sp, |idx| {
        if let Some(pv) = env.get_prop("props") {
          Ok(((budget.check_depth(1, sp)?, budget.charge_fuel(1, sp)?), fast_index(FastVal::from_borrowed(pv), &idx, sp)?).1)
        } else {
          let k = idx.as_str().ok_or_else(|| vm_err(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp))?;
          Ok(env.get_prop(k).map_or(FastVal::Null, FastVal::from_borrowed))
        }
      })?,
      ExprInstr::Not => map_top(stack, top, sp, |v| Ok(FastVal::Bool(!v.is_truthy())))?,
      ExprInstr::Neg => map_top(stack, top, sp, |v| match v {
        FastVal::Int(n) => Ok(FastVal::Int(n.checked_neg().ok_or_else(|| vm_err(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp))?)),
        FastVal::Float(f) => Ok(FastVal::Float(-f)),
        o => Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
      })?,
      ExprInstr::Bin(op) => {
        if top >= 2
          && let (FastVal::Int(a), FastVal::Int(b)) = (&stack[top - 2], &stack[top - 1])
        {
          (stack[top - 2], top, pc) = (eval_int_binop(op, *a, *b, sp)?, top - 1, pc + 1);
          continue;
        }
        let r = stack_pop(stack, &mut top, sp)?;
        map_top(stack, top, sp, |l| eval_bin_slow(op, l, &r, budget, sp))?;
      }
      ExprInstr::BinIntImm(op, imm) => {
        let (slot, b) = (stack_top_mut(stack, top, sp)?, i64::from(imm));
        *slot = if let FastVal::Int(a) = *slot { eval_int_binop(op, a, b, sp)? } else { eval_bin_slow(op, std::mem::replace(slot, FastVal::Null), &FastVal::Int(b), budget, sp)? };
      }
      ExprInstr::JumpIfFalse(target) => {
        let cond = if top > 0
          && let FastVal::Bool(b) = stack[top - 1]
        {
          (top -= 1, b).1
        } else {
          stack_pop(stack, &mut top, sp)?.is_truthy()
        };
        if !cond {
          pc = target as usize;
          continue;
        }
      }
      ExprInstr::ShortCircuit(is_or, target) => {
        let slot = stack_top_mut(stack, top, sp)?;
        if (if let FastVal::Bool(b) = *slot { b } else { slot.is_truthy() }) == is_or {
          pc = target as usize;
          continue;
        }
        (*slot, top) = (FastVal::Null, top - 1);
      }
      ExprInstr::Jump(target) => {
        pc = target as usize;
        continue;
      }
      ExprInstr::BranchGuard(fuel, max_depth) => _ = (budget.check_depth(max_depth as usize, sp)?, budget.charge_fuel(u64::from(fuel), sp)?),
      ExprInstr::CheckHost(nspan) => {
        let name = (budget.check_cancelled(sp)?, prog.pool_str(nspan)).1;
        hosts.contains_key(name).then_some(()).ok_or_else(|| vm_err(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?;
      }
      ExprInstr::Call(nspan, argc) => {
        let (name, n) = (prog.pool_str(nspan), argc as usize);
        let (entry, args_slice) = (hosts.get(name).ok_or_else(|| vm_err(VmErrorKind::UnknownHostFunction(name.to_owned()), sp))?, stack_pop_slice(stack, &mut top, n, sp)?);
        let out = match entry {
          HostEntry::Slice(func) if n == 0 => func(&[]).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp)),
          HostEntry::Slice(func) if n == 1 => {
            func(std::slice::from_ref(std::mem::replace(&mut args_slice[0], FastVal::Null).into_cow_budgeted(budget, sp)?.as_ref())).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))
          }
          HostEntry::Slice(func) => (budget.charge_alloc(n, sp)?, func(&drain_owned(args_slice, budget, sp)?).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))).1,
          HostEntry::Ref(func) if n == 0 => func(&[]).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp)),
          HostEntry::Ref(func) if n <= 8 => {
            let mut vals = [const { Cow::Borrowed(&NULL_VALUE) }; 8];
            for (dst, item) in vals.iter_mut().zip(args_slice) {
              *dst = std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)?;
            }
            let refs: [&TemplateValue; 8] = std::array::from_fn(|i| vals[i].as_ref());
            func(&refs[..n]).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))
          }
          HostEntry::Ref(func) => {
            let vals = (budget.charge_alloc(n, sp)?, args_slice.iter_mut().map(|item| std::mem::replace(item, FastVal::Null).into_cow_budgeted(budget, sp)).collect::<Result<Vec<_>, _>>()?).1;
            func(&vals.iter().map(Cow::as_ref).collect::<Vec<_>>()).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))
          }
          HostEntry::Postcard { func, max_payload_bytes } => {
            let owned = if n == 0 { Vec::new() } else { (budget.charge_alloc(n, sp)?, drain_owned(args_slice, budget, sp)?).1 };
            call_postcard_host(func, &owned, *max_payload_bytes, budget, sp)
          }
        }?;
        budget.check_cancelled(sp)?;
        budget.charge_alloc(out.alloc_weight_capped(budget.alloc_remaining), sp)?;
        stack_push(stack, &mut top, FastVal::from_owned(out), sp)?;
      }
      ExprInstr::MakeList(count) => {
        let items = (budget.charge_alloc((count as usize).max(1), sp)?, stack_pop_slice(stack, &mut top, count as usize, sp)?).1;
        let out = drain_owned(items, budget, sp)?;
        stack_push(stack, &mut top, FastVal::Owned(Box::new(TemplateValue::List(out))), sp)?;
      }
      ExprInstr::OobErr(id) => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
      ExprInstr::StackOverflowErr => return Err(vm_err(VmErrorKind::DepthExceeded { limit: MAX_EXPR_STACK }, sp)),
    }
    pc += 1;
  }
  Ok(stack.first_mut().map_or(FastVal::Null, |slot| std::mem::replace(slot, FastVal::Null)))
}
