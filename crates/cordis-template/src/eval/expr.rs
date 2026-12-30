use super::{EvalEnv, HostLookup, InlineSlots, NULL_VALUE, Props, STR_CMP_CHUNK, SlotVal, VmBudget, push_i64_str};
use crate::{
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BinOp, ExecProgram, ExprInstr, HostEntry, HostPostcardFn, MAX_EXPR_STACK, PropSchema, SimpleRef},
};
use cordis_spec::cmp_i64_f64;
use cordis_ssr::TemplateValue;
use std::{borrow::Cow, cmp::Ordering, collections::BTreeMap, fmt::Write as _, sync::Arc};

fn push_budgeted_str(out: &mut String, s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.charge_alloc(s.len(), sp).map(|()| out.push_str(s))
}

fn push_budgeted_fmt(out: &mut String, budget: &mut VmBudget, sp: SourceSpan, f: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  let before = out.len();
  f(out);
  budget.charge_alloc(out.len() - before, sp).inspect_err(|_| out.truncate(before))
}

pub(super) fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  let (mut out, mut stack) = (String::new(), vec![Ok((root, 0usize))]);
  let enter = |len: usize, d: usize, b: &mut VmBudget| -> Result<(), TemplateError> {
    b.check_depth(d + 1, sp)?;
    if (len as u64) > b.fuel_remaining { b.charge_fuel(len as u64, sp) } else { b.charge_alloc(if len > b.alloc_remaining { len } else { 1 }, sp) }
  };
  while let Some(item) = stack.pop() {
    budget.charge_fuel(1, sp)?;
    match item {
      Err(s) => push_budgeted_str(&mut out, s, budget, sp)?,
      Ok((v, d)) => match v {
        TemplateValue::Float(f) if f.is_finite() => push_budgeted_fmt(&mut out, budget, sp, |o| _ = write!(o, "{f}"))?,
        TemplateValue::Null | TemplateValue::Float(_) => push_budgeted_str(&mut out, "null", budget, sp)?,
        TemplateValue::Bool(b) => push_budgeted_str(&mut out, if *b { "true" } else { "false" }, budget, sp)?,
        TemplateValue::Int(n) => push_budgeted_fmt(&mut out, budget, sp, |o| push_i64_str(o, *n))?,
        TemplateValue::String(s) => push_budgeted_str(&mut out, s, budget, sp)?,
        TemplateValue::List(xs) => {
          enter(xs.len(), d, budget)?;
          out.push('[');
          stack.push(Err("]"));
          xs.iter().enumerate().rev().for_each(|(i, x)| _ = (stack.push(Ok((x, d + 1))), stack.extend((i > 0).then_some(Err(", ")))));
        }
        TemplateValue::Map(m) => {
          enter(m.len(), d, budget)?;
          out.push('{');
          stack.push(Err("}"));
          m.iter().enumerate().rev().for_each(|(i, (k, val))| _ = (stack.extend([Ok((val, d + 1)), Err(": "), Err(k)]), stack.extend((i > 0).then_some(Err(", ")))));
        }
      },
    }
  }
  Ok(out)
}

pub(super) fn fill_slot_table<'s>(dst: &mut [SlotVal<'s>], src: &'s [Option<Cow<'_, TemplateValue>>]) {
  dst.iter_mut().zip(src).filter_map(|(d, s)| s.as_ref().map(|v| (d, v))).for_each(|(d, v)| *d = SlotVal::Ref(v.as_ref()));
}

#[inline(never)]
pub(super) fn run_frontmatter<'a>(
  prog: &'a ExecProgram, fm_slots: u32, props: Props<'a>, prop_schema: Option<&'a PropSchema>, (nonce, require_nonce): (Option<&'a str>, bool), hosts: HostLookup<'_>, budget: &mut VmBudget,
) -> Result<InlineSlots<Option<Cow<'a, TemplateValue>>, 4>, TemplateError> {
  let (n, mut slots) = (fm_slots as usize, InlineSlots::new_with(fm_slots as usize, size_of::<usize>(), || None, budget, SourceSpan::default())?);
  for &(slot, prog_idx, sp_idx) in &prog.fm_bindings {
    let (sp, mut vi, mut vh) = (prog.span(sp_idx), [SlotVal::Empty; 16], Vec::new());
    let view = if n <= 16 { &mut vi[..n] } else { (vh.resize(n, SlotVal::Empty), &mut vh).1 };
    fill_slot_table(view, slots.as_slice());
    let val = eval_expr_prog(prog, prog_idx, &EvalEnv { props, prop_schema, slots: view, nonce, require_nonce }, hosts, budget, sp, false)?.into_cow_cloned(budget, sp)?;
    if let Some(c) = slots.as_mut_slice().get_mut(slot as usize) {
      *c = Some(val);
    }
  }
  Ok(slots)
}

#[cold]
pub(super) fn vm_err(kind: VmErrorKind, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(kind, sp)
}

#[cold]
fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
  vm_err(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {ty}")), sp)
}

#[inline(always)]
fn tv_field<'a>(v: &'a TemplateValue, field: &str, prog: &ExecProgram, span: u32) -> Result<SlotVal<'a>, TemplateError> {
  match v {
    TemplateValue::Map(m) => Ok(m.get(field).map_or(SlotVal::Empty, SlotVal::Ref)),
    TemplateValue::Null => Ok(SlotVal::Empty),
    TemplateValue::List(xs) if field == "length" => Ok(SlotVal::Int(xs.len() as i64)),
    TemplateValue::String(s) if field == "length" => Ok(SlotVal::Int(s.len() as i64)),
    other => Err(field_err(field, other.type_name(), prog.span(span))),
  }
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

pub(super) enum FastVal<'a, 'e> {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(Box<TemplateValue>),
}

impl<'a, 'e> FastVal<'a, 'e> {
  #[inline(always)]
  fn from_ref<'r>(v: &'r TemplateValue, wrap: impl FnOnce(&'r TemplateValue) -> Self) -> Self {
    match v {
      TemplateValue::Null => Self::Null,
      TemplateValue::Bool(b) => Self::Bool(*b),
      TemplateValue::Int(n) => Self::Int(*n),
      TemplateValue::Float(f) => Self::Float(*f),
      _ => wrap(v),
    }
  }
  #[inline]
  fn from_borrowed(v: &'a TemplateValue) -> Self {
    Self::from_ref(v, Self::Borrowed)
  }
  #[inline]
  pub(super) fn from_local(v: &'e TemplateValue) -> Self {
    Self::from_ref(v, Self::Local)
  }
  fn from_owned(v: TemplateValue) -> Self {
    match v {
      TemplateValue::Null | TemplateValue::Bool(_) | TemplateValue::Int(_) | TemplateValue::Float(_) => Self::from_ref(&v, |_| unreachable!()),
      other => Self::Owned(Box::new(other)),
    }
  }
  #[inline(always)]
  fn as_tv(&self) -> Option<&TemplateValue> {
    match self {
      Self::Borrowed(v) => Some(v),
      Self::Local(v) => Some(v),
      Self::Owned(v) => Some(v),
      _ => None,
    }
  }
  #[inline]
  pub(super) fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::Str(s) => !s.is_empty(),
      _ => self.as_tv().is_some_and(TemplateValue::is_truthy),
    }
  }
  pub(super) fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::Str(_) => "string",
      _ => self.as_tv().map_or("null", TemplateValue::type_name),
    }
  }
  #[inline]
  fn as_str(&self) -> Option<&str> {
    if let Self::Str(s) = self { Some(s) } else { self.as_tv().and_then(|v| if let TemplateValue::String(s) = v { Some(s.as_str()) } else { None }) }
  }
  #[inline(always)]
  fn scalar_tv(&self) -> TemplateValue {
    match *self {
      Self::Bool(b) => TemplateValue::Bool(b),
      Self::Int(n) => TemplateValue::Int(n),
      Self::Float(f) => TemplateValue::Float(f),
      _ => TemplateValue::Null,
    }
  }
  fn into_cow_cloned(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Local(v) => (budget.charge_alloc(v.alloc_weight_capped(budget.alloc_remaining), sp)?, Ok(Cow::Owned(v.clone()))).1,
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(*v)),
      Self::Str(s) => (budget.charge_alloc(s.len().max(1), sp)?, Ok(Cow::Owned(TemplateValue::String(s.to_owned())))).1,
      Self::Null => Ok(Cow::Borrowed(&NULL_VALUE)),
      scalar => Ok(Cow::Owned(scalar.scalar_tv())),
    }
  }
  #[inline]
  pub(super) fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    if let Self::Local(v) = self { Ok(Cow::Borrowed(v)) } else { self.into_cow_cloned(budget, sp) }
  }
  fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
    match self {
      Self::Owned(v) => Ok(*v),
      Self::Str(s) => (budget.charge_alloc(s.len().max(1), sp)?, Ok(TemplateValue::String(s.to_owned()))).1,
      other => match other.as_tv() {
        Some(v) => (budget.charge_alloc(v.alloc_weight_capped(budget.alloc_remaining), sp)?, Ok(v.clone())).1,
        None => (budget.charge_alloc(1, sp)?, Ok(other.scalar_tv())).1,
      },
    }
  }
  fn push_to_string_budgeted(&self, out: &mut String, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
    match self.fmt_kind() {
      FmtVal::Null => Ok(()),
      FmtVal::Scalar(s) | FmtVal::Str(s) => push_budgeted_str(out, s, budget, sp),
      FmtVal::Int(n) => push_budgeted_fmt(out, budget, sp, |o| push_i64_str(o, n)),
      FmtVal::Float(f) => push_budgeted_fmt(out, budget, sp, |o| _ = write!(o, "{}", TemplateValue::Float(f))),
      FmtVal::Compound(v) => format_compound_value(v, budget, sp).map(|s| out.push_str(&s)),
    }
  }
  #[inline(always)]
  pub(super) fn fmt_kind(&self) -> FmtVal<'_> {
    match self {
      Self::Null => FmtVal::Null,
      Self::Bool(b) => FmtVal::Scalar(if *b { "true" } else { "false" }),
      Self::Int(n) => FmtVal::Int(*n),
      Self::Float(f) => FmtVal::Float(*f),
      Self::Str(s) => FmtVal::Str(s),
      _ => match self.as_tv() {
        Some(TemplateValue::String(s)) => FmtVal::Str(s),
        Some(v @ (TemplateValue::List(_) | TemplateValue::Map(_))) => FmtVal::Compound(v),
        _ => FmtVal::Null,
      },
    }
  }
}

pub(super) enum FmtVal<'a> {
  Null,
  Scalar(&'static str),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Compound(&'a TemplateValue),
}

pub(super) fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Borrowed(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_borrowed)),
    FastVal::Local(TemplateValue::Map(m)) => Ok(m.get(field).map_or(FastVal::Null, FastVal::from_local)),
    FastVal::Null => Ok(FastVal::Null),
    FastVal::Owned(mut b) if matches!(b.as_ref(), TemplateValue::Map(_)) => {
      Ok(if let TemplateValue::Map(m) = b.as_mut() { m.remove(field).map_or(FastVal::Null, FastVal::from_owned) } else { FastVal::Null })
    }
    _ if field == "length" => match (val.as_str(), val.as_tv()) {
      (Some(s), _) => Ok(FastVal::Int(s.len() as i64)),
      (_, Some(TemplateValue::List(xs))) => Ok(FastVal::Int(xs.len() as i64)),
      _ => Err(field_err(field, val.type_name(), sp)),
    },
    o => Err(field_err(field, o.type_name(), sp)),
  }
}

fn fast_index<'a, 'e>(val: FastVal<'a, 'e>, idx: &FastVal<'_, '_>, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  match val {
    FastVal::Null => Ok(FastVal::Null),
    _ if matches!(val.as_tv(), Some(TemplateValue::List(_))) => {
      let FastVal::Int(i) = idx else { return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot index list with {}", idx.type_name())), sp)) };
      let u = usize::try_from(*i).ok();
      Ok(match val {
        FastVal::Borrowed(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_borrowed),
        FastVal::Local(TemplateValue::List(xs)) => u.and_then(|j| xs.get(j)).map_or(FastVal::Null, FastVal::from_local),
        FastVal::Owned(mut b) => {
          if let TemplateValue::List(xs) = b.as_mut() {
            u.filter(|&j| j < xs.len()).map_or(FastVal::Null, |j| FastVal::from_owned(xs.swap_remove(j)))
          } else {
            FastVal::Null
          }
        }
        _ => FastVal::Null,
      })
    }
    _ if matches!(val.as_tv(), Some(TemplateValue::Map(_))) => {
      fast_field(val, idx.as_str().ok_or_else(|| vm_err(VmErrorKind::TypeMismatch(format!("cannot index map with {}", idx.type_name())), sp))?, sp)
    }
    o => Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot index {}", o.type_name())), sp)),
  }
}

fn fast_eq(l: &FastVal<'_, '_>, r: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  if let (Some(a), Some(b)) = (l.as_str(), r.as_str()) {
    return Ok(a.len() == b.len() && eval_str_cmp(a, b, budget, sp)? == Ordering::Equal);
  }
  match (l, r) {
    (FastVal::Null, FastVal::Null) => Ok(true),
    (FastVal::Bool(a), FastVal::Bool(b)) => Ok(a == b),
    (FastVal::Int(a), FastVal::Int(b)) => Ok(a == b),
    (FastVal::Float(a), FastVal::Float(b)) => Ok(a == b),
    (FastVal::Int(a), FastVal::Float(b)) | (FastVal::Float(b), FastVal::Int(a)) => Ok(cmp_i64_f64(*a, *b) == Some(Ordering::Equal)),
    _ => l.as_tv().zip(r.as_tv()).map_or(Ok(false), |(a, b)| eval_value_eq(a, b, budget, sp)),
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
  let (instrs, static_fuel, max_depth, max_stack) = prog.expr_prog(prog_idx);
  if !precharged {
    budget.check_depth(max_depth as usize, sp)?;
    budget.charge_fuel(u64::from(static_fuel), sp)?;
  }
  match max_stack as usize {
    0..=16 => eval_expr_prog_with_stack(&mut [const { FastVal::Null }; 16], prog, instrs, env, hosts, budget, sp),
    n if n <= MAX_EXPR_STACK => (budget.charge_alloc(n, sp)?, eval_expr_prog_with_stack(&mut (0..n).map(|_| FastVal::Null).collect::<Vec<_>>(), prog, instrs, env, hosts, budget, sp)).1,
    _ => Err(vm_err(VmErrorKind::DepthExceeded { limit: MAX_EXPR_STACK }, sp)),
  }
}

fn eval_expr_prog_with_stack<'a, 'e>(
  stack: &mut [FastVal<'a, 'e>], prog: &'a ExecProgram, instrs: &[ExprInstr], env: &'e EvalEnv<'a, 'e>, hosts: HostLookup<'_>, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<FastVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  let (mut top, mut pc, slot_slice) = (0usize, 0usize, env.slots);
  while let Some(&instr) = instrs.get(pc) {
    match instr {
      ExprInstr::PushInt(n) => stack_push(stack, &mut top, FastVal::Int(n), sp)?,
      ExprInstr::PushFloat(f) => stack_push(stack, &mut top, FastVal::Float(f), sp)?,
      ExprInstr::PushBool(b) => stack_push(stack, &mut top, FastVal::Bool(b), sp)?,
      ExprInstr::PushNull => stack_push(stack, &mut top, FastVal::Null, sp)?,
      ExprInstr::PushStr(s) => stack_push(stack, &mut top, FastVal::Str(prog.pool_str(s)), sp)?,
      ExprInstr::PushConst(idx) => stack_push(stack, &mut top, FastVal::from_borrowed(prog.const_val(idx)), sp)?,
      ExprInstr::LoadLocal(slot) => stack_push(stack, &mut top, slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty).to_fast(), sp)?,
      ExprInstr::LoadLocalField(slot, fspan) => {
        let v = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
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
        map_top(stack, top, sp, |l| eval_bin_slow(op, l, r, budget, sp))?;
      }
      ExprInstr::BinIntImm(op, imm) => {
        let (slot, b) = (stack_top_mut(stack, top, sp)?, i64::from(imm));
        *slot = if let FastVal::Int(a) = *slot { eval_int_binop(op, a, b, sp)? } else { eval_bin_slow(op, std::mem::replace(slot, FastVal::Null), FastVal::Int(b), budget, sp)? };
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

#[inline(always)]
fn eval_int_binop<'a, 'e>(op: BinOp, a: i64, b: i64, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  let ae = |m: &str| vm_err(VmErrorKind::ArithmeticError(m.into()), sp);
  Ok(match op {
    BinOp::Add => FastVal::Int(a.checked_add(b).ok_or_else(|| ae("integer addition overflow"))?),
    BinOp::Sub => FastVal::Int(a.checked_sub(b).ok_or_else(|| ae("integer subtraction overflow"))?),
    BinOp::Mul => FastVal::Int(a.checked_mul(b).ok_or_else(|| ae("integer multiplication overflow"))?),
    BinOp::Div if b == 0 => return Err(ae("division by zero")),
    BinOp::Div => FastVal::Int(a.checked_div(b).ok_or_else(|| ae("integer division overflow"))?),
    BinOp::Mod if b == 0 => return Err(ae("modulo by zero")),
    BinOp::Mod => FastVal::Int(a.checked_rem(b).ok_or_else(|| ae("integer modulo overflow"))?),
    BinOp::Lt => FastVal::Bool(a < b),
    BinOp::Le => FastVal::Bool(a <= b),
    BinOp::Gt => FastVal::Bool(a > b),
    BinOp::Ge => FastVal::Bool(a >= b),
    BinOp::Eq => FastVal::Bool(a == b),
    BinOp::Ne => FastVal::Bool(a != b),
    BinOp::Or | BinOp::And => return Err(vm_err(VmErrorKind::TypeMismatch("invalid integer operator".into()), sp)),
  })
}

#[cold]
fn eval_bin_slow<'a, 'e>(op: BinOp, mut l: FastVal<'a, 'e>, r: FastVal<'a, 'e>, budget: &mut VmBudget, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  Ok(match op {
    BinOp::Eq | BinOp::Ne => FastVal::Bool(fast_eq(&l, &r, budget, sp)? ^ (op == BinOp::Ne)),
    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
      let ord = match (&l, &r) {
        (FastVal::Int(x), FastVal::Float(y)) => cmp_i64_f64(*x, *y),
        (FastVal::Float(x), FastVal::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
        (FastVal::Float(x), FastVal::Float(y)) => x.partial_cmp(y),
        _ => match (l.as_str(), r.as_str()) {
          (Some(x), Some(y)) => Some(eval_str_cmp(x, y, budget, sp)?),
          _ => return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", l.type_name(), r.type_name())), sp)),
        },
      };
      FastVal::Bool(ord.is_some_and(|o| {
        matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
      }))
    }
    BinOp::Add if l.as_str().is_some() || r.as_str().is_some() => {
      let min_len = l.as_str().map_or(0, str::len).saturating_add(r.as_str().map_or(0, str::len));
      if min_len > budget.alloc_remaining {
        budget.charge_alloc(min_len, sp)?;
      }
      let mut s = if let FastVal::Owned(ref mut b) = l
        && let TemplateValue::String(a) = b.as_mut()
      {
        (budget.charge_alloc(a.len(), sp)?, core::mem::take(a)).1
      } else {
        let cap = l.as_str().map_or(16, str::len).saturating_add(r.as_str().map_or(16, str::len)).min(budget.alloc_remaining);
        let mut buf = String::with_capacity(cap);
        (l.push_to_string_budgeted(&mut buf, budget, sp)?, buf).1
      };
      (r.push_to_string_budgeted(&mut s, budget, sp)?, FastVal::Owned(Box::new(TemplateValue::String(s)))).1
    }
    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
      let as_f64 = |v: &FastVal<'_, '_>| match *v {
        FastVal::Int(n) => Some(n as f64),
        FastVal::Float(f) => Some(f),
        _ => None,
      };
      let Some((x, y)) = as_f64(&l).zip(as_f64(&r)) else {
        let verb = [("add", BinOp::Add), ("subtract", BinOp::Sub), ("multiply", BinOp::Mul), ("divide", BinOp::Div)].iter().find_map(|&(s, k)| (k == op).then_some(s)).unwrap_or("compute modulo of");
        return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp));
      };
      FastVal::Float(match op {
        BinOp::Add => x + y,
        BinOp::Sub => x - y,
        BinOp::Mul => x * y,
        BinOp::Div | BinOp::Mod if y == 0.0 => return Err(vm_err(VmErrorKind::ArithmeticError(if op == BinOp::Div { "division by zero" } else { "modulo by zero" }.into()), sp)),
        BinOp::Div => x / y,
        _ => x % y,
      })
    }
    BinOp::Or | BinOp::And => return Err(vm_err(VmErrorKind::TypeMismatch("invalid binary operator".into()), sp)),
  })
}

fn eval_str_cmp(a: &str, b: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<Ordering, TemplateError> {
  let (ab, bb, mut off) = (a.as_bytes(), b.as_bytes(), 0usize);
  let min_len = ab.len().min(bb.len());
  while off < min_len {
    (off & 4095 == 0).then(|| budget.check_cancelled(sp)).transpose()?;
    budget.charge_fuel(1, sp)?;
    let end = (off + STR_CMP_CHUNK).min(min_len);
    match ab[off..end].cmp(&bb[off..end]) {
      Ordering::Equal => off = end,
      ord => return Ok(ord),
    }
  }
  Ok(ab.len().cmp(&bb.len()))
}

fn eval_value_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  let mut stack = vec![(left, right, budget.depth)];
  while let Some((l, r, depth)) = stack.pop() {
    let charge = |n: usize, b: &mut VmBudget| b.check_depth(depth.saturating_sub(b.depth) + 1, sp).and_then(|()| b.charge_fuel(n as u64, sp));
    match (l, r) {
      (TemplateValue::List(a), TemplateValue::List(b)) if a.len() != b.len() => return Ok(false),
      (TemplateValue::Map(a), TemplateValue::Map(b)) if a.len() != b.len() => return Ok(false),
      (TemplateValue::List(a), TemplateValue::List(b)) if !a.is_empty() => (charge(a.len(), budget)?, stack.extend(a.iter().zip(b).rev().map(|(x, y)| (x, y, depth + 1)))).1,
      (TemplateValue::Map(a), TemplateValue::Map(b)) if !a.is_empty() => {
        charge(a.len(), budget)?;
        for ((ka, va), (kb, vb)) in a.iter().zip(b) {
          if ka.len() != kb.len() || eval_str_cmp(ka, kb, budget, sp)? != Ordering::Equal {
            return Ok(false);
          }
          stack.push((va, vb, depth + 1));
        }
      }
      (TemplateValue::List(_), TemplateValue::List(_)) | (TemplateValue::Map(_), TemplateValue::Map(_)) => {}
      _ if !fast_eq(&FastVal::from_local(l), &FastVal::from_local(r), budget, sp)? => return Ok(false),
      _ => {}
    }
  }
  Ok(true)
}

fn map_postcard_alloc_err(
  e: cordis_integrity::codec::PostcardDecodeError, budget: &mut VmBudget, alloc_exceeded: bool, sp: SourceSpan, fallback: impl FnOnce(String) -> TemplateError,
) -> TemplateError {
  if matches!(e, cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. }) && alloc_exceeded {
    let _ = budget.alloc_exceeded(sp);
    vm_err(VmErrorKind::AllocationLimitExceeded { limit: budget.limits.max_allocations }, sp)
  } else {
    fallback(e.to_string())
  }
}

fn call_postcard_host(func: &HostPostcardFn, args: &[TemplateValue], max_payload_bytes: usize, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, with_encoded_postcard_bounded};
  let req_limit = max_payload_bytes.min(budget.alloc_remaining);
  let resp = with_encoded_postcard_bounded(args, req_limit, |encoded| {
    budget.charge_alloc(encoded.len(), sp)?;
    func(encoded).map_err(|m| vm_err(VmErrorKind::HostCallFailed(m), sp))
  })
  .map_err(|e| map_postcard_alloc_err(e, budget, budget.alloc_remaining < max_payload_bytes, sp, |m| vm_err(VmErrorKind::HostCallFailed(m), sp)))??;
  let resp_limit = max_payload_bytes.min(budget.alloc_remaining);
  if resp.len() > resp_limit {
    let err = PostcardDecodeError::PayloadTooLarge { actual: resp.len(), max: max_payload_bytes };
    return Err(map_postcard_alloc_err(err, budget, budget.alloc_remaining < max_payload_bytes, sp, |m| vm_err(VmErrorKind::HostCallFailed(m), sp)));
  }
  let max_depth = budget.limits.max_depth.saturating_sub(budget.depth).min(DEFAULT_MAX_POSTCARD_DEPTH);
  decode_postcard_with_limits::<TemplateValue>(&resp, resp_limit, max_depth).map_err(|e| match e {
    PostcardDecodeError::DepthExceeded { .. } => vm_err(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp),
    other => vm_err(VmErrorKind::HostCallFailed(other.to_string()), sp),
  })
}

pub(super) fn encode_slot_props(env: &EvalEnv<'_, '_>, budget: &mut VmBudget) -> Result<Arc<[u8]>, TemplateError> {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, PostcardDecodeError, with_encoded_postcard_bounded};
  let (sp, mut props, mut err) = (SourceSpan::default(), BTreeMap::new(), None);
  env.props.for_each_merged(env.prop_schema, |k, v| {
    if let Err(e) = budget.charge_fuel(1, sp).and_then(|()| budget.charge_alloc(size_of::<(&str, &TemplateValue)>(), sp)) {
      err = Some(e);
      return true;
    }
    props.insert(k, v);
    false
  });
  if let Some(e) = err {
    return Err(e);
  }
  if props.is_empty() {
    return Ok(Arc::from([]));
  }
  let max_bytes = DEFAULT_MAX_POSTCARD_BYTES.min(budget.alloc_remaining);
  with_encoded_postcard_bounded(&props, max_bytes, |bytes| {
    budget.charge_alloc(bytes.len(), sp)?;
    Ok::<Arc<[u8]>, TemplateError>(Arc::from(bytes))
  })
  .map_err(|e| {
    let over = matches!(e, PostcardDecodeError::PayloadTooLarge { actual, .. } if actual > budget.alloc_remaining);
    map_postcard_alloc_err(e, budget, over, sp, TemplateError::Codec)
  })?
}
