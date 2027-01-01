use super::super::{NULL_VALUE, STR_CMP_CHUNK, SlotVal, VmBudget, push_i64_str};
use crate::{
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BinOp, ExecProgram},
};
use cordis_spec::cmp_i64_f64;
use cordis_ssr::TemplateValue;
use std::{borrow::Cow, cmp::Ordering, fmt::Write as _};

#[cold]
pub(in super::super) fn vm_err(kind: VmErrorKind, sp: SourceSpan) -> TemplateError {
  TemplateError::vm(kind, sp)
}

#[cold]
pub(super) fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
  vm_err(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {ty}")), sp)
}

#[inline(always)]
pub(super) fn tv_field<'a>(v: &'a TemplateValue, field: &str, prog: &ExecProgram, span: u32) -> Result<SlotVal<'a>, TemplateError> {
  match v {
    TemplateValue::Map(m) => Ok(m.get(field).map_or(SlotVal::Empty, SlotVal::Ref)),
    TemplateValue::Null => Ok(SlotVal::Empty),
    TemplateValue::List(xs) if field == "length" => Ok(SlotVal::Int(xs.len() as i64)),
    TemplateValue::String(s) if field == "length" => Ok(SlotVal::Int(s.len() as i64)),
    other => Err(field_err(field, other.type_name(), prog.span(span))),
  }
}

pub(in super::super) fn push_budgeted_str<const CHARGE_OUT: bool>(out: &mut String, s: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<(), TemplateError> {
  budget.charge_alloc(s.len(), sp)?;
  if CHARGE_OUT {
    budget.charge_output(s.len(), sp)?;
  }
  out.push_str(s);
  Ok(())
}

fn push_budgeted_fmt<const CHARGE_OUT: bool>(out: &mut String, budget: &mut VmBudget, sp: SourceSpan, f: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  let before = out.len();
  f(out);
  let written = out.len() - before;
  budget.charge_alloc(written, sp).and_then(|()| if CHARGE_OUT { budget.charge_output(written, sp) } else { Ok(()) }).inspect_err(|_| out.truncate(before))
}

pub(in super::super) fn write_compound_value<const CHARGE_OUT: bool>(
  root: &TemplateValue, out: &mut String, budget: &mut VmBudget, sp: SourceSpan, mut emit_str: impl FnMut(&mut String, &str, &mut VmBudget, SourceSpan) -> Result<(), TemplateError>,
) -> Result<(), TemplateError> {
  enum Frame<'a> {
    List(std::slice::Iter<'a, TemplateValue>, bool),
    Map(std::collections::btree_map::Iter<'a, String, TemplateValue>, bool),
  }
  let before = out.len();
  let mut stack = Vec::new();
  let mut cur = Some(root);
  let res = (|| {
    let open_compound = |out: &mut String, budget: &mut VmBudget, depth: usize, len: usize, per_item: usize, empty: &str, open: &str| -> Result<bool, TemplateError> {
      budget.check_depth(depth, sp)?;
      if (len as u64) > budget.fuel_remaining {
        return budget.charge_fuel(len as u64, sp).map(|()| false);
      }
      let min_bytes = if len == 0 { 2 } else { len.saturating_mul(per_item) };
      if min_bytes > budget.alloc_remaining {
        return budget.charge_alloc(min_bytes, sp).map(|()| false);
      }
      if CHARGE_OUT && min_bytes > budget.output_remaining {
        return budget.charge_output(min_bytes, sp).map(|()| false);
      }
      push_budgeted_str::<CHARGE_OUT>(out, if len == 0 { empty } else { open }, budget, sp)?;
      Ok(len > 0)
    };
    let write_sep = |out: &mut String, budget: &mut VmBudget, first: &mut bool| -> Result<(), TemplateError> {
      if *first {
        *first = false;
        Ok(())
      } else {
        push_budgeted_str::<CHARGE_OUT>(out, ", ", budget, sp)
      }
    };
    loop {
      if let Some(v) = cur.take() {
        budget.charge_fuel(1, sp)?;
        match v {
          TemplateValue::Float(f) if f.is_finite() => push_budgeted_fmt::<CHARGE_OUT>(out, budget, sp, |o| _ = write!(o, "{f}"))?,
          TemplateValue::Null | TemplateValue::Float(_) => push_budgeted_str::<CHARGE_OUT>(out, "null", budget, sp)?,
          TemplateValue::Bool(b) => push_budgeted_str::<CHARGE_OUT>(out, if *b { "true" } else { "false" }, budget, sp)?,
          TemplateValue::Int(n) => push_budgeted_fmt::<CHARGE_OUT>(out, budget, sp, |o| push_i64_str(o, *n))?,
          TemplateValue::String(s) => emit_str(out, s, budget, sp)?,
          TemplateValue::List(xs) => {
            if open_compound(out, budget, stack.len() + 1, xs.len(), 2, "[]", "[")? {
              stack.push(Frame::List(xs.iter(), true));
            }
          }
          TemplateValue::Map(m) => {
            if open_compound(out, budget, stack.len() + 1, m.len(), 4, "{}", "{")? {
              stack.push(Frame::Map(m.iter(), true));
            }
          }
        }
        continue;
      }
      match stack.last_mut() {
        Some(Frame::List(it, first)) => {
          if let Some(next) = it.next() {
            write_sep(out, budget, first)?;
            cur = Some(next);
          } else {
            stack.pop();
            push_budgeted_str::<CHARGE_OUT>(out, "]", budget, sp)?;
          }
        }
        Some(Frame::Map(it, first)) => {
          if let Some((k, next)) = it.next() {
            write_sep(out, budget, first)?;
            emit_str(out, k, budget, sp)?;
            push_budgeted_str::<CHARGE_OUT>(out, ": ", budget, sp)?;
            cur = Some(next);
          } else {
            stack.pop();
            push_budgeted_str::<CHARGE_OUT>(out, "}", budget, sp)?;
          }
        }
        None => return Ok(()),
      }
    }
  })();
  res.inspect_err(|_| out.truncate(before))
}

pub(in super::super) enum FastVal<'a, 'e> {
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
  pub(super) fn from_borrowed(v: &'a TemplateValue) -> Self {
    Self::from_ref(v, Self::Borrowed)
  }
  #[inline]
  pub(in super::super) fn from_local(v: &'e TemplateValue) -> Self {
    Self::from_ref(v, Self::Local)
  }
  pub(super) fn from_owned(v: TemplateValue) -> Self {
    match v {
      TemplateValue::Null | TemplateValue::Bool(_) | TemplateValue::Int(_) | TemplateValue::Float(_) => Self::from_ref(&v, |_| unreachable!()),
      other => Self::Owned(Box::new(other)),
    }
  }
  #[inline(always)]
  fn as_tv(&self) -> Option<&TemplateValue> {
    match self {
      &Self::Borrowed(&ref v) | &Self::Local(&ref v) => Some(v),
      Self::Owned(v) => Some(v),
      _ => None,
    }
  }
  #[inline]
  pub(in super::super) fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::Str(s) => !s.is_empty(),
      _ => self.as_tv().is_some_and(TemplateValue::is_truthy),
    }
  }
  pub(in super::super) fn type_name(&self) -> &'static str {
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
  pub(super) fn as_str(&self) -> Option<&str> {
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
  pub(super) fn into_cow_cloned(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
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
  pub(in super::super) fn into_cow_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'a: 'e,
  {
    if let Self::Local(v) = self { Ok(Cow::Borrowed(v)) } else { self.into_cow_cloned(budget, sp) }
  }
  pub(super) fn into_owned_budgeted(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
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
      FmtVal::Scalar(s) | FmtVal::Str(s) => push_budgeted_str::<false>(out, s, budget, sp),
      FmtVal::Int(n) => push_budgeted_fmt::<false>(out, budget, sp, |o| push_i64_str(o, n)),
      FmtVal::Float(f) => push_budgeted_fmt::<false>(out, budget, sp, |o| _ = write!(o, "{}", TemplateValue::Float(f))),
      FmtVal::Compound(v) => write_compound_value::<false>(v, out, budget, sp, push_budgeted_str::<false>),
    }
  }
  #[inline(always)]
  pub(in super::super) fn fmt_kind(&self) -> FmtVal<'_> {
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

pub(in super::super) enum FmtVal<'a> {
  Null,
  Scalar(&'static str),
  Int(i64),
  Float(f64),
  Str(&'a str),
  Compound(&'a TemplateValue),
}

pub(in super::super) fn fast_field<'a, 'e>(val: FastVal<'a, 'e>, field: &str, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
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

pub(super) fn fast_index<'a, 'e>(val: FastVal<'a, 'e>, idx: &FastVal<'_, '_>, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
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
pub(super) fn eval_int_binop<'a, 'e>(op: BinOp, a: i64, b: i64, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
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
pub(super) fn eval_bin_slow<'a, 'e>(op: BinOp, mut l: FastVal<'a, 'e>, r: &FastVal<'a, 'e>, budget: &mut VmBudget, sp: SourceSpan) -> Result<FastVal<'a, 'e>, TemplateError> {
  Ok(match op {
    BinOp::Eq | BinOp::Ne => FastVal::Bool(fast_eq(&l, r, budget, sp)? ^ (op == BinOp::Ne)),
    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
      let ord = match (&l, r) {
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
      let Some((x, y)) = as_f64(&l).zip(as_f64(r)) else {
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
  const ENTRY_BYTES: usize = size_of::<(&TemplateValue, &TemplateValue, usize)>();
  let mut stack = vec![(left, right, budget.depth)];
  while let Some((l, r, depth)) = stack.pop() {
    let charge =
      |n: usize, b: &mut VmBudget| b.check_depth(depth.saturating_sub(b.depth) + 1, sp).and_then(|()| b.charge_fuel(n as u64, sp)).and_then(|()| b.charge_alloc(n.saturating_mul(ENTRY_BYTES), sp));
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
