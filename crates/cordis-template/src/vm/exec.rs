use std::collections::HashMap;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

use super::ops::{compare_values, numeric_binop, resolve_borrowed_field, values_equal};
use super::runtime::VmBudget;
use super::stack::{LocalEnv, OperandStack, StackValue, TrackedValue};
use super::types::{BytecodeChunk, HostRegistry, Op};

pub(super) enum VmLocals<'a> {
    Owned(Vec<TrackedValue>),
    Borrowed(&'a [TemplateValue]),
    Env(&'a LocalEnv<'a>),
}

pub(super) struct Vm<'c, 'a, 's, 'b> {
    pub(super) chunk: &'c BytecodeChunk,
    pub(super) locals: VmLocals<'a>,
    pub(super) stack: &'s mut OperandStack<'a>,
    pub(super) hosts: &'c HostRegistry,
    pub(super) budget: &'b mut VmBudget,
}

impl<'c, 'a, 's, 'b> Vm<'c, 'a, 's, 'b> {
    pub(super) fn new(
        chunk: &'c BytecodeChunk,
        locals: VmLocals<'a>,
        stack: &'s mut OperandStack<'a>,
        hosts: &'c HostRegistry,
        budget: &'b mut VmBudget,
    ) -> Self {
        Self {
            chunk,
            locals,
            stack,
            hosts,
            budget,
        }
    }

    #[inline]
    pub(super) fn remaining_alloc_budget(&self) -> usize {
        self.budget.remaining_allocations()
    }

    #[inline]
    pub(super) fn charge_alloc(
        &mut self,
        units: usize,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        self.budget.charge_alloc(units, span)
    }

    #[inline]
    pub(super) fn charge_value_weight(
        &mut self,
        val: &TemplateValue,
        span: SourceSpan,
    ) -> Result<usize, TemplateError> {
        let remaining = self.remaining_alloc_budget();
        let weight = val.alloc_weight_capped(remaining);
        self.charge_alloc(weight, span)?;
        Ok(weight)
    }

    #[inline]
    pub(super) fn stack_value_weight_capped(&self, sv: &StackValue<'a>) -> usize {
        match sv {
            StackValue::Owned(tracked) => tracked.weight,
            StackValue::Borrowed(val) => val.alloc_weight_capped(self.remaining_alloc_budget()),
        }
    }

    #[inline]
    pub(super) fn materialize(
        &mut self,
        sv: StackValue<'a>,
        span: SourceSpan,
    ) -> Result<TrackedValue, TemplateError> {
        match sv {
            StackValue::Owned(tracked) => Ok(tracked),
            StackValue::Borrowed(val_ref) => {
                let weight = self.charge_value_weight(val_ref, span)?;
                Ok(TrackedValue {
                    value: val_ref.clone(),
                    weight,
                })
            }
        }
    }

    #[inline]
    pub(super) fn push(
        &mut self,
        val: StackValue<'a>,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        let max_depth = self.budget.limits().max_depth;
        if self.stack.len() >= max_depth {
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded { limit: max_depth },
                span,
            ));
        }
        self.stack.push(val);
        Ok(())
    }

    #[inline]
    pub(super) fn pop(&mut self, span: SourceSpan) -> Result<StackValue<'a>, TemplateError> {
        self.stack.pop().ok_or_else(|| {
            TemplateError::vm(
                VmErrorKind::InvalidBytecode("operand stack underflow".to_owned()),
                span,
            )
        })
    }

    pub(super) fn run(&mut self) -> Result<(), TemplateError> {
        let mut pc = 0usize;
        while pc < self.chunk.ops.len() {
            let span = self.chunk.spans.get(pc).copied().unwrap_or_default();
            self.budget.consume_fuel(span)?;

            let op = &self.chunk.ops[pc];
            pc += 1;

            match *op {
                Op::LoadConst(idx) => {
                    let const_ref =
                        self.chunk.constants.get(usize::from(idx)).ok_or_else(|| {
                            TemplateError::vm(
                                VmErrorKind::InvalidBytecode(format!(
                                    "constant index {idx} out of bounds"
                                )),
                                span,
                            )
                        })?;
                    let weight = self.charge_value_weight(const_ref, span)?;
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: const_ref.clone(),
                            weight,
                        }),
                        span,
                    )?;
                }
                Op::LoadLocal(slot) => {
                    let idx = usize::from(slot);
                    match &self.locals {
                        VmLocals::Owned(locals) => {
                            let entry = locals.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            let weight = entry.weight;
                            self.charge_alloc(weight, span)?;
                            let VmLocals::Owned(locals) = &self.locals else {
                                unreachable!()
                            };
                            let value = locals[idx].value.clone();
                            self.push(StackValue::Owned(TrackedValue { value, weight }), span)?;
                        }
                        VmLocals::Borrowed(locals) => {
                            let val_ref = locals.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            self.push(StackValue::Borrowed(val_ref), span)?;
                        }
                        VmLocals::Env(env) => {
                            let val_ref = env.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            self.push(StackValue::Borrowed(val_ref), span)?;
                        }
                    }
                }
                Op::LoadLocalField { slot, name_const } => {
                    let field = match self.chunk.constants.get(usize::from(name_const)) {
                        Some(TemplateValue::String(s)) => s.as_str(),
                        _ => {
                            return Err(TemplateError::vm(
                                VmErrorKind::InvalidBytecode("invalid field constant".to_owned()),
                                span,
                            ));
                        }
                    };
                    let idx = usize::from(slot);
                    match &self.locals {
                        VmLocals::Borrowed(locals) => {
                            let target = locals.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            let sv = resolve_borrowed_field(target, field, span)?;
                            self.push(sv, span)?;
                        }
                        VmLocals::Env(env) => {
                            let target = env.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            let sv = resolve_borrowed_field(target, field, span)?;
                            self.push(sv, span)?;
                        }
                        VmLocals::Owned(locals) => {
                            let remaining = self.remaining_alloc_budget();
                            let target = &locals
                                .get(idx)
                                .ok_or_else(|| {
                                    TemplateError::vm(
                                        VmErrorKind::InvalidBytecode(format!(
                                            "local slot {slot} out of bounds"
                                        )),
                                        span,
                                    )
                                })?
                                .value;
                            let tracked = match target {
                                TemplateValue::Map(map) => {
                                    if let Some(val_ref) = map.get(field) {
                                        let weight = val_ref.alloc_weight_capped(remaining);
                                        if weight > remaining {
                                            return Err(TemplateError::vm(
                                                VmErrorKind::AllocationLimitExceeded {
                                                    limit: self.budget.limits().max_allocations,
                                                },
                                                span,
                                            ));
                                        }
                                        let cloned = val_ref.clone();
                                        self.charge_alloc(weight, span)?;
                                        TrackedValue {
                                            value: cloned,
                                            weight,
                                        }
                                    } else {
                                        self.charge_alloc(1, span)?;
                                        TrackedValue::scalar(TemplateValue::Null)
                                    }
                                }
                                TemplateValue::List(list) if field == "length" => {
                                    let len = list.len() as i64;
                                    self.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Int(len))
                                }
                                TemplateValue::String(s) if field == "length" => {
                                    let len = s.len() as i64;
                                    self.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Int(len))
                                }
                                TemplateValue::Null => {
                                    self.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Null)
                                }
                                other => {
                                    let type_name = other.type_name();
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot access field `{field}` on {type_name}"
                                        )),
                                        span,
                                    ));
                                }
                            };
                            self.push(StackValue::Owned(tracked), span)?;
                        }
                    }
                }
                Op::StoreLocal(slot) => {
                    let sv = self.pop(span)?;
                    let idx = usize::from(slot);
                    if !matches!(self.locals, VmLocals::Owned(_)) {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode(
                                "StoreLocal is not allowed on read-only borrowed locals".to_owned(),
                            ),
                            span,
                        ));
                    }
                    let val = self.materialize(sv, span)?;
                    let VmLocals::Owned(locals) = &mut self.locals else {
                        unreachable!()
                    };
                    if idx >= locals.len() {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode(format!(
                                "local slot {slot} out of bounds"
                            )),
                            span,
                        ));
                    }
                    locals[idx] = val;
                }
                Op::Pop => {
                    self.pop(span)?;
                }
                Op::BuildList(count) => {
                    let n = usize::from(count);
                    self.charge_alloc(n.max(1), span)?;
                    if self.stack.len() < n {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode("stack underflow in BuildList".to_owned()),
                            span,
                        ));
                    }
                    let popped = self.stack.pop_n(n);
                    let mut total_weight = 1usize;
                    let mut items = Vec::with_capacity(n);
                    for sv in popped {
                        let tracked = self.materialize(sv, span)?;
                        total_weight = total_weight.saturating_add(tracked.weight);
                        items.push(tracked.value);
                    }
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: TemplateValue::List(items),
                            weight: total_weight,
                        }),
                        span,
                    )?;
                }
                Op::BuildMap(count) => {
                    let n = usize::from(count);
                    self.charge_alloc((n * 2).max(1), span)?;
                    if self.stack.len() < n * 2 {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode("stack underflow in BuildMap".to_owned()),
                            span,
                        ));
                    }
                    let popped = self.stack.pop_n(n * 2);
                    let mut total_weight = 1usize;
                    let mut map = HashMap::with_capacity(n);
                    let mut iter = popped.into_iter();
                    for _ in 0..n {
                        let k_sv = iter.next().unwrap();
                        let v_sv = iter.next().unwrap();
                        let k_tracked = self.materialize(k_sv, span)?;
                        let v_tracked = self.materialize(v_sv, span)?;
                        let k = match k_tracked.value {
                            TemplateValue::String(s) => s,
                            other => {
                                self.charge_alloc(k_tracked.weight, span)?;
                                other.to_display_string()
                            }
                        };
                        total_weight = total_weight
                            .saturating_add(k.len().max(1))
                            .saturating_add(v_tracked.weight);
                        map.insert(k, v_tracked.value);
                    }
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: TemplateValue::Map(map),
                            weight: total_weight,
                        }),
                        span,
                    )?;
                }
                Op::GetField(name_const) => {
                    let target = self.pop(span)?;
                    let field = match self.chunk.constants.get(usize::from(name_const)) {
                        Some(TemplateValue::String(s)) => s.as_str(),
                        _ => {
                            return Err(TemplateError::vm(
                                VmErrorKind::InvalidBytecode("invalid field constant".to_owned()),
                                span,
                            ));
                        }
                    };
                    let sv = match target {
                        StackValue::Borrowed(target_ref) => {
                            resolve_borrowed_field(target_ref, field, span)?
                        }
                        StackValue::Owned(target) => {
                            let weight_cap = self.budget.limits().max_allocations;
                            let tracked = match target.value {
                                TemplateValue::Map(mut map) => {
                                    if let Some(val) = map.remove(field) {
                                        let weight = val.alloc_weight_capped(weight_cap);
                                        TrackedValue { value: val, weight }
                                    } else {
                                        TrackedValue::scalar(TemplateValue::Null)
                                    }
                                }
                                TemplateValue::List(list) if field == "length" => {
                                    TrackedValue::scalar(TemplateValue::Int(list.len() as i64))
                                }
                                TemplateValue::String(s) if field == "length" => {
                                    TrackedValue::scalar(TemplateValue::Int(s.len() as i64))
                                }
                                TemplateValue::Null => TrackedValue::scalar(TemplateValue::Null),
                                other => {
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot access field `{field}` on {}",
                                            other.type_name()
                                        )),
                                        span,
                                    ));
                                }
                            };
                            StackValue::Owned(tracked)
                        }
                    };
                    self.push(sv, span)?;
                }
                Op::GetIndex => {
                    let index = self.pop(span)?;
                    let target = self.pop(span)?;
                    let sv = match target {
                        StackValue::Borrowed(target_ref) => match (target_ref, index.as_ref()) {
                            (TemplateValue::List(list), TemplateValue::Int(i)) => {
                                if *i >= 0 && (*i as usize) < list.len() {
                                    StackValue::Borrowed(&list[*i as usize])
                                } else {
                                    StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))
                                }
                            }
                            (TemplateValue::Map(map), TemplateValue::String(key)) => {
                                if let Some(val_ref) = map.get(key.as_str()) {
                                    StackValue::Borrowed(val_ref)
                                } else {
                                    StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))
                                }
                            }
                            (TemplateValue::Null, _) => {
                                StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))
                            }
                            (t, idx) => {
                                return Err(TemplateError::vm(
                                    VmErrorKind::TypeMismatch(format!(
                                        "cannot index {} with {}",
                                        t.type_name(),
                                        idx.type_name()
                                    )),
                                    span,
                                ));
                            }
                        },
                        StackValue::Owned(target) => {
                            let weight_cap = self.budget.limits().max_allocations;
                            let tracked = match (target.value, index.as_ref()) {
                                (TemplateValue::List(mut list), TemplateValue::Int(i)) => {
                                    if *i >= 0 && (*i as usize) < list.len() {
                                        let val = list.swap_remove(*i as usize);
                                        let weight = val.alloc_weight_capped(weight_cap);
                                        TrackedValue { value: val, weight }
                                    } else {
                                        TrackedValue::scalar(TemplateValue::Null)
                                    }
                                }
                                (TemplateValue::Map(mut map), TemplateValue::String(key)) => {
                                    if let Some(val) = map.remove(key.as_str()) {
                                        let weight = val.alloc_weight_capped(weight_cap);
                                        TrackedValue { value: val, weight }
                                    } else {
                                        TrackedValue::scalar(TemplateValue::Null)
                                    }
                                }
                                (TemplateValue::Null, _) => {
                                    TrackedValue::scalar(TemplateValue::Null)
                                }
                                (t, idx) => {
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot index {} with {}",
                                            t.type_name(),
                                            idx.type_name()
                                        )),
                                        span,
                                    ));
                                }
                            };
                            StackValue::Owned(tracked)
                        }
                    };
                    self.push(sv, span)?;
                }
                Op::Add => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Int(a.wrapping_add(*b)))
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + b))
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(*a as f64 + b))
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + *b as f64))
                        }
                        (TemplateValue::String(a_str), _) => {
                            let pre_charge = a_str
                                .len()
                                .saturating_add(self.stack_value_weight_capped(&rhs));
                            self.charge_alloc(pre_charge, span)?;
                            let mut a = match lhs {
                                StackValue::Owned(TrackedValue {
                                    value: TemplateValue::String(s),
                                    ..
                                }) => s,
                                StackValue::Borrowed(TemplateValue::String(s)) => s.clone(),
                                _ => unreachable!(),
                            };
                            match rhs.as_ref() {
                                TemplateValue::String(bs) => {
                                    let actual = a.len().saturating_add(bs.len());
                                    if actual > pre_charge {
                                        self.charge_alloc(actual - pre_charge, span)?;
                                    }
                                    a.push_str(bs);
                                }
                                other => {
                                    let bs = other.to_display_string();
                                    let actual = a.len().saturating_add(bs.len());
                                    if actual > pre_charge {
                                        self.charge_alloc(actual - pre_charge, span)?;
                                    }
                                    a.push_str(&bs);
                                }
                            }
                            TrackedValue::string(a)
                        }
                        (_, TemplateValue::String(b_str)) => {
                            let pre_charge = self
                                .stack_value_weight_capped(&lhs)
                                .saturating_add(b_str.len());
                            self.charge_alloc(pre_charge, span)?;
                            let mut s = lhs.as_ref().to_display_string();
                            let actual = s.len().saturating_add(b_str.len());
                            if actual > pre_charge {
                                self.charge_alloc(actual - pre_charge, span)?;
                            }
                            s.push_str(b_str);
                            TrackedValue::string(s)
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot add {} and {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push(StackValue::Owned(res), span)?;
                }
                Op::Sub => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = numeric_binop(
                        lhs.as_ref(),
                        rhs.as_ref(),
                        |a, b| a.wrapping_sub(b),
                        |a, b| a - b,
                        "-",
                        span,
                    )?;
                    self.push(StackValue::Owned(TrackedValue::scalar(res)), span)?;
                }
                Op::Mul => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = numeric_binop(
                        lhs.as_ref(),
                        rhs.as_ref(),
                        |a, b| a.wrapping_mul(b),
                        |a, b| a * b,
                        "*",
                        span,
                    )?;
                    self.push(StackValue::Owned(TrackedValue::scalar(res)), span)?;
                }
                Op::Div => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (TemplateValue::Int(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_div(*b))
                        }
                        (TemplateValue::Float(_), TemplateValue::Float(b)) if *b == 0.0 => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(_), TemplateValue::Float(b)) if *b == 0.0 => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Float(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(a / b)
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(*a as f64 / b)
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TemplateValue::Float(a / *b as f64)
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot divide {} by {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push(StackValue::Owned(TrackedValue::scalar(res)), span)?;
                }
                Op::Mod => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (TemplateValue::Int(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_rem(*b))
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot compute modulo of {} and {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push(StackValue::Owned(TrackedValue::scalar(res)), span)?;
                }
                Op::Neg => {
                    let val = self.pop(span)?;
                    let res = match val.as_ref() {
                        TemplateValue::Int(n) => TemplateValue::Int(n.wrapping_neg()),
                        TemplateValue::Float(f) => TemplateValue::Float(-f),
                        other => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot negate {}",
                                    other.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push(StackValue::Owned(TrackedValue::scalar(res)), span)?;
                }
                Op::Not => {
                    let val = self.pop(span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(
                            !val.as_ref().is_truthy(),
                        ))),
                        span,
                    )?;
                }
                Op::Eq => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(values_equal(
                            lhs.as_ref(),
                            rhs.as_ref(),
                        )))),
                        span,
                    )?;
                }
                Op::Ne => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(
                            !values_equal(lhs.as_ref(), rhs.as_ref()),
                        ))),
                        span,
                    )?;
                }
                Op::Lt => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(lhs.as_ref(), rhs.as_ref(), span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(ord.is_lt()))),
                        span,
                    )?;
                }
                Op::Le => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(lhs.as_ref(), rhs.as_ref(), span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(ord.is_le()))),
                        span,
                    )?;
                }
                Op::Gt => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(lhs.as_ref(), rhs.as_ref(), span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(ord.is_gt()))),
                        span,
                    )?;
                }
                Op::Ge => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(lhs.as_ref(), rhs.as_ref(), span)?;
                    self.push(
                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Bool(ord.is_ge()))),
                        span,
                    )?;
                }
                Op::Jump(target) => {
                    pc = target as usize;
                }
                Op::JumpIfFalse(target) => {
                    let cond = self.pop(span)?;
                    if !cond.as_ref().is_truthy() {
                        pc = target as usize;
                    }
                }
                Op::JumpIfFalsePeek(target) => {
                    let Some(cond) = self.stack.last() else {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode(
                                "stack underflow in JumpIfFalsePeek".to_owned(),
                            ),
                            span,
                        ));
                    };
                    if !cond.as_ref().is_truthy() {
                        pc = target as usize;
                    }
                }
                Op::JumpIfTruePeek(target) => {
                    let Some(cond) = self.stack.last() else {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode(
                                "stack underflow in JumpIfTruePeek".to_owned(),
                            ),
                            span,
                        ));
                    };
                    if cond.as_ref().is_truthy() {
                        pc = target as usize;
                    }
                }
                Op::IterInit {
                    iter_slot,
                    idx_slot,
                } => {
                    self.exec_iter_init(iter_slot, idx_slot, span)?;
                }
                Op::IterNext {
                    iter_slot,
                    idx_slot,
                    item_slot,
                    jump_end,
                } => {
                    if !self.exec_iter_next(iter_slot, idx_slot, item_slot, span)? {
                        pc = jump_end as usize;
                    }
                }
                Op::CallHost { name_const, argc } => {
                    self.exec_call_host(name_const, argc, span)?;
                }
            }
        }
        Ok(())
    }
}
