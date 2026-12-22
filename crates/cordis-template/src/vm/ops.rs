use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

use super::exec::{Vm, VmLocals};
use super::stack::{StackValue, TrackedValue};

impl Vm<'_, '_, '_, '_> {
    pub(super) fn exec_iter_init(
        &mut self,
        iter_slot: u16,
        idx_slot: u16,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        let iterable_sv = self.pop(span)?;
        match &self.locals {
            VmLocals::Borrowed(_) | VmLocals::Env(_) => {
                return Err(TemplateError::vm(
                    VmErrorKind::InvalidBytecode(
                        "IterInit is not allowed on read-only borrowed locals".to_owned(),
                    ),
                    span,
                ));
            }
            VmLocals::Owned(locals) => {
                if locals.get(usize::from(iter_slot)).is_none() {
                    return Err(TemplateError::vm(
                        VmErrorKind::InvalidBytecode(format!(
                            "IterInit iter_slot {iter_slot} out of bounds"
                        )),
                        span,
                    ));
                }
                if locals.get(usize::from(idx_slot)).is_none() {
                    return Err(TemplateError::vm(
                        VmErrorKind::InvalidBytecode(format!(
                            "IterInit idx_slot {idx_slot} out of bounds"
                        )),
                        span,
                    ));
                }
            }
        }
        let iterable = self.materialize(iterable_sv, span)?;
        let (items, iter_weight) = match iterable.value {
            TemplateValue::List(items) => (items, iterable.weight),
            TemplateValue::Map(map) => {
                self.charge_alloc(map.len(), span)?;
                let mut keys: Vec<String> = map.into_keys().collect();
                keys.sort_unstable();
                let mut w = 1usize;
                let mut items = Vec::with_capacity(keys.len());
                for k in keys {
                    w = w.saturating_add(k.len().max(1));
                    items.push(TemplateValue::String(k));
                }
                (items, w)
            }
            other => {
                return Err(TemplateError::vm(
                    VmErrorKind::TypeMismatch(format!("cannot iterate over {}", other.type_name())),
                    span,
                ));
            }
        };
        let VmLocals::Owned(locals) = &mut self.locals else {
            unreachable!()
        };
        if let Some(slot) = locals.get_mut(usize::from(iter_slot)) {
            *slot = TrackedValue {
                value: TemplateValue::List(items),
                weight: iter_weight,
            };
        }
        if let Some(slot) = locals.get_mut(usize::from(idx_slot)) {
            *slot = TrackedValue::scalar(TemplateValue::Int(0));
        }
        Ok(())
    }

    pub(super) fn exec_iter_next(
        &mut self,
        iter_slot: u16,
        idx_slot: u16,
        item_slot: u16,
        span: SourceSpan,
    ) -> Result<bool, TemplateError> {
        let remaining = self.remaining_alloc_budget();
        let (idx, next_item) = {
            let VmLocals::Owned(locals) = &self.locals else {
                return Err(TemplateError::vm(
                    VmErrorKind::InvalidBytecode(
                        "IterNext is not allowed on read-only borrowed locals".to_owned(),
                    ),
                    span,
                ));
            };
            let idx_entry = locals.get(usize::from(idx_slot)).ok_or_else(|| {
                TemplateError::vm(
                    VmErrorKind::InvalidBytecode(format!(
                        "IterNext idx_slot {idx_slot} out of bounds"
                    )),
                    span,
                )
            })?;
            let iter_entry = locals.get(usize::from(iter_slot)).ok_or_else(|| {
                TemplateError::vm(
                    VmErrorKind::InvalidBytecode(format!(
                        "IterNext iter_slot {iter_slot} out of bounds"
                    )),
                    span,
                )
            })?;
            if locals.get(usize::from(item_slot)).is_none() {
                return Err(TemplateError::vm(
                    VmErrorKind::InvalidBytecode(format!(
                        "IterNext item_slot {item_slot} out of bounds"
                    )),
                    span,
                ));
            }
            let idx = match idx_entry.value {
                TemplateValue::Int(n) if n >= 0 => n as usize,
                _ => {
                    return Err(TemplateError::vm(
                        VmErrorKind::InvalidBytecode("corrupted loop index".to_owned()),
                        span,
                    ));
                }
            };
            let next = match &iter_entry.value {
                TemplateValue::List(items) => match items.get(idx) {
                    Some(item_ref) => {
                        let weight = item_ref.alloc_weight_capped(remaining);
                        if weight > remaining {
                            return Err(TemplateError::vm(
                                VmErrorKind::AllocationLimitExceeded {
                                    limit: self.budget.limits().max_allocations,
                                },
                                span,
                            ));
                        }
                        Some((item_ref.clone(), weight))
                    }
                    None => None,
                },
                _ => {
                    return Err(TemplateError::vm(
                        VmErrorKind::InvalidBytecode("corrupted loop iterable".to_owned()),
                        span,
                    ));
                }
            };
            (idx, next)
        };
        if let Some((item, weight)) = next_item {
            self.budget.charge_loop_iteration(span)?;
            self.charge_alloc(weight, span)?;
            let VmLocals::Owned(locals) = &mut self.locals else {
                unreachable!()
            };
            if let Some(slot) = locals.get_mut(usize::from(item_slot)) {
                *slot = TrackedValue {
                    value: item,
                    weight,
                };
            }
            if let Some(slot) = locals.get_mut(usize::from(idx_slot)) {
                *slot = TrackedValue::scalar(TemplateValue::Int((idx + 1) as i64));
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) fn exec_call_host(
        &mut self,
        name_const: u16,
        argc: u16,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        let name = match self.chunk.constants.get(usize::from(name_const)) {
            Some(TemplateValue::String(s)) => s.as_str(),
            _ => {
                return Err(TemplateError::vm(
                    VmErrorKind::InvalidBytecode("invalid host fn name".to_owned()),
                    span,
                ));
            }
        };
        let n = usize::from(argc);
        if self.stack.len() < n {
            return Err(TemplateError::vm(
                VmErrorKind::InvalidBytecode("stack underflow in CallHost".to_owned()),
                span,
            ));
        }
        let popped = self.stack.pop_n(n);
        let mut args = Vec::with_capacity(n);
        for sv in popped {
            args.push(self.materialize(sv, span)?.value);
        }
        let Some(func) = self.hosts.get(name) else {
            return Err(TemplateError::vm(
                VmErrorKind::UnknownHostFunction(name.to_owned()),
                span,
            ));
        };
        let ret =
            func(&args).map_err(|msg| TemplateError::vm(VmErrorKind::HostCallFailed(msg), span))?;
        let weight = self.charge_value_weight(&ret, span)?;
        self.push(StackValue::Owned(TrackedValue { value: ret, weight }), span)?;
        Ok(())
    }
}

pub(super) fn numeric_binop(
    lhs: &TemplateValue,
    rhs: &TemplateValue,
    int_op: impl FnOnce(i64, i64) -> i64,
    float_op: impl FnOnce(f64, f64) -> f64,
    sym: &str,
    span: SourceSpan,
) -> Result<TemplateValue, TemplateError> {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Int(b)) => Ok(TemplateValue::Int(int_op(*a, *b))),
        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(*a, *b)))
        }
        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(*a as f64, *b)))
        }
        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
            Ok(TemplateValue::Float(float_op(*a, *b as f64)))
        }
        (a, b) => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot apply `{sym}` to {} and {}",
                a.type_name(),
                b.type_name()
            )),
            span,
        )),
    }
}

pub(super) fn values_equal(lhs: &TemplateValue, rhs: &TemplateValue) -> bool {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Float(b)) => (*a as f64) == *b,
        (TemplateValue::Float(a), TemplateValue::Int(b)) => *a == (*b as f64),
        _ => lhs == rhs,
    }
}

pub(super) fn compare_values(
    lhs: &TemplateValue,
    rhs: &TemplateValue,
    span: SourceSpan,
) -> Result<std::cmp::Ordering, TemplateError> {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Int(b)) => Ok(a.cmp(b)),
        (TemplateValue::Float(a), TemplateValue::Float(b)) => a.partial_cmp(b).ok_or_else(|| {
            TemplateError::vm(
                VmErrorKind::TypeMismatch("cannot compare NaN values".to_owned()),
                span,
            )
        }),
        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
            (*a as f64).partial_cmp(b).ok_or_else(|| {
                TemplateError::vm(
                    VmErrorKind::TypeMismatch("cannot compare NaN values".to_owned()),
                    span,
                )
            })
        }
        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
            a.partial_cmp(&(*b as f64)).ok_or_else(|| {
                TemplateError::vm(
                    VmErrorKind::TypeMismatch("cannot compare NaN values".to_owned()),
                    span,
                )
            })
        }
        (TemplateValue::String(a), TemplateValue::String(b)) => Ok(a.cmp(b)),
        (a, b) => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot compare {} and {}",
                a.type_name(),
                b.type_name()
            )),
            span,
        )),
    }
}

#[inline]
pub(super) fn resolve_borrowed_field<'a>(
    target: &'a TemplateValue,
    field: &str,
    span: SourceSpan,
) -> Result<StackValue<'a>, TemplateError> {
    match target {
        TemplateValue::Map(map) => {
            if let Some(val_ref) = map.get(field) {
                Ok(StackValue::Borrowed(val_ref))
            } else {
                Ok(StackValue::Owned(TrackedValue::scalar(TemplateValue::Null)))
            }
        }
        TemplateValue::List(list) if field == "length" => Ok(StackValue::Owned(
            TrackedValue::scalar(TemplateValue::Int(list.len() as i64)),
        )),
        TemplateValue::String(s) if field == "length" => Ok(StackValue::Owned(
            TrackedValue::scalar(TemplateValue::Int(s.len() as i64)),
        )),
        TemplateValue::Null => Ok(StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))),
        other => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot access field `{field}` on {}",
                other.type_name()
            )),
            span,
        )),
    }
}
