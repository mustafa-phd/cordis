use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

use super::exec::{Vm, VmLocals};
use super::stack::{LocalEnv, OperandStack, StackValue, TrackedValue};
use super::types::{BytecodeChunk, HostRegistry, VmFrame, VmLimits};

/// Cumulative deterministic resource budget shared across frontmatter execution,
/// template expression evaluation, `{#each}` loops, and nested component renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    limits: VmLimits,
    fuel_remaining: u64,
    loop_iterations: usize,
    allocations: usize,
}

impl VmBudget {
    /// Creates a fresh [`VmBudget`] initialized from `limits`.
    #[inline]
    pub const fn new(limits: VmLimits) -> Self {
        Self {
            limits,
            fuel_remaining: limits.max_fuel,
            loop_iterations: 0,
            allocations: 0,
        }
    }

    /// Returns the underlying [`VmLimits`].
    #[inline]
    pub const fn limits(&self) -> VmLimits {
        self.limits
    }

    /// Returns remaining instruction fuel.
    #[inline]
    pub const fn fuel_remaining(&self) -> u64 {
        self.fuel_remaining
    }

    /// Returns total instruction fuel consumed so far.
    #[inline]
    pub const fn fuel_used(&self) -> u64 {
        self.limits.max_fuel.saturating_sub(self.fuel_remaining)
    }

    /// Returns total loop iterations consumed so far.
    #[inline]
    pub const fn loop_iterations(&self) -> usize {
        self.loop_iterations
    }

    /// Returns total allocation units charged so far.
    #[inline]
    pub const fn allocations(&self) -> usize {
        self.allocations
    }

    /// Returns remaining allocation units before tripping `AllocationLimitExceeded`.
    #[inline]
    pub const fn remaining_allocations(&self) -> usize {
        self.limits.max_allocations.saturating_sub(self.allocations)
    }

    /// Consumes one instruction fuel unit, failing with [`VmErrorKind::FuelExhausted`] when empty.
    #[inline]
    pub fn consume_fuel(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        if self.fuel_remaining == 0 {
            return Err(TemplateError::vm(
                VmErrorKind::FuelExhausted {
                    limit: self.limits.max_fuel,
                },
                span,
            ));
        }
        self.fuel_remaining -= 1;
        Ok(())
    }

    /// Charges one loop iteration, failing with [`VmErrorKind::LoopLimitExceeded`] if over cap.
    #[inline]
    pub fn charge_loop_iteration(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        self.loop_iterations = self.loop_iterations.saturating_add(1);
        if self.loop_iterations > self.limits.max_loop_iterations {
            return Err(TemplateError::vm(
                VmErrorKind::LoopLimitExceeded {
                    limit: self.limits.max_loop_iterations,
                },
                span,
            ));
        }
        Ok(())
    }

    /// Charges `units` against the cumulative allocation budget.
    #[inline]
    pub fn charge_alloc(&mut self, units: usize, span: SourceSpan) -> Result<(), TemplateError> {
        self.allocations = self.allocations.saturating_add(units);
        if self.allocations > self.limits.max_allocations {
            return Err(TemplateError::vm(
                VmErrorKind::AllocationLimitExceeded {
                    limit: self.limits.max_allocations,
                },
                span,
            ));
        }
        Ok(())
    }
}

/// Reusable operand stack buffer for zero-allocation expression evaluation across template ops.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct VmStack<'a>(OperandStack<'a>);

impl<'a> VmStack<'a> {
    #[inline]
    #[doc(hidden)]
    pub fn with_capacity(cap: usize) -> Self {
        Self(OperandStack::with_capacity(cap))
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// Result of evaluating an expression against a borrowed [`LocalEnv`], preserving zero-clone
/// references until a caller explicitly needs an owned [`TemplateValue`].
#[derive(Debug)]
#[doc(hidden)]
pub enum EvalValue<'a> {
    Owned(TemplateValue),
    Borrowed(&'a TemplateValue),
}

impl<'a> EvalValue<'a> {
    #[inline]
    #[doc(hidden)]
    #[allow(clippy::should_implement_trait)]
    pub fn as_ref(&self) -> &TemplateValue {
        match self {
            Self::Owned(val) => val,
            Self::Borrowed(val) => val,
        }
    }

    #[inline]
    pub(crate) fn into_owned(
        self,
        budget: &mut VmBudget,
        span: SourceSpan,
    ) -> Result<TemplateValue, TemplateError> {
        match self {
            Self::Owned(val) => Ok(val),
            Self::Borrowed(val_ref) => {
                let remaining = budget.remaining_allocations();
                let weight = val_ref.alloc_weight_capped(remaining);
                budget.charge_alloc(weight, span)?;
                Ok(val_ref.clone())
            }
        }
    }
}

/// Executes a compiled frontmatter [`BytecodeChunk`] with initial local slot values
/// using a fresh [`VmBudget`] constructed from `limits`.
pub fn execute_chunk(
    chunk: &BytecodeChunk,
    initial_locals: Vec<TemplateValue>,
    hosts: &HostRegistry,
    limits: &VmLimits,
) -> Result<VmFrame, TemplateError> {
    let mut budget = VmBudget::new(*limits);
    execute_chunk_with_budget(chunk, initial_locals, hosts, &mut budget)
}

/// Executes a compiled frontmatter [`BytecodeChunk`] against a shared cumulative [`VmBudget`].
pub fn execute_chunk_with_budget(
    chunk: &BytecodeChunk,
    initial_locals: Vec<TemplateValue>,
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<VmFrame, TemplateError> {
    let needed = usize::from(chunk.local_count).max(initial_locals.len());
    let mut tracked_locals = Vec::with_capacity(needed);
    let weight_cap = budget.limits().max_allocations;
    for value in initial_locals {
        let weight = value.alloc_weight_capped(weight_cap);
        tracked_locals.push(TrackedValue { value, weight });
    }
    while tracked_locals.len() < needed {
        tracked_locals.push(TrackedValue::scalar(TemplateValue::Null));
    }
    let fuel_before = budget.fuel_remaining();
    let mut stack = VmStack::with_capacity(16);
    let mut vm = Vm::new(
        chunk,
        VmLocals::Owned(tracked_locals),
        &mut stack.0,
        hosts,
        budget,
    );
    vm.run()?;
    let fuel_used = fuel_before.saturating_sub(vm.budget.fuel_remaining());
    let locals = match vm.locals {
        VmLocals::Owned(tracked) => tracked.into_iter().map(|t| t.value).collect(),
        VmLocals::Borrowed(_) | VmLocals::Env(_) => {
            unreachable!("execute_chunk_with_budget always uses owned locals")
        }
    };
    Ok(VmFrame { locals, fuel_used })
}

/// Evaluates a compiled expression [`BytecodeChunk`] against an active [`VmFrame`]'s locals
/// without cloning the locals table, using a fresh [`VmBudget`] constructed from `limits`.
pub fn eval_expression(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    limits: &VmLimits,
) -> Result<TemplateValue, TemplateError> {
    let mut budget = VmBudget::new(*limits);
    eval_expression_with_budget(chunk, locals, hosts, &mut budget)
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals
/// and a shared cumulative [`VmBudget`].
pub fn eval_expression_with_budget(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<TemplateValue, TemplateError> {
    let mut stack = VmStack::with_capacity(8);
    eval_expression_with_stack_and_budget(chunk, locals, hosts, &mut stack, budget)
}

/// Evaluates a compiled expression [`BytecodeChunk`] against a scoped read-only [`LocalEnv`],
/// returning a borrowed reference whenever the expression resolves to an existing local or child
/// without allocating or cloning.
#[doc(hidden)]
pub fn eval_expression_borrowed_with_budget<'a>(
    chunk: &BytecodeChunk,
    env: &'a LocalEnv<'a>,
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<EvalValue<'a>, TemplateError> {
    let mut stack = OperandStack::new();
    let mut vm = Vm::new(chunk, VmLocals::Env(env), &mut stack, hosts, budget);
    vm.run()?;
    let result = match stack.pop() {
        None => EvalValue::Owned(TemplateValue::Null),
        Some(StackValue::Owned(tracked)) => EvalValue::Owned(tracked.value),
        Some(StackValue::Borrowed(val_ref)) => EvalValue::Borrowed(val_ref),
    };
    Ok(result)
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals,
/// reusing the caller-owned [`VmStack`] operand buffer and a shared [`VmBudget`].
pub(crate) fn eval_expression_with_stack_and_budget<'a>(
    chunk: &BytecodeChunk,
    locals: &'a [TemplateValue],
    hosts: &HostRegistry,
    stack: &mut VmStack<'a>,
    budget: &mut VmBudget,
) -> Result<TemplateValue, TemplateError> {
    stack.clear();
    let mut vm = Vm::new(
        chunk,
        VmLocals::Borrowed(locals),
        &mut stack.0,
        hosts,
        budget,
    );
    vm.run()?;
    let popped = stack.0.pop();
    stack.clear();
    let span = chunk.spans.last().copied().unwrap_or_default();
    match popped {
        None => Ok(TemplateValue::Null),
        Some(StackValue::Owned(tracked)) => Ok(tracked.value),
        Some(StackValue::Borrowed(val_ref)) => {
            let remaining = budget.remaining_allocations();
            let weight = val_ref.alloc_weight_capped(remaining);
            budget.charge_alloc(weight, span)?;
            Ok(val_ref.clone())
        }
    }
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals,
/// reusing the caller-owned [`VmStack`] operand buffer with a fresh [`VmBudget`].
#[doc(hidden)]
pub fn eval_expression_with_stack<'a>(
    chunk: &BytecodeChunk,
    locals: &'a [TemplateValue],
    hosts: &HostRegistry,
    limits: &VmLimits,
    stack: &mut VmStack<'a>,
) -> Result<TemplateValue, TemplateError> {
    let mut budget = VmBudget::new(*limits);
    eval_expression_with_stack_and_budget(chunk, locals, hosts, stack, &mut budget)
}
