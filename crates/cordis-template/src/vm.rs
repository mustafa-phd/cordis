//! Purpose-built zero-dependency bytecode VM for Astro-style `--- ... ---` frontmatter.
//!
//! Features:
//! - Pure-Rust lexer, recursive-descent parser, and flat bytecode compiler (`Vec<Op>` + constant pool).
//! - Compile-time local variable slot resolution (O(1) contiguous integer indexing at runtime).
//! - Deterministic execution limits: instruction fuel, nesting/stack depth, loop iteration cap,
//!   and container/string allocation budget.
//! - Allowlisted typed host function registry (`HostRegistry`) with zero ambient I/O.
//! - O(1) compiled bytecode cache (`BytecodeCache`) keyed by `Blake3Hash` of normalized source.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use serde::{Deserialize, Serialize};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

/// Deterministic resource limits enforced by the frontmatter compiler and bytecode VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
    /// Maximum bytecode instructions executed per run (decremented per opcode).
    pub max_fuel: u64,
    /// Maximum expression/block nesting depth and runtime operand stack depth.
    pub max_depth: usize,
    /// Maximum total loop iterations across all `for` loops in a single run.
    pub max_loop_iterations: usize,
    /// Maximum cumulative container elements / string bytes allocated during a run.
    pub max_allocations: usize,
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000,
            max_depth: 64,
            max_loop_iterations: 10_000,
            max_allocations: 65_536,
        }
    }
}

/// An `import Name from "./path"` declaration extracted from frontmatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
    /// Local component identifier bound by the import.
    pub name: String,
    /// Module or template specifier path.
    pub path: String,
    /// Source span of the import statement.
    pub span: SourceSpan,
}

/// Flat bytecode instruction executed by the stack-based frontmatter VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// Push `constants[idx]` onto the operand stack.
    LoadConst(u16),
    /// Push `locals[slot]` onto the operand stack in O(1) time.
    LoadLocal(u16),
    /// Borrow `locals[slot]` directly and push field `constants[name_const]` without cloning the local.
    LoadLocalField { slot: u16, name_const: u16 },
    /// Pop top of stack and store into `locals[slot]` in O(1) time.
    StoreLocal(u16),
    /// Discard top of stack.
    Pop,
    /// Build a `TemplateValue::List` from the top `count` stack values.
    BuildList(u16),
    /// Build a `TemplateValue::Map` from the top `count` key/value pairs (`2 * count` values).
    BuildMap(u16),
    /// Pop object/map and push field named by `constants[name_const]`.
    GetField(u16),
    /// Pop index then target, push `target[index]`.
    GetIndex,
    /// Binary `+` (numeric addition or string concatenation).
    Add,
    /// Binary `-`.
    Sub,
    /// Binary `*`.
    Mul,
    /// Binary `/`.
    Div,
    /// Binary `%`.
    Mod,
    /// Unary `-`.
    Neg,
    /// Logical `!`.
    Not,
    /// `==`.
    Eq,
    /// `!=`.
    Ne,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// Unconditional jump to instruction index.
    Jump(u32),
    /// Pop condition; jump to target if falsy.
    JumpIfFalse(u32),
    /// Peek top of stack; jump to target if falsy (used for short-circuit `&&`).
    JumpIfFalsePeek(u32),
    /// Peek top of stack; jump to target if truthy (used for short-circuit `||`).
    JumpIfTruePeek(u32),
    /// Pop iterable, materialize into list in `iter_slot`, and set `idx_slot = 0`.
    IterInit { iter_slot: u16, idx_slot: u16 },
    /// Advance iterator at `(iter_slot, idx_slot)` into `item_slot`, or jump to `jump_end`.
    IterNext {
        iter_slot: u16,
        idx_slot: u16,
        item_slot: u16,
        jump_end: u32,
    },
    /// Call allowlisted host function named by `constants[name_const]` with `argc` arguments.
    CallHost { name_const: u16, argc: u16 },
}

/// Compiled frontmatter or expression bytecode chunk.
///
/// Serializable directly with `postcard`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BytecodeChunk {
    /// BLAKE3 digest of the normalized source that produced this chunk.
    pub hash: Blake3Hash,
    /// Flat instruction stream.
    pub ops: Vec<Op>,
    /// Source span parallel to `ops` for accurate runtime diagnostics.
    pub spans: Vec<SourceSpan>,
    /// Constant pool indexed by `u16`.
    pub constants: Vec<TemplateValue>,
    /// Total number of local variable slots (including hidden loop temporaries).
    pub local_count: u16,
    /// O(1) compile-time map from variable name to dense integer slot index.
    pub slot_map: HashMap<String, u16>,
    /// Component imports declared in the frontmatter.
    pub imports: Vec<TemplateImport>,
}

impl BytecodeChunk {
    /// Creates an empty no-op chunk with the provided pre-bound local slots.
    pub fn empty(slot_map: HashMap<String, u16>) -> Self {
        let local_count = slot_map.values().copied().max().map_or(0, |m| m + 1);
        Self {
            hash: blake3_hash(b""),
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            local_count,
            slot_map,
            imports: Vec::new(),
        }
    }

    /// Encodes this compiled chunk to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a compiled chunk from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        postcard::from_bytes(bytes).map_err(TemplateError::from)
    }
}

/// Typed host function callback signature.
pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;

/// Allowlisted host function registry for frontmatter scripts.
///
/// Provides zero ambient filesystem, network, or clock access by default.
#[derive(Clone, Default)]
pub struct HostRegistry {
    functions: HashMap<String, HostFn>,
}

impl HostRegistry {
    /// Creates an empty registry with no allowlisted host functions.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an allowlisted host function under `name`.
    pub fn register<F>(&mut self, name: impl Into<String>, func: F) -> &mut Self
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        self.functions.insert(name.into(), Arc::new(func));
        self
    }

    /// Looks up an allowlisted host function in O(1) time.
    #[inline]
    pub fn get(&self, name: &str) -> Option<&HostFn> {
        self.functions.get(name)
    }

    /// Returns the number of registered host functions.
    #[inline]
    pub fn len(&self) -> usize {
        self.functions.len()
    }

    /// Returns `true` if no host functions are registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }
}

/// Execution state returned by running a frontmatter [`BytecodeChunk`].
#[derive(Debug, Clone)]
pub struct VmFrame {
    /// Dense O(1) slot-indexed local variables.
    pub locals: Vec<TemplateValue>,
    /// Fuel consumed during execution.
    pub fuel_used: u64,
}

impl VmFrame {
    /// Reads a local variable by its compile-time slot index in O(1) time.
    #[inline]
    pub fn get_slot(&self, slot: u16) -> Option<&TemplateValue> {
        self.locals.get(slot as usize)
    }
}

/// Normalizes frontmatter source (CRLF -> LF, trimmed outer whitespace) for stable BLAKE3 hashing.
pub fn normalize_frontmatter(source: &str) -> String {
    let trimmed = source.trim();
    if !trimmed.contains('\r') {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push('\n');
                i += 2;
            } else {
                out.push('\n');
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\r' {
                i += 1;
            }
            out.push_str(&trimmed[start..i]);
        }
    }
    out
}

/// Computes the BLAKE3 digest of normalized frontmatter source.
pub fn hash_frontmatter(source: &str) -> Blake3Hash {
    let normalized = normalize_frontmatter(source);
    blake3_hash(normalized.as_bytes())
}

/// Default maximum number of compiled frontmatter bytecode chunks retained by [`BytecodeCache`].
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 1024;

struct BytecodeCacheState {
    entries: HashMap<Blake3Hash, Arc<BytecodeChunk>>,
    order: VecDeque<Blake3Hash>,
    max_entries: usize,
}

impl BytecodeCacheState {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn evict_to(&mut self, target_len: usize) {
        while self.entries.len() > target_len {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn insert(&mut self, key: Blake3Hash, chunk: Arc<BytecodeChunk>) -> Arc<BytecodeChunk> {
        if let Some(existing) = self.entries.get(&key) {
            return Arc::clone(existing);
        }
        self.evict_to(self.max_entries.saturating_sub(1));
        self.entries.insert(key, Arc::clone(&chunk));
        self.order.push_back(key);
        chunk
    }
}

/// Bounded O(1) compiled frontmatter bytecode cache keyed by `Blake3Hash` with FIFO eviction.
pub struct BytecodeCache {
    state: RwLock<BytecodeCacheState>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for BytecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BytecodeCache {
    /// Creates an empty [`BytecodeCache`] bounded by [`DEFAULT_BYTECODE_CACHE_CAPACITY`].
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_BYTECODE_CACHE_CAPACITY)
    }

    /// Creates an empty [`BytecodeCache`] with an explicit FIFO capacity bound.
    ///
    /// Values less than `1` are clamped to `1` so the most recently compiled chunk can be stored.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BytecodeCacheState::new(max_entries)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns the configured maximum entry capacity.
    pub fn max_entries(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .max_entries
    }

    /// Updates the maximum entry capacity (clamped to `>= 1`) and immediately evicts
    /// oldest FIFO entries if the current length exceeds the new bound.
    pub fn set_max_entries(&self, max_entries: usize) {
        let cap = max_entries.max(1);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.max_entries = cap;
        guard.evict_to(cap);
    }

    /// Returns a cached [`BytecodeChunk`] in O(1) time, or compiles and caches it on a miss.
    pub fn get_or_compile(
        &self,
        source: &str,
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        self.get_or_compile_with_prebound(source, &[], limits)
    }

    /// Returns a cached [`BytecodeChunk`] (keyed by source + prebound local names) or compiles it.
    pub fn get_or_compile_with_prebound(
        &self,
        source: &str,
        prebound_locals: &[String],
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        let key = compute_frontmatter_cache_key(source, prebound_locals);
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = guard.entries.get(&key) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(chunk));
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let mut compiled = compile_frontmatter_with_prebound(source, prebound_locals, limits)?;
        compiled.hash = key;
        let arc = Arc::new(compiled);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        Ok(guard.insert(key, arc))
    }

    /// Looks up a compiled chunk by its exact [`Blake3Hash`] in O(1) time.
    pub fn get(&self, hash: &Blake3Hash) -> Option<Arc<BytecodeChunk>> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.get(hash).cloned()
    }

    /// Returns the number of cached bytecode chunks.
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Returns `true` if no bytecode chunks are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total cache hits recorded.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total cache misses recorded.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

fn compute_frontmatter_cache_key(source: &str, prebound_locals: &[String]) -> Blake3Hash {
    let normalized = normalize_frontmatter(source);
    if prebound_locals.is_empty() {
        return blake3_hash(normalized.as_bytes());
    }
    let mut hasher = cordis_core::integrity::Blake3Hasher::new();
    hasher.update(normalized.as_bytes());
    hasher.update(&[0u8]);
    for name in prebound_locals {
        hasher.update(name.as_bytes());
        hasher.update(&[0u8]);
    }
    hasher.finalize()
}

/// Compiles a frontmatter source block into a [`BytecodeChunk`].
pub fn compile_frontmatter(
    source: &str,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    compile_frontmatter_with_prebound(source, &[], limits)
}

/// Compiles a frontmatter source block with pre-bound local slot names (e.g. `props` and declared prop slots).
pub fn compile_frontmatter_with_prebound(
    source: &str,
    prebound_locals: &[String],
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new(source).tokenize()?;
    let mut compiler = Compiler::new(source, tokens, prebound_locals, *limits);
    compiler.compile_program()?;
    Ok(compiler.finish(compute_frontmatter_cache_key(source, prebound_locals)))
}

/// Compiles a standalone template expression against an existing local slot map.
pub fn compile_expression(
    source: &str,
    slot_map: &HashMap<String, u16>,
    base_span: SourceSpan,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new_with_base(source, base_span).tokenize()?;
    let mut compiler = Compiler::from_slot_map(source, tokens, slot_map, *limits);
    compiler.compile_standalone_expr()?;
    Ok(compiler.finish(blake3_hash(source.as_bytes())))
}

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
pub(crate) struct VmStack(Vec<TrackedValue>);

impl VmStack {
    #[inline]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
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
        VmLocals::Borrowed(_) => unreachable!("execute_chunk_with_budget always uses owned locals"),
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
    let mut stack = VmStack::with_capacity(16);
    eval_expression_with_stack_and_budget(chunk, locals, hosts, &mut stack, budget)
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals,
/// reusing the caller-owned [`VmStack`] operand buffer and a shared [`VmBudget`].
pub(crate) fn eval_expression_with_stack_and_budget(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    stack: &mut VmStack,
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
    let result = stack
        .0
        .pop()
        .map_or(TemplateValue::Null, |tracked| tracked.value);
    stack.clear();
    Ok(result)
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals,
/// reusing the caller-owned [`VmStack`] operand buffer with a fresh [`VmBudget`].
#[cfg(test)]
pub(crate) fn eval_expression_with_stack(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    limits: &VmLimits,
    stack: &mut VmStack,
) -> Result<TemplateValue, TemplateError> {
    let mut budget = VmBudget::new(*limits);
    eval_expression_with_stack_and_budget(chunk, locals, hosts, stack, &mut budget)
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    // Keywords
    Const,
    Let,
    If,
    Else,
    For,
    In,
    Import,
    From,
    True,
    False,
    Null,
    // Literals & identifiers
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    // Punctuation
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Question,
    Semicolon,
    Dot,
    // Operators
    Assign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    EqEq,
    EqEqEq,
    BangEq,
    BangEqEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    AndAnd,
    OrOr,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: SourceSpan,
}

struct Lexer<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    column: usize,
    base_offset: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            line: 1,
            column: 1,
            base_offset: 0,
        }
    }

    fn new_with_base(source: &'a str, base: SourceSpan) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            line: base.line.max(1),
            column: base.column.max(1),
            base_offset: base.offset,
        }
    }

    fn current_span(&self) -> SourceSpan {
        SourceSpan::new(self.line, self.column, self.base_offset + self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(b)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), TemplateError> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'*') {
                let start_span = self.current_span();
                self.bump();
                self.bump();
                let mut closed = false;
                while let Some(b) = self.bump() {
                    if b == b'*' && self.peek() == Some(b'/') {
                        self.bump();
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(TemplateError::parse(
                        "unclosed block comment `/*`",
                        start_span,
                    ));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn tokenize(mut self) -> Result<Vec<Token>, TemplateError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_whitespace_and_comments()?;
            let span = self.current_span();
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span,
                });
                break;
            };

            let kind = match b {
                b'(' => {
                    self.bump();
                    TokenKind::LParen
                }
                b')' => {
                    self.bump();
                    TokenKind::RParen
                }
                b'{' => {
                    self.bump();
                    TokenKind::LBrace
                }
                b'}' => {
                    self.bump();
                    TokenKind::RBrace
                }
                b'[' => {
                    self.bump();
                    TokenKind::LBracket
                }
                b']' => {
                    self.bump();
                    TokenKind::RBracket
                }
                b',' => {
                    self.bump();
                    TokenKind::Comma
                }
                b':' => {
                    self.bump();
                    TokenKind::Colon
                }
                b'?' => {
                    self.bump();
                    TokenKind::Question
                }
                b';' => {
                    self.bump();
                    TokenKind::Semicolon
                }
                b'.' => {
                    self.bump();
                    TokenKind::Dot
                }
                b'+' => {
                    self.bump();
                    TokenKind::Plus
                }
                b'-' => {
                    self.bump();
                    TokenKind::Minus
                }
                b'*' => {
                    self.bump();
                    TokenKind::Star
                }
                b'/' => {
                    self.bump();
                    TokenKind::Slash
                }
                b'%' => {
                    self.bump();
                    TokenKind::Percent
                }
                b'=' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            TokenKind::EqEqEq
                        } else {
                            TokenKind::EqEq
                        }
                    } else {
                        TokenKind::Assign
                    }
                }
                b'!' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            TokenKind::BangEqEq
                        } else {
                            TokenKind::BangEq
                        }
                    } else {
                        TokenKind::Bang
                    }
                }
                b'<' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        TokenKind::LtEq
                    } else {
                        TokenKind::Lt
                    }
                }
                b'>' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        TokenKind::GtEq
                    } else {
                        TokenKind::Gt
                    }
                }
                b'&' if self.peek_next() == Some(b'&') => {
                    self.bump();
                    self.bump();
                    TokenKind::AndAnd
                }
                b'|' if self.peek_next() == Some(b'|') => {
                    self.bump();
                    self.bump();
                    TokenKind::OrOr
                }
                b'"' | b'\'' => self.lex_string(b, span)?,
                b'0'..=b'9' => self.lex_number(span)?,
                b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => self.lex_ident(),
                other => {
                    return Err(TemplateError::parse(
                        format!("unexpected character `{}` in script", other as char),
                        span,
                    ));
                }
            };
            tokens.push(Token { kind, span });
        }
        Ok(tokens)
    }

    fn lex_string(
        &mut self,
        quote: u8,
        start_span: SourceSpan,
    ) -> Result<TokenKind, TemplateError> {
        self.bump(); // opening quote
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == quote {
                self.bump();
                return Ok(TokenKind::Str(out));
            }
            if b == b'\\' {
                self.bump();
                let esc_span = self.current_span();
                let Some(esc) = self.bump() else {
                    return Err(TemplateError::parse(
                        "unterminated string escape sequence",
                        start_span,
                    ));
                };
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'\'' => out.push('\''),
                    b'0' => out.push('\0'),
                    other => {
                        return Err(TemplateError::parse(
                            format!("unsupported escape sequence `\\{}`", other as char),
                            esc_span,
                        ));
                    }
                }
            } else {
                // Copy full UTF-8 char
                let ch = self.source[self.pos..].chars().next().unwrap();
                for _ in 0..ch.len_utf8() {
                    self.bump();
                }
                out.push(ch);
            }
        }
        Err(TemplateError::parse(
            "unterminated string literal",
            start_span,
        ))
    }

    fn lex_number(&mut self, span: SourceSpan) -> Result<TokenKind, TemplateError> {
        let start = self.pos;
        let mut is_float = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.bump();
            } else if b == b'.' && !is_float && self.peek_next().is_some_and(|n| n.is_ascii_digit())
            {
                is_float = true;
                self.bump();
            } else {
                break;
            }
        }
        let slice = &self.source[start..self.pos];
        if is_float {
            let val = slice
                .parse::<f64>()
                .map_err(|_| TemplateError::parse(format!("invalid float `{slice}`"), span))?;
            Ok(TokenKind::Float(val))
        } else {
            let val = slice
                .parse::<i64>()
                .map_err(|_| TemplateError::parse(format!("invalid integer `{slice}`"), span))?;
            Ok(TokenKind::Int(val))
        }
    }

    fn lex_ident(&mut self) -> TokenKind {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') {
                self.bump();
            } else {
                break;
            }
        }
        match &self.source[start..self.pos] {
            "const" => TokenKind::Const,
            "let" => TokenKind::Let,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "import" => TokenKind::Import,
            "from" => TokenKind::From,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "null" => TokenKind::Null,
            ident => TokenKind::Ident(ident.to_owned()),
        }
    }
}

// ---------------------------------------------------------------------------
// Recursive-Descent Parser + Single-Pass Bytecode Compiler
// ---------------------------------------------------------------------------

struct Compiler<'a> {
    _source: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    ops: Vec<Op>,
    spans: Vec<SourceSpan>,
    constants: Vec<TemplateValue>,
    slot_map: HashMap<String, u16>,
    const_flags: Vec<bool>,
    local_count: u16,
    imports: Vec<TemplateImport>,
    limits: VmLimits,
    depth: usize,
}

impl<'a> Compiler<'a> {
    fn new(
        source: &'a str,
        tokens: Vec<Token>,
        prebound_locals: &[String],
        limits: VmLimits,
    ) -> Self {
        let mut slot_map = HashMap::with_capacity(prebound_locals.len());
        let mut const_flags = Vec::with_capacity(prebound_locals.len());
        let mut local_count = 0u16;
        for name in prebound_locals {
            if !slot_map.contains_key(name) {
                slot_map.insert(name.clone(), local_count);
                const_flags.push(true);
                local_count += 1;
            }
        }
        Self {
            _source: source,
            tokens,
            pos: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            slot_map,
            const_flags,
            local_count,
            imports: Vec::new(),
            limits,
            depth: 0,
        }
    }

    fn from_slot_map(
        source: &'a str,
        tokens: Vec<Token>,
        slot_map: &HashMap<String, u16>,
        limits: VmLimits,
    ) -> Self {
        let local_count = slot_map.values().copied().max().map_or(0, |m| m + 1);
        let const_flags = vec![true; usize::from(local_count)];
        Self {
            _source: source,
            tokens,
            pos: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            slot_map: slot_map.clone(),
            const_flags,
            local_count,
            imports: Vec::new(),
            limits,
            depth: 0,
        }
    }

    fn finish(self, hash: Blake3Hash) -> BytecodeChunk {
        BytecodeChunk {
            hash,
            ops: self.ops,
            spans: self.spans,
            constants: self.constants,
            local_count: self.local_count,
            slot_map: self.slot_map,
            imports: self.imports,
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_next(&self) -> &Token {
        &self.tokens[(self.pos + 1).min(self.tokens.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &TokenKind) -> bool {
        if &self.peek().kind == expected {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &TokenKind, desc: &str) -> Result<SourceSpan, TemplateError> {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            self.bump();
            Ok(tok.span)
        } else {
            Err(TemplateError::parse(
                format!("expected {desc}, found {:?}", tok.kind),
                tok.span,
            ))
        }
    }

    fn enter_depth(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded {
                    limit: self.limits.max_depth,
                },
                span,
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn emit(&mut self, op: Op, span: SourceSpan) -> u32 {
        let idx = self.ops.len() as u32;
        self.ops.push(op);
        self.spans.push(span);
        idx
    }

    fn add_const(&mut self, val: TemplateValue, span: SourceSpan) -> Result<u16, TemplateError> {
        if self.constants.len() >= usize::from(u16::MAX) {
            return Err(TemplateError::compile("constant pool overflow", span));
        }
        let idx = self.constants.len() as u16;
        self.constants.push(val);
        Ok(idx)
    }

    fn alloc_local(
        &mut self,
        name: Option<String>,
        is_const: bool,
        span: SourceSpan,
    ) -> Result<u16, TemplateError> {
        if self.local_count == u16::MAX {
            return Err(TemplateError::compile("local variable slot overflow", span));
        }
        let slot = self.local_count;
        self.local_count += 1;
        self.const_flags.push(is_const);
        if let Some(n) = name {
            self.slot_map.insert(n, slot);
        }
        Ok(slot)
    }

    fn compile_program(&mut self) -> Result<(), TemplateError> {
        while self.peek().kind != TokenKind::Eof {
            self.compile_stmt()?;
            self.eat(&TokenKind::Semicolon);
        }
        Ok(())
    }

    fn compile_standalone_expr(&mut self) -> Result<(), TemplateError> {
        self.compile_expr()?;
        self.eat(&TokenKind::Semicolon);
        if self.peek().kind != TokenKind::Eof {
            let tok = self.peek();
            return Err(TemplateError::parse(
                format!("unexpected trailing token `{:?}` in expression", tok.kind),
                tok.span,
            ));
        }
        Ok(())
    }

    fn compile_stmt(&mut self) -> Result<(), TemplateError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Import => self.compile_import(),
            TokenKind::Const => self.compile_var_decl(true),
            TokenKind::Let => self.compile_var_decl(false),
            TokenKind::If => self.compile_if(),
            TokenKind::For => self.compile_for(),
            TokenKind::Ident(ref name) if self.peek_next().kind == TokenKind::Assign => {
                let name = name.clone();
                self.bump(); // ident
                self.bump(); // '='
                let Some(&slot) = self.slot_map.get(&name) else {
                    return Err(TemplateError::vm(
                        VmErrorKind::UndefinedVariable(name),
                        tok.span,
                    ));
                };
                if self.const_flags.get(usize::from(slot)).copied() == Some(true) {
                    return Err(TemplateError::vm(
                        VmErrorKind::ConstReassignment(name),
                        tok.span,
                    ));
                }
                self.compile_expr()?;
                self.emit(Op::StoreLocal(slot), tok.span);
                Ok(())
            }
            _ => {
                self.compile_expr()?;
                self.emit(Op::Pop, tok.span);
                Ok(())
            }
        }
    }

    fn compile_import(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span; // 'import'
        let name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!(
                        "expected component identifier after `import`, found {:?}",
                        other.kind
                    ),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::From, "`from`")?;
        let path = match self.bump() {
            Token {
                kind: TokenKind::Str(path),
                ..
            } => path,
            other => {
                return Err(TemplateError::parse(
                    format!("expected string path after `from`, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.imports.push(TemplateImport { name, path, span });
        Ok(())
    }

    fn compile_var_decl(&mut self, is_const: bool) -> Result<(), TemplateError> {
        let decl_span = self.bump().span; // const / let
        let name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!("expected identifier, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::Assign, "`=`")?;
        self.compile_expr()?;
        let slot = if let Some(&existing) = self.slot_map.get(&name) {
            if self.const_flags.get(usize::from(existing)).copied() == Some(true) {
                return Err(TemplateError::vm(
                    VmErrorKind::ConstReassignment(name),
                    decl_span,
                ));
            }
            self.const_flags[usize::from(existing)] = is_const;
            existing
        } else {
            self.alloc_local(Some(name), is_const, decl_span)?
        };
        self.emit(Op::StoreLocal(slot), decl_span);
        Ok(())
    }

    fn compile_if(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span; // 'if'
        self.enter_depth(span)?;
        let has_paren = self.eat(&TokenKind::LParen);
        self.compile_expr()?;
        if has_paren {
            self.expect(&TokenKind::RParen, "`)`")?;
        }
        let jump_false = self.emit(Op::JumpIfFalse(0), span);
        self.compile_block()?;

        if self.eat(&TokenKind::Else) {
            let jump_end = self.emit(Op::Jump(0), span);
            let else_start = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(else_start);
            if self.peek().kind == TokenKind::If {
                self.compile_if()?;
            } else {
                self.compile_block()?;
            }
            let after_else = self.ops.len() as u32;
            self.ops[jump_end as usize] = Op::Jump(after_else);
        } else {
            let after_then = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(after_then);
        }
        self.leave_depth();
        Ok(())
    }

    fn compile_for(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span; // 'for'
        self.enter_depth(span)?;
        let has_paren = self.eat(&TokenKind::LParen);
        // Optional `const`/`let` before loop variable
        let _ = self.eat(&TokenKind::Const) || self.eat(&TokenKind::Let);
        let var_name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!("expected loop variable identifier, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::In, "`in`")?;
        self.compile_expr()?;
        if has_paren {
            self.expect(&TokenKind::RParen, "`)`")?;
        }

        let iter_slot = self.alloc_local(None, false, span)?;
        let idx_slot = self.alloc_local(None, false, span)?;
        let prev_binding = self.slot_map.get(&var_name).copied();
        let item_slot = self.alloc_local(Some(var_name.clone()), false, span)?;

        self.emit(
            Op::IterInit {
                iter_slot,
                idx_slot,
            },
            span,
        );
        let loop_start = self.ops.len() as u32;
        let iter_next_idx = self.emit(
            Op::IterNext {
                iter_slot,
                idx_slot,
                item_slot,
                jump_end: 0,
            },
            span,
        );

        self.compile_block()?;
        self.emit(Op::Jump(loop_start), span);
        let loop_end = self.ops.len() as u32;
        self.ops[iter_next_idx as usize] = Op::IterNext {
            iter_slot,
            idx_slot,
            item_slot,
            jump_end: loop_end,
        };

        // Restore any shadowed outer binding
        if let Some(prev) = prev_binding {
            self.slot_map.insert(var_name, prev);
        } else {
            self.slot_map.remove(&var_name);
        }

        self.leave_depth();
        Ok(())
    }

    fn compile_block(&mut self) -> Result<(), TemplateError> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        while self.peek().kind != TokenKind::RBrace {
            if self.peek().kind == TokenKind::Eof {
                return Err(TemplateError::parse("unclosed block `{`", self.peek().span));
            }
            self.compile_stmt()?;
            self.eat(&TokenKind::Semicolon);
        }
        self.bump(); // '}'
        Ok(())
    }

    fn compile_expr(&mut self) -> Result<(), TemplateError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.compile_ternary();
        self.leave_depth();
        res
    }

    fn compile_ternary(&mut self) -> Result<(), TemplateError> {
        self.compile_or()?;
        if self.peek().kind == TokenKind::Question {
            let span = self.bump().span;
            let jump_false = self.emit(Op::JumpIfFalse(0), span);
            self.compile_expr()?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let jump_end = self.emit(Op::Jump(0), span);
            let else_start = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(else_start);
            self.compile_expr()?;
            let end = self.ops.len() as u32;
            self.ops[jump_end as usize] = Op::Jump(end);
        }
        Ok(())
    }

    fn compile_or(&mut self) -> Result<(), TemplateError> {
        self.compile_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let span = self.bump().span;
            let jump_true = self.emit(Op::JumpIfTruePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_and()?;
            let end = self.ops.len() as u32;
            self.ops[jump_true as usize] = Op::JumpIfTruePeek(end);
        }
        Ok(())
    }

    fn compile_and(&mut self) -> Result<(), TemplateError> {
        self.compile_equality()?;
        while self.peek().kind == TokenKind::AndAnd {
            let span = self.bump().span;
            let jump_false = self.emit(Op::JumpIfFalsePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_equality()?;
            let end = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalsePeek(end);
        }
        Ok(())
    }

    fn compile_equality(&mut self) -> Result<(), TemplateError> {
        self.compile_comparison()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq | TokenKind::EqEqEq => Op::Eq,
                TokenKind::BangEq | TokenKind::BangEqEq => Op::Ne,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_comparison()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_comparison(&mut self) -> Result<(), TemplateError> {
        self.compile_additive()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => Op::Lt,
                TokenKind::LtEq => Op::Le,
                TokenKind::Gt => Op::Gt,
                TokenKind::GtEq => Op::Ge,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_additive()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_additive(&mut self) -> Result<(), TemplateError> {
        self.compile_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => Op::Add,
                TokenKind::Minus => Op::Sub,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_multiplicative()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_multiplicative(&mut self) -> Result<(), TemplateError> {
        self.compile_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => Op::Mul,
                TokenKind::Slash => Op::Div,
                TokenKind::Percent => Op::Mod,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_unary()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_unary(&mut self) -> Result<(), TemplateError> {
        match self.peek().kind {
            TokenKind::Bang => {
                let span = self.bump().span;
                self.compile_unary()?;
                self.emit(Op::Not, span);
                Ok(())
            }
            TokenKind::Minus => {
                let span = self.bump().span;
                self.compile_unary()?;
                self.emit(Op::Neg, span);
                Ok(())
            }
            _ => self.compile_postfix(),
        }
    }

    fn compile_postfix(&mut self) -> Result<(), TemplateError> {
        self.compile_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    let span = self.bump().span;
                    let field = match self.bump() {
                        Token {
                            kind: TokenKind::Ident(name),
                            ..
                        } => name,
                        other => {
                            return Err(TemplateError::parse(
                                format!("expected field name after `.`, found {:?}", other.kind),
                                other.span,
                            ));
                        }
                    };
                    let idx = self.add_const(TemplateValue::String(field), span)?;
                    if let Some(&Op::LoadLocal(slot)) = self.ops.last() {
                        self.ops.pop();
                        self.spans.pop();
                        self.emit(
                            Op::LoadLocalField {
                                slot,
                                name_const: idx,
                            },
                            span,
                        );
                    } else {
                        self.emit(Op::GetField(idx), span);
                    }
                }
                TokenKind::LBracket => {
                    let span = self.bump().span;
                    self.compile_expr()?;
                    self.expect(&TokenKind::RBracket, "`]`")?;
                    self.emit(Op::GetIndex, span);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn compile_primary(&mut self) -> Result<(), TemplateError> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Null => {
                let idx = self.add_const(TemplateValue::Null, tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::True => {
                let idx = self.add_const(TemplateValue::Bool(true), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::False => {
                let idx = self.add_const(TemplateValue::Bool(false), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Int(n) => {
                let idx = self.add_const(TemplateValue::Int(n), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Float(f) => {
                let idx = self.add_const(TemplateValue::Float(f), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Str(s) => {
                let idx = self.add_const(TemplateValue::String(s), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Ident(name) => {
                if self.peek().kind == TokenKind::LParen {
                    // Allowlisted host function call
                    self.bump(); // '('
                    let mut argc = 0u16;
                    if self.peek().kind != TokenKind::RParen {
                        loop {
                            self.compile_expr()?;
                            argc = argc.checked_add(1).ok_or_else(|| {
                                TemplateError::compile("too many call arguments", tok.span)
                            })?;
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                            if self.peek().kind == TokenKind::RParen {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RParen, "`)`")?;
                    let name_const = self.add_const(TemplateValue::String(name), tok.span)?;
                    self.emit(Op::CallHost { name_const, argc }, tok.span);
                } else {
                    let Some(&slot) = self.slot_map.get(&name) else {
                        return Err(TemplateError::vm(
                            VmErrorKind::UndefinedVariable(name),
                            tok.span,
                        ));
                    };
                    self.emit(Op::LoadLocal(slot), tok.span);
                }
            }
            TokenKind::LParen => {
                self.compile_expr()?;
                self.expect(&TokenKind::RParen, "`)`")?;
            }
            TokenKind::LBracket => {
                let mut count = 0u16;
                if self.peek().kind != TokenKind::RBracket {
                    loop {
                        self.compile_expr()?;
                        count = count.checked_add(1).ok_or_else(|| {
                            TemplateError::compile("list literal exceeds max elements", tok.span)
                        })?;
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                        if self.peek().kind == TokenKind::RBracket {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RBracket, "`]`")?;
                self.emit(Op::BuildList(count), tok.span);
            }
            TokenKind::LBrace => {
                let mut count = 0u16;
                if self.peek().kind != TokenKind::RBrace {
                    loop {
                        let key_tok = self.bump();
                        let key = match key_tok.kind {
                            TokenKind::Ident(s) | TokenKind::Str(s) => s,
                            other => {
                                return Err(TemplateError::parse(
                                    format!("expected map key, found {:?}", other),
                                    key_tok.span,
                                ));
                            }
                        };
                        let key_const = self.add_const(TemplateValue::String(key), key_tok.span)?;
                        self.emit(Op::LoadConst(key_const), key_tok.span);
                        self.expect(&TokenKind::Colon, "`:`")?;
                        self.compile_expr()?;
                        count = count.checked_add(1).ok_or_else(|| {
                            TemplateError::compile("map literal exceeds max entries", tok.span)
                        })?;
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                        if self.peek().kind == TokenKind::RBrace {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RBrace, "`}`")?;
                self.emit(Op::BuildMap(count), tok.span);
            }
            other => {
                return Err(TemplateError::parse(
                    format!("unexpected token `{other:?}` in expression"),
                    tok.span,
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stack-Based Bytecode VM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TrackedValue {
    value: TemplateValue,
    weight: usize,
}

impl TrackedValue {
    #[inline]
    const fn scalar(value: TemplateValue) -> Self {
        Self { value, weight: 1 }
    }

    #[inline]
    fn string(s: String) -> Self {
        let weight = s.len().max(1);
        Self {
            value: TemplateValue::String(s),
            weight,
        }
    }
}

enum VmLocals<'a> {
    Owned(Vec<TrackedValue>),
    Borrowed(&'a [TemplateValue]),
}

impl<'a> VmLocals<'a> {
    #[inline]
    fn get_value(&self, slot: usize) -> Option<&TemplateValue> {
        match self {
            Self::Owned(v) => v.get(slot).map(|t| &t.value),
            Self::Borrowed(s) => s.get(slot),
        }
    }
}

struct Vm<'a, 's, 'b> {
    chunk: &'a BytecodeChunk,
    locals: VmLocals<'a>,
    stack: &'s mut Vec<TrackedValue>,
    hosts: &'a HostRegistry,
    budget: &'b mut VmBudget,
}

impl<'a, 's, 'b> Vm<'a, 's, 'b> {
    fn new(
        chunk: &'a BytecodeChunk,
        locals: VmLocals<'a>,
        stack: &'s mut Vec<TrackedValue>,
        hosts: &'a HostRegistry,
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
    fn remaining_alloc_budget(&self) -> usize {
        self.budget.remaining_allocations()
    }

    #[inline]
    fn charge_alloc(&mut self, units: usize, span: SourceSpan) -> Result<(), TemplateError> {
        self.budget.charge_alloc(units, span)
    }

    #[inline]
    fn charge_value_weight(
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
    fn push(&mut self, val: TrackedValue, span: SourceSpan) -> Result<(), TemplateError> {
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
    fn pop(&mut self, span: SourceSpan) -> Result<TrackedValue, TemplateError> {
        self.stack.pop().ok_or_else(|| {
            TemplateError::vm(
                VmErrorKind::InvalidBytecode("operand stack underflow".to_owned()),
                span,
            )
        })
    }

    fn run(&mut self) -> Result<(), TemplateError> {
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
                        TrackedValue {
                            value: const_ref.clone(),
                            weight,
                        },
                        span,
                    )?;
                }
                Op::LoadLocal(slot) => {
                    let idx = usize::from(slot);
                    let remaining = self.remaining_alloc_budget();
                    let weight = match &self.locals {
                        VmLocals::Owned(locals) => {
                            let entry = locals.get(idx).ok_or_else(|| {
                                TemplateError::vm(
                                    VmErrorKind::InvalidBytecode(format!(
                                        "local slot {slot} out of bounds"
                                    )),
                                    span,
                                )
                            })?;
                            entry.weight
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
                            val_ref.alloc_weight_capped(remaining)
                        }
                    };
                    self.charge_alloc(weight, span)?;
                    let value = self
                        .locals
                        .get_value(idx)
                        .expect("slot verified above")
                        .clone();
                    self.push(TrackedValue { value, weight }, span)?;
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
                    let remaining = self.remaining_alloc_budget();
                    let target = self.locals.get_value(usize::from(slot)).ok_or_else(|| {
                        TemplateError::vm(
                            VmErrorKind::InvalidBytecode(format!(
                                "local slot {slot} out of bounds"
                            )),
                            span,
                        )
                    })?;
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
                    self.push(tracked, span)?;
                }
                Op::StoreLocal(slot) => {
                    let val = self.pop(span)?;
                    let idx = usize::from(slot);
                    let VmLocals::Owned(locals) = &mut self.locals else {
                        return Err(TemplateError::vm(
                            VmErrorKind::InvalidBytecode(
                                "StoreLocal is not allowed on read-only borrowed locals".to_owned(),
                            ),
                            span,
                        ));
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
                    let start = self.stack.len() - n;
                    let mut total_weight = 1usize;
                    let mut items = Vec::with_capacity(n);
                    for tracked in self.stack.drain(start..) {
                        total_weight = total_weight.saturating_add(tracked.weight);
                        items.push(tracked.value);
                    }
                    self.push(
                        TrackedValue {
                            value: TemplateValue::List(items),
                            weight: total_weight,
                        },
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
                    let start = self.stack.len() - n * 2;
                    let drained: Vec<TrackedValue> = self.stack.drain(start..).collect();
                    let mut total_weight = 1usize;
                    let mut map = HashMap::with_capacity(n);
                    let mut iter = drained.into_iter();
                    for _ in 0..n {
                        let k_tracked = iter.next().unwrap();
                        let v_tracked = iter.next().unwrap();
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
                        TrackedValue {
                            value: TemplateValue::Map(map),
                            weight: total_weight,
                        },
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
                    self.push(tracked, span)?;
                }
                Op::GetIndex => {
                    let index = self.pop(span)?;
                    let target = self.pop(span)?;
                    let weight_cap = self.budget.limits().max_allocations;
                    let tracked = match (target.value, index.value) {
                        (TemplateValue::List(mut list), TemplateValue::Int(i)) => {
                            if i >= 0 && (i as usize) < list.len() {
                                let val = list.swap_remove(i as usize);
                                let weight = val.alloc_weight_capped(weight_cap);
                                TrackedValue { value: val, weight }
                            } else {
                                TrackedValue::scalar(TemplateValue::Null)
                            }
                        }
                        (TemplateValue::Map(mut map), TemplateValue::String(key)) => {
                            if let Some(val) = map.remove(&key) {
                                let weight = val.alloc_weight_capped(weight_cap);
                                TrackedValue { value: val, weight }
                            } else {
                                TrackedValue::scalar(TemplateValue::Null)
                            }
                        }
                        (TemplateValue::Null, _) => TrackedValue::scalar(TemplateValue::Null),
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
                    self.push(tracked, span)?;
                }
                Op::Add => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.value, rhs.value) {
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Int(a.wrapping_add(b)))
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + b))
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a as f64 + b))
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + b as f64))
                        }
                        (TemplateValue::String(mut a), b) => {
                            let pre_charge = a.len().saturating_add(rhs.weight);
                            self.charge_alloc(pre_charge, span)?;
                            let bs = b.to_display_string();
                            let actual = a.len().saturating_add(bs.len());
                            if actual > pre_charge {
                                self.charge_alloc(actual - pre_charge, span)?;
                            }
                            a.push_str(&bs);
                            TrackedValue::string(a)
                        }
                        (a, TemplateValue::String(b)) => {
                            let pre_charge = lhs.weight.saturating_add(b.len());
                            self.charge_alloc(pre_charge, span)?;
                            let mut s = a.to_display_string();
                            let actual = s.len().saturating_add(b.len());
                            if actual > pre_charge {
                                self.charge_alloc(actual - pre_charge, span)?;
                            }
                            s.push_str(&b);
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
                    self.push(res, span)?;
                }
                Op::Sub => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = numeric_binop(
                        lhs.value,
                        rhs.value,
                        |a, b| a.wrapping_sub(b),
                        |a, b| a - b,
                        "-",
                        span,
                    )?;
                    self.push(TrackedValue::scalar(res), span)?;
                }
                Op::Mul => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = numeric_binop(
                        lhs.value,
                        rhs.value,
                        |a, b| a.wrapping_mul(b),
                        |a, b| a * b,
                        "*",
                        span,
                    )?;
                    self.push(TrackedValue::scalar(res), span)?;
                }
                Op::Div => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.value, rhs.value) {
                        (TemplateValue::Int(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_div(b))
                        }
                        (TemplateValue::Float(_), TemplateValue::Float(0.0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(_), TemplateValue::Float(0.0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Float(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(a / b)
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(a as f64 / b)
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TemplateValue::Float(a / b as f64)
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
                    self.push(TrackedValue::scalar(res), span)?;
                }
                Op::Mod => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.value, rhs.value) {
                        (TemplateValue::Int(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_rem(b))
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
                    self.push(TrackedValue::scalar(res), span)?;
                }
                Op::Neg => {
                    let val = self.pop(span)?;
                    let res = match val.value {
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
                    self.push(TrackedValue::scalar(res), span)?;
                }
                Op::Not => {
                    let val = self.pop(span)?;
                    self.push(
                        TrackedValue::scalar(TemplateValue::Bool(!val.value.is_truthy())),
                        span,
                    )?;
                }
                Op::Eq => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    self.push(
                        TrackedValue::scalar(TemplateValue::Bool(values_equal(
                            &lhs.value, &rhs.value,
                        ))),
                        span,
                    )?;
                }
                Op::Ne => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    self.push(
                        TrackedValue::scalar(TemplateValue::Bool(!values_equal(
                            &lhs.value, &rhs.value,
                        ))),
                        span,
                    )?;
                }
                Op::Lt => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(&lhs.value, &rhs.value, span)?;
                    self.push(TrackedValue::scalar(TemplateValue::Bool(ord.is_lt())), span)?;
                }
                Op::Le => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(&lhs.value, &rhs.value, span)?;
                    self.push(TrackedValue::scalar(TemplateValue::Bool(ord.is_le())), span)?;
                }
                Op::Gt => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(&lhs.value, &rhs.value, span)?;
                    self.push(TrackedValue::scalar(TemplateValue::Bool(ord.is_gt())), span)?;
                }
                Op::Ge => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(&lhs.value, &rhs.value, span)?;
                    self.push(TrackedValue::scalar(TemplateValue::Bool(ord.is_ge())), span)?;
                }
                Op::Jump(target) => {
                    pc = target as usize;
                }
                Op::JumpIfFalse(target) => {
                    let cond = self.pop(span)?;
                    if !cond.value.is_truthy() {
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
                    if !cond.value.is_truthy() {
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
                    if cond.value.is_truthy() {
                        pc = target as usize;
                    }
                }
                Op::IterInit {
                    iter_slot,
                    idx_slot,
                } => {
                    let iterable = self.pop(span)?;
                    match &self.locals {
                        VmLocals::Borrowed(_) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::InvalidBytecode(
                                    "IterInit is not allowed on read-only borrowed locals"
                                        .to_owned(),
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
                    let (items, iter_weight) = match iterable.value {
                        TemplateValue::List(items) => (items, iterable.weight),
                        TemplateValue::Map(map) => {
                            self.charge_alloc(map.len(), span)?;
                            let mut w = 1usize;
                            let mut keys = Vec::with_capacity(map.len());
                            for k in map.into_keys() {
                                w = w.saturating_add(k.len().max(1));
                                keys.push(TemplateValue::String(k));
                            }
                            (keys, w)
                        }
                        other => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot iterate over {}",
                                    other.type_name()
                                )),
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
                }
                Op::IterNext {
                    iter_slot,
                    idx_slot,
                    item_slot,
                    jump_end,
                } => {
                    let remaining = self.remaining_alloc_budget();
                    let (idx, next_item) = {
                        let VmLocals::Owned(locals) = &self.locals else {
                            return Err(TemplateError::vm(
                                VmErrorKind::InvalidBytecode(
                                    "IterNext is not allowed on read-only borrowed locals"
                                        .to_owned(),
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
                                    VmErrorKind::InvalidBytecode(
                                        "corrupted loop iterable".to_owned(),
                                    ),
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
                    } else {
                        pc = jump_end as usize;
                    }
                }
                Op::CallHost { name_const, argc } => {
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
                    let start = self.stack.len() - n;
                    let args: Vec<TemplateValue> =
                        self.stack.drain(start..).map(|t| t.value).collect();
                    let Some(func) = self.hosts.get(name) else {
                        return Err(TemplateError::vm(
                            VmErrorKind::UnknownHostFunction(name.to_owned()),
                            span,
                        ));
                    };
                    let ret = func(&args)
                        .map_err(|msg| TemplateError::vm(VmErrorKind::HostCallFailed(msg), span))?;
                    let weight = self.charge_value_weight(&ret, span)?;
                    self.push(TrackedValue { value: ret, weight }, span)?;
                }
            }
        }
        Ok(())
    }
}

fn numeric_binop(
    lhs: TemplateValue,
    rhs: TemplateValue,
    int_op: impl FnOnce(i64, i64) -> i64,
    float_op: impl FnOnce(f64, f64) -> f64,
    sym: &str,
    span: SourceSpan,
) -> Result<TemplateValue, TemplateError> {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Int(b)) => Ok(TemplateValue::Int(int_op(a, b))),
        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(a, b)))
        }
        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(a as f64, b)))
        }
        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
            Ok(TemplateValue::Float(float_op(a, b as f64)))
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

fn values_equal(lhs: &TemplateValue, rhs: &TemplateValue) -> bool {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Float(b)) => (*a as f64) == *b,
        (TemplateValue::Float(a), TemplateValue::Int(b)) => *a == (*b as f64),
        _ => lhs == rhs,
    }
}

fn compare_values(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_fuses_load_local_and_field_into_load_local_field() {
        let mut slots = HashMap::new();
        slots.insert("props".to_owned(), 0u16);
        let chunk = compile_expression(
            "props.title",
            &slots,
            SourceSpan::default(),
            &VmLimits::default(),
        )
        .expect("compile props.title");
        assert!(
            chunk
                .ops
                .iter()
                .any(|op| matches!(op, Op::LoadLocalField { slot: 0, .. })),
            "expected fused Op::LoadLocalField, got {:?}",
            chunk.ops
        );
        assert!(
            !chunk
                .ops
                .iter()
                .any(|op| matches!(op, Op::LoadLocal(_) | Op::GetField(_))),
            "expected no unfused LoadLocal/GetField"
        );
    }

    #[test]
    fn load_local_field_handles_map_list_string_null_and_type_mismatch() {
        let mut slots = HashMap::new();
        slots.insert("m".to_owned(), 0u16);
        slots.insert("list".to_owned(), 1u16);
        slots.insert("s".to_owned(), 2u16);
        slots.insert("n".to_owned(), 3u16);
        slots.insert("num".to_owned(), 4u16);

        let mut map = HashMap::new();
        map.insert("title".to_owned(), TemplateValue::from("Cordis"));
        let locals = vec![
            TemplateValue::Map(map),
            TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)]),
            TemplateValue::from("héllo"),
            TemplateValue::Null,
            TemplateValue::Int(42),
        ];
        let hosts = HostRegistry::new();
        let limits = VmLimits::default();
        let mut stack = VmStack::with_capacity(8);

        let eval = |expr: &str, stack: &mut VmStack| {
            let chunk =
                compile_expression(expr, &slots, SourceSpan::default(), &limits).expect("compile");
            eval_expression_with_stack(&chunk, &locals, &hosts, &limits, stack)
        };

        assert_eq!(
            eval("m.title", &mut stack).unwrap(),
            TemplateValue::from("Cordis")
        );
        assert_eq!(eval("m.missing", &mut stack).unwrap(), TemplateValue::Null);
        assert_eq!(
            eval("list.length", &mut stack).unwrap(),
            TemplateValue::Int(2)
        );
        assert_eq!(eval("s.length", &mut stack).unwrap(), TemplateValue::Int(6));
        assert_eq!(eval("n.anything", &mut stack).unwrap(), TemplateValue::Null);
        assert!(matches!(
            eval("num.bad", &mut stack),
            Err(TemplateError::Vm {
                kind: VmErrorKind::TypeMismatch(_),
                ..
            })
        ));
        // Stack remains clean and reusable after an error
        assert_eq!(
            eval("m.title", &mut stack).unwrap(),
            TemplateValue::from("Cordis")
        );
    }

    #[test]
    fn borrowed_locals_reject_mutating_opcodes_with_invalid_bytecode() {
        let locals = vec![TemplateValue::List(vec![TemplateValue::Int(1)])];
        let hosts = HostRegistry::new();
        let limits = VmLimits::default();
        let mut stack = VmStack::with_capacity(8);

        for bad_op in [
            Op::StoreLocal(0),
            Op::IterInit {
                iter_slot: 0,
                idx_slot: 0,
            },
            Op::IterNext {
                iter_slot: 0,
                idx_slot: 0,
                item_slot: 0,
                jump_end: 1,
            },
        ] {
            let mut ops = Vec::new();
            let mut spans = Vec::new();
            if matches!(bad_op, Op::StoreLocal(_) | Op::IterInit { .. }) {
                ops.push(Op::LoadConst(0));
                spans.push(SourceSpan::default());
            }
            ops.push(bad_op);
            spans.push(SourceSpan::default());
            let chunk = BytecodeChunk {
                hash: blake3_hash(b"test"),
                ops,
                spans,
                constants: vec![TemplateValue::List(vec![TemplateValue::Int(1)])],
                local_count: 1,
                slot_map: HashMap::new(),
                imports: Vec::new(),
            };
            let err = eval_expression_with_stack(&chunk, &locals, &hosts, &limits, &mut stack)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    TemplateError::Vm {
                        kind: VmErrorKind::InvalidBytecode(_),
                        ..
                    }
                ),
                "expected InvalidBytecode, got {err:?}"
            );
        }
    }

    #[test]
    fn strict_equality_and_right_associative_short_circuit_ternary() {
        let script = r#"
            const eq_int = 1 === 1;
            const eq_str_mismatch = 1 === "1";
            const eq_bool_mismatch = 0 === false;
            const ne_str = 1 !== "1";
            const ne_same = "a" !== "a";
            const simple_t = true ? "yes" : "no";
            const simple_f = false ? "yes" : "no";
            const right_assoc = false ? "a" : true ? "b" : "c";
            const right_assoc_else = false ? "a" : false ? "b" : "c";
            const nested_then = true ? (false ? "x" : "y") : "z";
            const short_circuit_then = true ? 42 : (1 / 0);
            const short_circuit_else = false ? (1 / 0) : 99;
            const prec = (1 === 1 || false) ? "ok" : "bad";
        "#;
        let limits = VmLimits::default();
        let chunk = compile_frontmatter(script, &limits).expect("compile");
        let bytes = chunk.to_postcard().expect("encode");
        let decoded = BytecodeChunk::from_postcard(&bytes).expect("decode");
        assert_eq!(decoded, chunk);

        let frame =
            execute_chunk(&decoded, Vec::new(), &HostRegistry::new(), &limits).expect("execute");
        let get = |name: &str| frame.get_slot(decoded.slot_map[name]).cloned();

        assert_eq!(get("eq_int"), Some(TemplateValue::Bool(true)));
        assert_eq!(get("eq_str_mismatch"), Some(TemplateValue::Bool(false)));
        assert_eq!(get("eq_bool_mismatch"), Some(TemplateValue::Bool(false)));
        assert_eq!(get("ne_str"), Some(TemplateValue::Bool(true)));
        assert_eq!(get("ne_same"), Some(TemplateValue::Bool(false)));
        assert_eq!(get("simple_t"), Some(TemplateValue::from("yes")));
        assert_eq!(get("simple_f"), Some(TemplateValue::from("no")));
        assert_eq!(get("right_assoc"), Some(TemplateValue::from("b")));
        assert_eq!(get("right_assoc_else"), Some(TemplateValue::from("c")));
        assert_eq!(get("nested_then"), Some(TemplateValue::from("y")));
        assert_eq!(get("short_circuit_then"), Some(TemplateValue::Int(42)));
        assert_eq!(get("short_circuit_else"), Some(TemplateValue::Int(99)));
        assert_eq!(get("prec"), Some(TemplateValue::from("ok")));

        // Deeply nested ternary respects VmLimits::max_depth
        let tight = VmLimits {
            max_depth: 4,
            ..VmLimits::default()
        };
        let deep_ternary = "const x = a ? 1 : b ? 2 : c ? 3 : d ? 4 : 5;";
        let err = compile_frontmatter_with_prebound(
            deep_ternary,
            &[
                "a".to_owned(),
                "b".to_owned(),
                "c".to_owned(),
                "d".to_owned(),
            ],
            &tight,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::DepthExceeded { limit: 4 },
                ..
            }
        ));
    }
}
