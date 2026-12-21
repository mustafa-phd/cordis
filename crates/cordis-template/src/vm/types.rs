use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use serde::{Deserialize, Serialize};

use crate::codec::from_postcard_bounded;
use crate::error::{SourceSpan, TemplateError};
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
    ///
    /// Uses saturating arithmetic so callers with an infallible signature never panic;
    /// prefer [`Self::try_empty`] when `u16::MAX` slot indices should be rejected.
    pub fn empty(slot_map: HashMap<String, u16>) -> Self {
        let local_count = slot_map
            .values()
            .copied()
            .max()
            .map_or(0, |m| m.saturating_add(1));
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

    /// Creates an empty no-op chunk with the provided pre-bound local slots, returning
    /// [`TemplateError::Compile`] if any slot index equals `u16::MAX`.
    pub fn try_empty(slot_map: HashMap<String, u16>) -> Result<Self, TemplateError> {
        let local_count = match slot_map.values().copied().max() {
            Some(m) => m.checked_add(1).ok_or_else(|| {
                TemplateError::compile("local variable slot overflow", SourceSpan::default())
            })?,
            None => 0,
        };
        Ok(Self {
            hash: blake3_hash(b""),
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            local_count,
            slot_map,
            imports: Vec::new(),
        })
    }

    /// Encodes this compiled chunk to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a compiled chunk from binary `postcard` bytes with bounded nesting depth.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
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
