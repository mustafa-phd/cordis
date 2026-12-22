//! Purpose-built zero-dependency bytecode VM for Astro-style `--- ... ---` frontmatter.
//!
//! Features:
//! - Pure-Rust lexer, recursive-descent parser, and flat bytecode compiler (`Vec<Op>` + constant pool).
//! - Compile-time local variable slot resolution (O(1) contiguous integer indexing at runtime).
//! - Deterministic execution limits: instruction fuel, nesting/stack depth, loop iteration cap,
//!   and container/string allocation budget.
//! - Allowlisted typed host function registry (`HostRegistry`) with zero ambient I/O.
//! - O(1) compiled bytecode cache (`BytecodeCache`) keyed by `Blake3Hash` of normalized source.

mod cache;
mod compiler;
mod exec;
mod lexer;
mod ops;
mod runtime;
mod stack;
mod types;

#[doc(hidden)]
pub use cache::compute_frontmatter_cache_key;
pub use cache::{
    BytecodeCache, DEFAULT_BYTECODE_CACHE_CAPACITY, compile_expression, compile_frontmatter,
    compile_frontmatter_with_prebound, hash_frontmatter, normalize_frontmatter,
};
#[doc(hidden)]
pub use runtime::{
    EvalValue, VmStack, eval_expression_borrowed_with_budget, eval_expression_with_stack,
};
pub use runtime::{
    VmBudget, eval_expression, eval_expression_with_budget, execute_chunk,
    execute_chunk_with_budget,
};
#[doc(hidden)]
pub use stack::LocalEnv;
pub use types::{BytecodeChunk, HostFn, HostRegistry, Op, TemplateImport, VmFrame, VmLimits};
