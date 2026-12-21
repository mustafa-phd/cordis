//! Subprocess execution with environment sanitization, cached `which` lookup,
//! inactivity timeouts, bounded output tail capture, and process-group tree termination.

mod env;
mod kill;
mod runner;
mod stream;
mod types;

#[cfg(test)]
mod tests;

pub use env::{create_env, invalidate_which_cache, which};
pub use runner::{run, run_with_status};
pub use types::{
    CancellationToken, DEFAULT_OUTPUT_LIMIT, Env, OutputCallback, RunError, RunOptions, RunOutput,
    RunResult,
};
