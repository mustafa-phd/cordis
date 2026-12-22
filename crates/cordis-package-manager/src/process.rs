//! Subprocess execution with environment sanitization, cached `which` lookup,
//! inactivity timeouts, bounded output tail capture, and process-group tree termination.

mod env;
mod kill;
mod runner;
mod stream;
mod types;

pub use env::{create_env, invalidate_which_cache, which};
#[cfg(unix)]
#[doc(hidden)]
pub use kill::has_process_group;
pub use runner::{run, run_with_status};
#[doc(hidden)]
pub use stream::{TailRingBuffer, Utf8StreamDecoder};
pub use types::{
    CancellationToken, DEFAULT_OUTPUT_LIMIT, Env, OutputCallback, RunError, RunOptions, RunOutput,
    RunResult,
};
