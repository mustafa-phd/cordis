mod fs_ops;
mod git;
mod next_steps;
mod prompts;
mod runner;

#[doc(hidden)]
pub use fs_ops::{TargetState, ensure_safe_overwrite_target, prepare_dir, write_template_files};
#[doc(hidden)]
pub use runner::run_scaffold_with_reader;
pub use runner::{run_scaffold, run_scaffold_with_args};
