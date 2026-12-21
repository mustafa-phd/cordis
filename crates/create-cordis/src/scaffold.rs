mod fs_ops;
mod git;
mod next_steps;
mod prompts;
mod runner;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(crate) use fs_ops::write_template_files;
pub use runner::{run_scaffold, run_scaffold_with_args};
#[allow(unused_imports)]
pub(crate) use runner::{run_scaffold_with_args_and_reader, run_scaffold_with_reader};
