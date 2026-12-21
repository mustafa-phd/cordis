#![forbid(unsafe_code)]

//! Offline Rust and WASM CLI scaffolder for Cordis applications and plugins.
//!
//! - Strict CLI flag parsing (`--dry-run`, `--forced`/`--force`/`--overwrite`, `--git`, `--help`, `--template`, `--version`, `--yes`)
//! - Compile-time embedded offline starter templates (`rust-app`, `wasm-plugin`)
//! - Pre-write prompt resolution with non-zero exit on stdin EOF
//! - Case-insensitive `.git` path protection and symlink-safe directory creation

pub mod args;
#[cfg(not(target_arch = "wasm32"))]
pub mod scaffold;
pub mod templates;

pub use args::{
    format_help, parse_args, try_parse_args, ArgParseError, CreateArgs, ScaffoldOptions,
};
#[cfg(not(target_arch = "wasm32"))]
pub use scaffold::run_scaffold;
pub use templates::{
    is_valid_cargo_name, render_template_contents, to_valid_cargo_name, validate_template_rel_path,
    BuiltinTemplate, TemplateFile, BUILTIN_TEMPLATES, SUPPORTED_TEMPLATE_NAMES,
};
