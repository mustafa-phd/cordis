#![forbid(unsafe_code)]

//! Offline Rust and WASM CLI scaffolder for Cordis applications and plugins.
//!
//! - Strict CLI flag parsing (`--dry-run`, `--forced`/`--force`/`--overwrite`, `--git`, `--help`, `--template`, `--version`, `--yes`)
//! - Compile-time embedded offline starter templates (`rust-app`, `wasm-plugin`, `wasm-plugin-c`, `wasm-plugin-go`, `wasm-plugin-python`, `wasm-plugin-js`)
//! - Pre-write prompt resolution with non-zero exit on stdin EOF
//! - Case-insensitive `.git` path protection and symlink-safe directory creation

pub mod args;
#[cfg(not(target_arch = "wasm32"))]
pub mod scaffold;
pub mod templates;

pub use args::{
    ArgParseError, CreateArgs, ScaffoldOptions, format_help, format_unknown_template_error,
    parse_args, try_parse_args,
};
#[cfg(not(target_arch = "wasm32"))]
pub use scaffold::{run_scaffold, run_scaffold_with_args};
pub use templates::{
    BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, SUPPORTED_TEMPLATE_NAMES,
    TemplateFile, is_valid_cargo_name, render_template_contents, to_valid_cargo_name,
    validate_template_rel_path,
};
