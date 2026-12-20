#![forbid(unsafe_code)]

//! Standalone Rust CLI scaffolder for Cordis applications.
//!
//! Port of `packages/create` with built-in offline templates:
//! - CLI flag parsing (`--dry-run`, `--forced`/`--force`/`--overwrite`, `--git`, `--help`, `--mirror`, `--pm`/`--package-manager`, `--prod`, `--ref`, `--skip-install`, `--template`, `--version`, `--yes`)
//! - Compile-time embedded offline starter templates (`rust-server`, `wasm-plugin`, `ts-app`)
//! - Registry resolution and HTTP downloads powered by `ntex::client::Client`
//! - Gzip + tar extraction (`strip: 1`)
//! - All five Yarn binary staging rules with shared caching
//! - `package.json` validation, sanitization, and updates (`name`, `--prod` stripping `workspaces` and `devDependencies`)

pub mod args;
#[cfg(not(target_arch = "wasm32"))]
pub mod http;
pub mod package_json;
#[cfg(not(target_arch = "wasm32"))]
pub mod scaffold;
pub mod templates;
pub mod yarn;

pub use args::{
    format_help, parse_args, try_parse_args, ArgParseError, CreateArgs, ScaffoldOptions,
    SUPPORTED_PACKAGE_MANAGERS,
};
pub use package_json::{is_valid_package_name, to_valid_package_name, update_package_json_str};
#[cfg(not(target_arch = "wasm32"))]
pub use scaffold::{extract_tarball_strip1, run_scaffold};
pub use templates::{
    render_template_contents, to_valid_cargo_name, validate_template_rel_path, BuiltinTemplate,
    TemplateFile, BUILTIN_TEMPLATES,
};
#[cfg(not(target_arch = "wasm32"))]
pub use yarn::native::{default_yarn_dirs, stage_yarn_bin, StageYarnError, StageYarnOptions};
pub use yarn::{
    is_valid_yarn_version, parse_pinned_yarn_version, parse_user_agent, StageYarnAgent,
};
