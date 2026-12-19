#![forbid(unsafe_code)]

//! Standalone Rust CLI scaffolder for Cordis applications.
//!
//! Port of `packages/create`:
//! - CLI flag parsing (`--forced`, `--git`, `--help`, `--mirror`, `--prod`, `--ref`, `--template`, `--version`, `--yes`)
//! - Registry resolution and HTTP downloads powered by `ntex::http::client::Client`
//! - Gzip + tar extraction (`strip: 1`)
//! - All five Yarn binary staging rules with shared caching
//! - `package.json` updates (`name`, `--prod` stripping `workspaces` and `devDependencies`)

pub mod args;
#[cfg(not(target_arch = "wasm32"))]
pub mod http;
pub mod package_json;
#[cfg(not(target_arch = "wasm32"))]
pub mod scaffold;
pub mod yarn;

pub use args::{format_help, parse_args, CreateArgs, ScaffoldOptions};
pub use package_json::update_package_json_str;
#[cfg(not(target_arch = "wasm32"))]
pub use scaffold::{extract_tarball_strip1, run_scaffold};
#[cfg(not(target_arch = "wasm32"))]
pub use yarn::native::{default_yarn_dirs, stage_yarn_bin, StageYarnError, StageYarnOptions};
pub use yarn::{parse_pinned_yarn_version, parse_user_agent, StageYarnAgent};
