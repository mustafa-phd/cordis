//! pnpm hoisted and isolated install-state readers (`.modules.yaml`, `.pnpm/lock.yaml`,
//! and `.pnpm-workspace-state-v1.json`), using linear-time wildcard matching without regex.

mod hoisted;
mod isolated;
mod patterns;
mod store;

#[cfg(test)]
mod tests;

pub use hoisted::{read_pnpm_hoisted_graph, read_pnpm_hoisted_state};
pub use isolated::{PNPM_ISOLATED_VERSIONS, read_pnpm_isolated_graph, read_pnpm_isolated_state};
pub use patterns::{matches_hoist_patterns, wildcard_match};
