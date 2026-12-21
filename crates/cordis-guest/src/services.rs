//! Typed `postcard` client wrappers for built-in Cordis host RPC services.
//!
//! Every request and response type matches the binary `postcard` wire envelopes
//! implemented in `crates/cordis-wasm-host/src/abi.rs` and `bridges.rs`.

/// Canonical host RPC service name for outbound HTTP requests.
pub const SERVICE_HTTP: &str = "http";
/// Canonical host RPC service name for scoped timers.
pub const SERVICE_TIMER: &str = "timer";
/// Canonical host RPC service name for structured logging.
pub const SERVICE_LOGGER: &str = "logger";
/// Canonical host RPC service name for allowlisted environment reads.
pub const SERVICE_ENV: &str = "env";
/// Canonical host RPC service name for HTTP server route registration.
pub const SERVICE_SERVER: &str = "server";
/// Canonical host RPC service name for server-side rendering hooks and fragments.
pub const SERVICE_SSR: &str = "ssr";
/// Canonical host RPC service name for workspace package manager queries.
pub const SERVICE_PACKAGE_MANAGER: &str = "package_manager";
/// Canonical host RPC service name for extended virtual filesystem mutations (`mkdir`, `remove`, `rename`).
pub const SERVICE_FS_EXT: &str = "fs_ext";
/// Canonical host RPC service name for isolated key-value storage.
pub const SERVICE_KV: &str = "kv";
/// Canonical host RPC service name for per-plugin runtime variables.
pub const SERVICE_VARIABLES: &str = "variables";

pub mod env;
pub mod http;
pub mod kv;
pub mod logger;
pub mod package_manager;
pub mod server;
pub mod ssr;
pub mod timer;
pub mod variables;

#[cfg(all(test, feature = "runtime", not(target_arch = "wasm32")))]
mod tests;
