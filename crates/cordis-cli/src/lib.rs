#![forbid(unsafe_code)]
#![recursion_limit = "256"]
//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
mod builder;
mod cli;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod commands;
mod completions;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod config;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
mod dev;
mod env;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
mod hmr;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod include;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod ipc;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod scaffold;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod signing;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_host;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod yaml;
pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CANONICAL_CORDIS_PLUGIN_WIT: &str = include_str!("../../cordis-package-wasm/wit/plugin.wit");
pub const CANONICAL_WASI_HTTP_PROXY_WIT: &str = include_str!("../../cordis-package-wasm/wit/wasi-http/proxy.wit");
pub const CANONICAL_WASI_HTTP_WIT_FILES: &[(&str, &str)] = &[
  ("proxy.wit", CANONICAL_WASI_HTTP_PROXY_WIT),
  ("deps/clocks/clocks.wit", include_str!("../../cordis-package-wasm/wit/wasi-http/deps/clocks/clocks.wit")),
  ("deps/io/io.wit", include_str!("../../cordis-package-wasm/wit/wasi-http/deps/io/io.wit")),
];
pub const CANONICAL_WASI_CLOUD_WORLD_WIT: &str = include_str!("../../cordis-package-wasm/wit/wasi-cloud/world.wit");
pub const CANONICAL_WASI_CLOUD_WIT_FILES: &[(&str, &str)] = &[
  ("world.wit", CANONICAL_WASI_CLOUD_WORLD_WIT),
  ("deps/config-draft/store.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/config-draft/store.wit")),
  ("deps/config-rc1/store.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/config-rc1/store.wit")),
  ("deps/keyvalue-draft/keyvalue.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/keyvalue-draft/keyvalue.wit")),
  ("deps/keyvalue-draft2/keyvalue.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/keyvalue-draft2/keyvalue.wit")),
  ("deps/logging-draft/logging.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/logging-draft/logging.wit")),
];
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasi-http, wasi-cloud";
pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const EXIT_CODE_RELOAD: i32 = 51;
pub const EXIT_CODE_FATAL: i32 = 52;
pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
pub const MAX_INTERPOLATION_DEPTH: usize = 64;
pub const DEFAULT_ENV_SEPARATOR: &str = "__";
pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
pub const MAX_EVAL_DEPTH: usize = 64;
pub const MAX_EVAL_NODES: usize = 10_000;
pub const GROUP_NAME: &str = "@cordisjs/group";
pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";
pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
pub const DEFAULT_WASI_HTTP_WIT_VERSION: &str = "0.2.0";
pub const DEFAULT_WASI_CLOUD_WIT_VERSION: &str = "0.1.0";
pub const CORDIS_PLUGIN_WIT_V1_0_0: &str = CANONICAL_CORDIS_PLUGIN_WIT;
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;
pub const WORKER_IPC_FLAG: &str = "--worker-ipc";
pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;
pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
pub const DEFAULT_WIT_WORLD: &str = "plugin";
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "wasi-http", "wasi-cloud"];
pub const SECRET_KEY_FILE_VERSION: u16 = 1;
pub const DEFAULT_MAX_PENDING: usize = 256;
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";
pub const MAX_HMR_RELOAD_PATHS: usize = 256;
pub const MAX_HMR_RELOAD_PATH_LEN: usize = 4096;
pub const MAX_HMR_SSE_SUBSCRIBERS: usize = 64;
pub const MAX_CMD_OUTPUT_BYTES: usize = 1024 * 1024;

pub use cli::*;
pub use completions::*;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cordis_fs::{read_bounded_bytes, read_bounded_string, read_bounded_string_async};
pub use env::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub use hmr::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub use {builder::*, dev::*};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {commands::*, config::*, include::*, ipc::*, runtime::*, scaffold::*, signing::*, wasm_host::*, yaml::*};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {
  cordis_core::now_epoch_ms,
  cordis_integrity::codec::{decode_postcard, encode_postcard},
  cordis_package_wasm::bridges as wasm_bridges,
  cordis_spec::value::{ConfigValue, PathSegment},
};
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub use {
  cordis_package_wasm::{is_forbidden_native_extension, is_wasm_path, wire::services::server::POSTCARD_CONTENT_TYPE},
  cordis_server::sse::SSE_CONTENT_TYPE,
};

pub(crate) fn ensure<E>(ok: bool, err: impl FnOnce() -> E) -> Result<(), E> {
  ok.then_some(()).ok_or_else(err)
}
pub(crate) fn parse_enum<T: Copy>(raw: &str, table: &[(T, &[&str])], err_prefix: &str) -> Result<T, String> {
  let t = raw.trim();
  table.iter().find_map(|&(val, names)| names.iter().any(|n| t.eq_ignore_ascii_case(n)).then_some(val)).ok_or_else(|| format!("{err_prefix} \"{}\"", t.to_ascii_lowercase()))
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn blocking<T: Send + 'static, E: Send + 'static>(f: impl FnOnce() -> Result<T, E> + Send + 'static, on_join: impl FnOnce(tokio::task::JoinError) -> E) -> Result<T, E> {
  tokio::task::spawn_blocking(f).await.map_err(on_join)?
}
#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_u64(out: &mut String, n: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(n, &mut buf)) {
    out.push_str(s);
  }
}
#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_i64(out: &mut String, n: i64) {
  let mut buf = [0u8; 21];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut buf)) {
    out.push_str(s);
  }
}
#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_all(out: &mut String, parts: &[&str]) {
  for s in parts {
    out.push_str(s);
  }
}
