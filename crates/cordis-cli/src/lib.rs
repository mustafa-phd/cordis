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
#[cfg(all(feature = "runtime", feature = "json", not(target_arch = "wasm32")))]
mod json_schema;
#[cfg(all(feature = "http", feature = "json", not(target_arch = "wasm32")))]
mod oci;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod runtime;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod scaffold;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod signing;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod trust;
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
  ("deps/blobstore-draft/blobstore.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/blobstore-draft/blobstore.wit")),
  ("deps/clocks/clocks.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/clocks/clocks.wit")),
  ("deps/config-draft/store.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/config-draft/store.wit")),
  ("deps/config-rc1/store.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/config-rc1/store.wit")),
  ("deps/cordis-plugin/plugin.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/cordis-plugin/plugin.wit")),
  ("deps/cordis-sql/sql.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/cordis-sql/sql.wit")),
  ("deps/io/io.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/io/io.wit")),
  ("deps/keyvalue-draft/keyvalue.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/keyvalue-draft/keyvalue.wit")),
  ("deps/keyvalue-draft2/keyvalue.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/keyvalue-draft2/keyvalue.wit")),
  ("deps/logging-draft/logging.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/logging-draft/logging.wit")),
  ("deps/messaging-draft/incoming-handler.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/messaging-draft/incoming-handler.wit")),
  ("deps/messaging-draft/producer.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/messaging-draft/producer.wit")),
  ("deps/messaging-draft/request-reply.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/messaging-draft/request-reply.wit")),
  ("deps/messaging-draft/types.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/messaging-draft/types.wit")),
  ("deps/otel-rc2/logs.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/otel-rc2/logs.wit")),
  ("deps/otel-rc2/metrics.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/otel-rc2/metrics.wit")),
  ("deps/otel-rc2/tracing.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/otel-rc2/tracing.wit")),
  ("deps/otel-rc2/types.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/otel-rc2/types.wit")),
  ("deps/secrets-draft/world.wit", include_str!("../../cordis-package-wasm/wit/wasi-cloud/deps/secrets-draft/world.wit")),
];
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasi-http, wasi-cloud, wasi-messaging-handler";
pub const SUPPORTED_PLUGIN_LANGS: &str = "rust, c, cpp, go, js, python, ts";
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
pub const DEFAULT_DEV_PORT_FALLBACK_RANGE: u16 = 100;
pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
pub const MAX_INTERPOLATION_DEPTH: usize = 64;
pub const DEFAULT_ENV_SEPARATOR: &str = "__";
pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
pub const MAX_EVAL_DEPTH: usize = 64;
pub const MAX_EVAL_NODES: usize = 10_000;
pub const MAX_YAML_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MANIFEST_YAML_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
pub const GROUP_NAME: &str = "@cordisjs/group";
pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";
pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
pub const DEFAULT_WASI_HTTP_WIT_VERSION: &str = "0.2.0";
pub const DEFAULT_WASI_CLOUD_WIT_VERSION: &str = "0.1.0";
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;
pub const WORKER_IPC_FLAG: &str = "--worker-ipc";
pub const COMPLETE_FLAG: &str = "__complete";
pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;
pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
pub const DEFAULT_WIT_WORLD: &str = "plugin";
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"];
pub const SECRET_KEY_FILE_VERSION: u16 = 1;
pub const SECRET_KEY_FILE_VERSION_V2: u16 = 2;
pub const DEFAULT_SIGNING_KEY_ENV: &str = "CORDIS_SIGNING_KEY";
pub const DEFAULT_KEY_PASSWORD_ENV: &str = "CORDIS_KEY_PASSWORD";
pub const NEW_KEY_PASSWORD_ENV: &str = "CORDIS_NEW_KEY_PASSWORD";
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
#[cfg(all(feature = "runtime", feature = "json", not(target_arch = "wasm32")))]
pub use json_schema::to_json_schema;
#[cfg(all(feature = "http", feature = "json", not(target_arch = "wasm32")))]
pub use oci::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub use {builder::*, dev::*};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {commands::*, config::*, include::*, ipc::*, runtime::*, scaffold::*, signing::*, trust::*, wasm_host::*, yaml::*};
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
fn ensure<E>(ok: bool, err: impl FnOnce() -> E) -> Result<(), E> {
  ok.then_some(()).ok_or_else(err)
}
fn check_mode_name(mode: &str) -> Result<&str, &'static str> {
  let t = mode.trim();
  let bad = [
    (mode.contains('\0'), "mode name cannot contain null bytes"),
    (mode.contains(['/', '\\']), "mode name cannot contain path separators"),
    (t.is_empty(), "mode name cannot be empty"),
    (t == "." || t == ".." || t.contains(".."), "mode name cannot contain '..' segments"),
  ];
  bad.into_iter().find_map(|(c, r)| c.then_some(Err(r))).unwrap_or(Ok(t))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn ensure_url_trailing_slash(url: &mut url::Url) {
  if !url.path().ends_with('/') {
    url.set_path(&format!("{}/", url.path()));
  }
}
#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) fn canonical_key_path(p: &std::path::Path) -> std::path::PathBuf {
  cordis_fs::canonicalize_best_effort(p).unwrap_or_else(|| p.to_path_buf())
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
async fn blocking<T: Send + 'static, E: Send + 'static>(f: impl FnOnce() -> Result<T, E> + Send + 'static, on_join: impl FnOnce(tokio::task::JoinError) -> E) -> Result<T, E> {
  tokio::task::spawn_blocking(f).await.map_err(on_join)?
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn read_stream_bounded_raw<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
  use tokio::io::AsyncReadExt as _;
  let mut out = Vec::new();
  tokio::io::copy(&mut (&mut reader).take(max_bytes as u64), &mut out).await?;
  tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
  Ok(out)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct CmdRestoreGuard<'a> {
  target: &'a mut std::process::Command,
  tokio_cmd: Option<tokio::process::Command>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Drop for CmdRestoreGuard<'_> {
  fn drop(&mut self) {
    if let Some(tc) = self.tokio_cmd.take() {
      *self.target = tc.into_std();
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn run_command_bounded_raw(
  cmd: &mut tokio::process::Command, prog: &str, timeout: std::time::Duration, max_output_bytes: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
  cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| format!("spawn `{prog}`: {e}"))?;
  let stdout = child.stdout.take().ok_or_else(|| format!("spawn `{prog}`: missing stdout pipe"))?;
  let stderr = child.stderr.take().ok_or_else(|| format!("spawn `{prog}`: missing stderr pipe"))?;
  let fut = async {
    let (out_res, err_res, wait_res) = tokio::join!(read_stream_bounded_raw(stdout, max_output_bytes), read_stream_bounded_raw(stderr, max_output_bytes), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  if tokio::time::Instant::now().checked_add(timeout).is_some() {
    match tokio::time::timeout(timeout, fut).await {
      Ok(inner) => inner.map_err(|e| format!("run `{prog}`: {e}")),
      Err(_) => (_ = (child.kill().await, child.wait().await), Err(format!("command `{prog}` timed out after {}ms", timeout.as_millis()))).1,
    }
  } else {
    fut.await.map_err(|e| format!("run `{prog}`: {e}"))
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) struct PrivateTempDir(pub(crate) std::path::PathBuf);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Drop for PrivateTempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl PrivateTempDir {
  pub(crate) fn create(prefix: &str) -> Result<Self, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..16 {
      let mut nonce = [0u8; 8];
      getrandom::fill(&mut nonce).map_err(|e| format!("failed to generate temp dir entropy: {e}"))?;
      let hex = cordis_integrity::encode_hex_lower(&nonce);
      let dir = base.join(format!("{prefix}-{}-{}-{hex}", std::process::id(), NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)));
      let mut builder = std::fs::DirBuilder::new();
      #[cfg(unix)]
      {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
      }
      match builder.create(&dir) {
        Ok(()) => return Ok(Self(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
        Err(e) => return Err(format!("failed to create exclusive temp directory `{prefix}`: {e}")),
      }
    }
    Err(format!("failed to allocate exclusive temp directory `{prefix}` after 16 attempts"))
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn run_command_bounded_sync_raw(
  cmd: &mut std::process::Command, prog: &str, timeout: std::time::Duration, max_output_bytes: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
  let owned = std::mem::replace(cmd, std::process::Command::new(""));
  let mut guard = CmdRestoreGuard { target: cmd, tokio_cmd: Some(tokio::process::Command::from(owned)) };
  let tokio_cmd = guard.tokio_cmd.as_mut().ok_or_else(|| format!("spawn `{prog}`: missing command handle"))?;
  let run_fresh_rt = |cmd: &mut tokio::process::Command| -> Result<_, String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("spawn `{prog}`: {e}"))?;
    rt.block_on(run_command_bounded_raw(cmd, prog, timeout, max_output_bytes))
  };
  match tokio::runtime::Handle::try_current() {
    Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
      tokio::task::block_in_place(|| handle.block_on(run_command_bounded_raw(tokio_cmd, prog, timeout, max_output_bytes)))
    }
    Ok(_) => std::thread::scope(|s| s.spawn(|| run_fresh_rt(tokio_cmd)).join().map_err(|_| format!("run `{prog}`: command runner thread panicked"))?),
    Err(_) => run_fresh_rt(tokio_cmd),
  }
}
