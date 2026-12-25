#![allow(dead_code)]
use std::ops::Deref;
use std::path::{Path, PathBuf};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use crate::common_temp_dir::TempDir;

/// Asserts that `res` is `Err` and its `Display` message contains `needle` (case-insensitive).
#[track_caller]
pub(crate) fn assert_err_contains<T, E: std::fmt::Display>(res: Result<T, E>, needle: &str) {
  let err = match res {
    Err(e) => e.to_string(),
    Ok(_) => panic!("expected Err containing {needle:?}, got Ok"),
  };
  assert!(err.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()), "expected error containing {needle:?}, got: {err}");
}

/// Builds a `ConfigValue::Object` from static-str key pairs.
#[cfg(feature = "runtime")]
pub(crate) fn obj(entries: impl IntoIterator<Item = (&'static str, cordis_spec::ConfigValue)>) -> cordis_spec::ConfigValue {
  cordis_spec::ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

/// Conversion trait backing the `cfg_val!` declarative macro.
#[cfg(feature = "runtime")]
pub(crate) trait IntoConfigValue {
  fn into_cfg_val(self) -> cordis_spec::ConfigValue;
}

#[cfg(feature = "runtime")]
macro_rules! impl_into_cfg_val {
  ($($ty:ty => |$v:ident| $body:expr),* $(,)?) => {
    $(impl IntoConfigValue for $ty { fn into_cfg_val(self) -> cordis_spec::ConfigValue { let $v = self; $body } })*
  };
}

#[cfg(feature = "runtime")]
impl_into_cfg_val! {
  cordis_spec::ConfigValue => |v| v,
  bool => |v| cordis_spec::ConfigValue::Bool(v),
  i64 => |v| cordis_spec::ConfigValue::Int(v),
  f64 => |v| cordis_spec::ConfigValue::Float(v),
  &str => |v| cordis_spec::ConfigValue::String(v.to_owned()),
  String => |v| cordis_spec::ConfigValue::String(v),
  Vec<cordis_spec::ConfigValue> => |v| cordis_spec::ConfigValue::Array(v),
}

/// Concise declarative constructor for `cordis_spec::ConfigValue` literals and trees.
#[cfg(feature = "runtime")]
macro_rules! cfg_val {
  (null) => { cordis_spec::ConfigValue::Null };
  (true) => { cordis_spec::ConfigValue::Bool(true) };
  (false) => { cordis_spec::ConfigValue::Bool(false) };
  ([ $($tt:tt)* ]) => { cordis_spec::ConfigValue::Array(crate::common::cfg_val!(@arr [] $($tt)*)) };
  ({ $($tt:tt)* }) => { cordis_spec::ConfigValue::object(crate::common::cfg_val!(@obj [] $($tt)*)) };
  ($e:expr) => { crate::common::IntoConfigValue::into_cfg_val($e) };
  (@arr [ $($elems:expr,)* ]) => { vec![ $($elems),* ] };
  (@arr [ $($elems:expr,)* ] null $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@arr [ $($elems,)* cordis_spec::ConfigValue::Null, ] $($($rest)*)?) };
  (@arr [ $($elems:expr,)* ] [ $($inner:tt)* ] $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@arr [ $($elems,)* crate::common::cfg_val!([ $($inner)* ]), ] $($($rest)*)?) };
  (@arr [ $($elems:expr,)* ] { $($inner:tt)* } $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@arr [ $($elems,)* crate::common::cfg_val!({ $($inner)* }), ] $($($rest)*)?) };
  (@arr [ $($elems:expr,)* ] $next:expr $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@arr [ $($elems,)* crate::common::IntoConfigValue::into_cfg_val($next), ] $($($rest)*)?) };
  (@obj [ $($entries:expr,)* ]) => { vec![ $($entries),* ] };
  (@obj [ $($entries:expr,)* ] $k:literal : null $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@obj [ $($entries,)* (String::from($k), cordis_spec::ConfigValue::Null), ] $($($rest)*)?) };
  (@obj [ $($entries:expr,)* ] $k:literal : [ $($inner:tt)* ] $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@obj [ $($entries,)* (String::from($k), crate::common::cfg_val!([ $($inner)* ])), ] $($($rest)*)?) };
  (@obj [ $($entries:expr,)* ] $k:literal : { $($inner:tt)* } $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@obj [ $($entries,)* (String::from($k), crate::common::cfg_val!({ $($inner)* })), ] $($($rest)*)?) };
  (@obj [ $($entries:expr,)* ] $k:literal : $v:expr $(, $($rest:tt)*)?) => { crate::common::cfg_val!(@obj [ $($entries,)* (String::from($k), crate::common::IntoConfigValue::into_cfg_val($v)), ] $($($rest)*)?) };
}
#[cfg(feature = "runtime")]
pub(crate) use cfg_val;

/// Converts a slice of `&str` CLI arguments into `Vec<String>`.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_string()).collect()
}

/// Builds an `EnvLoadOptions` with `.env` loading disabled (`no_env: true`).
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn no_env_opts() -> cordis_cli::EnvLoadOptions {
  cordis_cli::EnvLoadOptions { no_env: true, ..cordis_cli::EnvLoadOptions::default() }
}

/// Reusable project fixture builder wrapping `TempDir` for `cordis.yml` and WASM modules.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct TestProject {
  dir: TempDir,
  cfg_path: PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl TestProject {
  pub(crate) fn new(prefix: &str) -> Self {
    let dir = TempDir::new(prefix);
    let cfg_path = dir.path().join("cordis.yml");
    Self { dir, cfg_path }
  }

  #[cfg(all(unix, feature = "runtime"))]
  pub(crate) fn from_existing(path: PathBuf) -> Self {
    let cfg_path = path.join("cordis.yml");
    Self { dir: TempDir::from_existing(path), cfg_path }
  }

  pub(crate) fn with_config(self, yaml: impl AsRef<[u8]>) -> Self {
    self.dir.write_file("cordis.yml", yaml);
    self
  }

  pub(crate) fn with_empty_config(self) -> Self {
    self.with_config("[]\n")
  }

  pub(crate) fn with_file(self, rel: &str, content: impl AsRef<[u8]>) -> Self {
    self.dir.write_file(rel, content);
    self
  }

  pub(crate) fn with_dir(self, rel: &str) -> Self {
    self.dir.create_dir(rel);
    self
  }

  pub(crate) fn with_wasm(self, rel: &str, bytes: &[u8]) -> Self {
    self.dir.write_file(rel, bytes);
    self
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn with_signed_wasm(self, rel: &str, kp: &cordis_integrity::MlDsa65Keypair, bytes: &[u8], plugin_name: Option<&str>) -> Self {
    let wasm_path = self.dir.path().join(rel);
    if let Some(parent) = wasm_path.parent() {
      std::fs::create_dir_all(parent).expect("create parent");
    }
    wasm_helpers::write_signed_wasm(kp, &wasm_path, bytes, plugin_name);
    self
  }

  pub(crate) fn write_file(&self, rel: &str, content: impl AsRef<[u8]>) -> PathBuf {
    self.dir.write_file(rel, content)
  }

  pub(crate) fn write_config(&self, yaml: impl AsRef<[u8]>) -> PathBuf {
    self.dir.write_file("cordis.yml", yaml)
  }

  pub(crate) fn create_dir(&self, rel: &str) -> PathBuf {
    self.dir.create_dir(rel)
  }

  #[cfg(feature = "runtime")]
  pub(crate) fn remove_file(&self, rel: &str) {
    self.dir.remove_file(rel);
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn url(&self) -> url::Url {
    url::Url::from_directory_path(self.dir.path()).expect("dir url")
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn local_fs(&self) -> (cordis_fs::Fs, cordis_fs::MountGuard) {
    let fs = cordis_fs::Fs::with_base_url(self.url()).expect("fs with base");
    let guard = fs.mount("file:///", std::sync::Arc::new(cordis_fs::LocalFs::new()) as std::sync::Arc<dyn cordis_fs::FsProvider>).expect("mount local fs");
    (fs, guard)
  }

  pub(crate) fn path(&self) -> &Path {
    self.dir.path()
  }

  pub(crate) fn cfg_path(&self) -> &Path {
    &self.cfg_path
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn worker_config(&self) -> cordis_cli::WorkerConfig {
    let mut cfg = base_worker_config(&self.cfg_path);
    cfg.base_url = Some(self.dir.path().to_string_lossy().into_owned());
    cfg
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn config_opts(&self) -> cordis_cli::ConfigOptions {
    base_config_opts(&self.cfg_path)
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn doctor_opts(&self) -> cordis_cli::DoctorOptions {
    doctor_opts(&self.cfg_path)
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn build_opts(&self) -> cordis_cli::BuildOptions {
    build_opts(&self.cfg_path)
  }

  #[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
  pub(crate) fn dev_opts(&self, cfg: cordis_cli::WorkerConfig, plugins: Vec<String>) -> cordis_cli::DevOptions {
    dev_opts(cfg, plugins)
  }
}

/// Builds a `DoctorOptions` targeting `cfg_path` with `no_env: true`.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn doctor_opts(cfg_path: impl AsRef<Path>) -> cordis_cli::DoctorOptions {
  cordis_cli::DoctorOptions { path: cfg_path.as_ref().to_string_lossy().into_owned(), env: no_env_opts(), ..cordis_cli::DoctorOptions::default() }
}

/// Builds a `BuildOptions` targeting `cfg_path` with `no_env: true`.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn build_opts(cfg_path: impl AsRef<Path>) -> cordis_cli::BuildOptions {
  cordis_cli::BuildOptions { path: cfg_path.as_ref().to_string_lossy().into_owned(), env: no_env_opts(), ..cordis_cli::BuildOptions::default() }
}

/// Builds a default `DevOptions` with `no_env`, `no_hmr: true`, `debounce_ms: 40`.
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) fn dev_opts(config: cordis_cli::WorkerConfig, plugins: Vec<String>) -> cordis_cli::DevOptions {
  cordis_cli::DevOptions { config, plugins, env: no_env_opts(), debounce_ms: 40, no_hmr: true, ..cordis_cli::DevOptions::default() }
}

#[cfg(not(target_arch = "wasm32"))]
impl Deref for TestProject {
  type Target = Path;

  fn deref(&self) -> &Self::Target {
    self.dir.path()
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<Path> for TestProject {
  fn as_ref(&self) -> &Path {
    self.dir.path()
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<std::ffi::OsStr> for TestProject {
  fn as_ref(&self) -> &std::ffi::OsStr {
    self.dir.path().as_os_str()
  }
}

/// Boots a `NativeRuntime` with the given `WorkerConfig` and optional explicit process environment.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: Option<&std::collections::BTreeMap<String, String>>) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  let svc = cordis_cli::build_logger(cfg)?;
  cordis_cli::NativeRuntime::boot(cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: env, ..Default::default() }).await
}

/// Boots a `NativeRuntime` with an explicit process environment, panicking on failure.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: &std::collections::BTreeMap<String, String>) -> cordis_cli::NativeRuntime {
  try_boot_runtime_with_env(cfg, Some(env)).await.expect("boot runtime")
}

/// Attempts to boot a `NativeRuntime` with an empty process environment.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime(cfg: &cordis_cli::WorkerConfig) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  let empty = std::collections::BTreeMap::new();
  try_boot_runtime_with_env(cfg, Some(&empty)).await
}

/// Boots a `NativeRuntime` with an empty process environment, panicking on failure.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime(cfg: &cordis_cli::WorkerConfig) -> cordis_cli::NativeRuntime {
  try_boot_runtime(cfg).await.expect("boot runtime")
}

/// Attempts to boot a `NativeRuntime` with explicit process environment and extra trust keys.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_trust_keys(
  cfg: &cordis_cli::WorkerConfig, env: Option<&std::collections::BTreeMap<String, String>>, keys: &[cordis_integrity::MlDsa65PublicKey],
) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  let svc = cordis_cli::build_logger(cfg)?;
  cordis_cli::NativeRuntime::boot(cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: env, extra_trust_keys: keys, ..Default::default() }).await
}

/// Creates a fresh `(SsrBridge, WasmRpcService)` pair for SSR bridge tests.
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub(crate) fn ssr_rpc_pair() -> (cordis_cli::wasm_bridges::SsrBridge, cordis_package_wasm::WasmRpcService) {
  let bridge = cordis_cli::wasm_bridges::SsrBridge::new();
  let rpc = cordis_cli::wasm_bridges::ssr_rpc_service(bridge.clone());
  (bridge, rpc)
}

/// Provides a fresh `SsrBridge` under `SERVICE_SSR` on `ctx` and returns `(bridge, disposable)`.
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub(crate) fn provide_ssr_bridge(ctx: &cordis_core::Context) -> (cordis_cli::wasm_bridges::SsrBridge, cordis_core::Disposable) {
  let (bridge, rpc) = ssr_rpc_pair();
  let disp = ctx.provide_named(cordis_package_sdk::SERVICE_SSR, std::sync::Arc::new(rpc)).expect("provide SERVICE_SSR");
  (bridge, disp)
}

/// Creates a `(Context, WasmPluginLoader, WasmHmr)` harness configured to allow unsigned plugins.
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) fn hmr_unsigned_harness() -> (cordis_core::Context, cordis_package_wasm::WasmPluginLoader, cordis_cli::WasmHmr) {
  let ctx = cordis_core::Context::new();
  let loader = allow_unsigned_wasm_loader();
  let hmr = cordis_cli::WasmHmr::with_defaults(ctx.clone(), loader.clone());
  (ctx, loader, hmr)
}

/// Defines a 2-thread `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]` test.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! mt_test {
  ($(#[$meta:meta])* $name:ident, $body:expr) => {
    $(#[$meta])*
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn $name() {
      $body.await
    }
  };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use mt_test;

/// Builds a default `ConfigOptions` pointing at `cfg_path` with JSON output.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn base_config_opts(cfg_path: &Path) -> cordis_cli::ConfigOptions {
  cordis_cli::ConfigOptions {
    path: cfg_path.to_string_lossy().into_owned(),
    format: cordis_cli::ConfigFormat::Json,
    key: None,
    origins: false,
    diff: None,
    reveal: false,
    env: cordis_cli::EnvLoadOptions::default(),
    config_overrides: Vec::new(),
  }
}

/// Builds a default `WorkerConfig` pointing at `cfg_path`.
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn base_worker_config(cfg_path: impl AsRef<Path>) -> cordis_cli::WorkerConfig {
  cordis_cli::WorkerConfig { path: cfg_path.as_ref().to_string_lossy().into_owned(), ..cordis_cli::WorkerConfig::default() }
}

/// Builds a default `WasmPluginLoader` with `WasmTrustPolicy::AllowUnsigned`.
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) fn allow_unsigned_wasm_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}

/// Starts a `cordis_server::Server` bound to `127.0.0.1:0`.
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub(crate) async fn start_loopback_server(ctx: &cordis_core::Context) -> cordis_server::Server {
  cordis_server::Server::start(ctx, cordis_server::ServerConfig { host: "127.0.0.1".into(), port: 0, ..cordis_server::ServerConfig::default() }).await.expect("start loopback server")
}

/// Sends a raw HTTP/1.1 request over loopback TCP and returns the full response string.
#[cfg(all(any(feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn send_raw_http_request(port: u16, raw_req: &str) -> String {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback HTTP");
  stream.write_all(raw_req.as_bytes()).await.expect("write raw HTTP request");
  let mut resp = String::new();
  stream.read_to_string(&mut resp).await.expect("read raw HTTP response");
  resp
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn wait_notified(notify: &tokio::sync::Notify, timeout: std::time::Duration, mut pred: impl FnMut() -> bool) -> bool {
  tokio::time::timeout(timeout, async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        return true;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or(false)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn subscribe_service_notify(rt: &cordis_cli::NativeRuntime) -> (std::sync::Arc<tokio::sync::Notify>, cordis_core::Disposable) {
  let notify = std::sync::Arc::new(tokio::sync::Notify::new());
  let notify_c = std::sync::Arc::clone(&notify);
  let sub = rt
    .ctx()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        notify_c.notify_one();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .expect("subscribe to service events");
  (notify, sub)
}

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) async fn wait_watcher_ready(watcher: &std::sync::Arc<cordis_fs::Watcher>) {
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let tx = std::sync::Mutex::new(Some(tx));
  let _unsub = watcher.on_ready(move || {
    if let Some(tx) = tx.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });
  tokio::time::timeout(std::time::Duration::from_secs(4), rx).await.expect("watcher ready timeout").expect("watcher ready signal");
}

/// Wrapper over a streaming cordis-server SSE response body for deterministic chunk polling.
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) struct SseBodyStream(cordis_server::BoxByteStream);

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
impl SseBodyStream {
  pub(crate) fn from_response(resp: &mut cordis_server::HttpResponseData) -> Self {
    match std::mem::replace(&mut resp.body, cordis_server::FinalizedBody::Empty) {
      cordis_server::FinalizedBody::Stream { stream, .. } => Self(stream.into_inner().expect("stream lock")),
      _ => panic!("expected streaming SSE body"),
    }
  }

  pub(crate) async fn next_chunk_raw(&mut self) -> Option<Result<Vec<u8>, cordis_server::ServerError>> {
    futures_util::StreamExt::next(&mut self.0).await.map(|r| r.map(|b| b.to_vec()))
  }

  pub(crate) async fn next_chunk(&mut self) -> String {
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(2), self.next_chunk_raw()).await.expect("SSE chunk timeout").expect("SSE stream ended").expect("SSE chunk ok");
    String::from_utf8(chunk).expect("UTF-8 SSE")
  }
}

/// Reads the first SSE chunk from a streaming cordis-server `HttpResponseData`.
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) async fn next_sse_chunk(resp: &mut cordis_server::HttpResponseData) -> String {
  SseBodyStream::from_response(resp).next_chunk().await
}

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) struct HmrTestClient {
  _ctx: cordis_core::Context,
  server: cordis_server::Server,
  handle: std::sync::Arc<cordis_server::FallbackHandle>,
}

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
impl Drop for HmrTestClient {
  fn drop(&mut self) {
    self.handle.dispose();
  }
}

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
impl HmrTestClient {
  pub(crate) fn new(ctrl: &cordis_cli::HmrHttpControl) -> Self {
    let ctx = cordis_core::Context::new();
    let server = cordis_server::Server::new_in_memory(&ctx, cordis_server::ServerConfig::default()).expect("in-memory server");
    let handle = ctrl.mount(&ctx, &server).expect("mount HMR HTTP control");
    Self { _ctx: ctx, server, handle }
  }

  pub(crate) async fn send(&self, method: &str, uri: &str, headers: &[(&str, &str)], body: &[u8]) -> cordis_server::HttpResponseData {
    let mut hdrs = cordis_server::Headers::new();
    for (k, v) in headers {
      hdrs.append(*k, *v);
    }
    let req = cordis_server::Request::new(method, uri, hdrs, (!body.is_empty()).then(|| body.to_vec()), cordis_server::BodyLimit::default());
    self.server.inject(req).await
  }

  pub(crate) async fn close(self) {
    self.handle.dispose();
    let _ = self._ctx.fiber().dispose().await;
  }
}

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub(crate) async fn spawn_test_http_server<F, Fut>(handler: F) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>)
where
  F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind test HTTP listener");
  let addr = listener.local_addr().expect("test HTTP local_addr");
  let handler = std::sync::Arc::new(handler);
  let task = tokio::spawn(async move {
    while let Ok((sock, _)) = listener.accept().await {
      let h = std::sync::Arc::clone(&handler);
      tokio::spawn(async move { h(sock).await });
    }
  });
  (addr, task)
}

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) fn free_loopback_port() -> u16 {
  let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
  probe.local_addr().expect("loopback local_addr").port()
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) mod wasm_helpers {
  #[cfg(feature = "hmr")]
  use std::sync::Arc;

  #[cfg(feature = "hmr")]
  use cordis_fs::local::LocalFs;
  #[cfg(feature = "hmr")]
  use cordis_fs::{Fs, FsProvider};
  #[cfg(feature = "hmr")]
  use serde::{Deserialize, Serialize};

  pub(crate) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
      use std::fmt::Write;
      let _ = write!(out, "\\{b:02x}");
    }
    out
  }

  /// Selects which `cordis:plugin/host@1.0.0` functions a test guest component imports.
  #[derive(Clone, Copy, Default)]
  pub(crate) struct HostImports {
    pub(crate) call: bool,
    pub(crate) provide: bool,
    pub(crate) emit: bool,
    pub(crate) log: bool,
  }

  impl HostImports {
    pub(crate) const NONE: Self = Self { call: false, provide: false, emit: false, log: false };
    #[cfg(any(feature = "server", feature = "ssr", feature = "template", feature = "timer"))]
    pub(crate) const CALL_ONLY: Self = Self { call: true, provide: false, emit: false, log: false };
  }

  const GUEST_EXPORT_WAT: &str = r#"
  (func $lifted_apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc))
  )
  (func $lifted_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc))
  )
  (func $lifted_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc))
  )
  (func $lifted_dispose
    (canon lift (core func $impl_inst "dispose") (memory $mem) (realloc $realloc))
  )

  (instance $guest_inst
    (export "apply" (func $lifted_apply))
    (export "on-event" (func $lifted_on_event))
    (export "on-call" (func $lifted_on_call))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
"#;

  /// Builds a Component Model `.wasm` binary implementing `cordis:plugin/guest@1.0.0`.
  ///
  /// Provides a shared linear memory (`$mem`, `init_pages` pages) and bump-allocator `realloc`
  /// starting at `heap_start`, optionally imports selected `cordis:plugin/host@1.0.0` functions
  /// into `$impl_mod` under `"host"`, and wraps `impl_body` inside `(core module $impl_mod ...)`.
  pub(crate) fn build_guest_component_wasm(imports: HostImports, init_pages: usize, heap_start: usize, impl_body: &str) -> Vec<u8> {
    let any_host = imports.call || imports.provide || imports.emit || imports.log;

    let mut host_import_block = String::new();
    let mut host_lower_block = String::new();
    let mut impl_host_imports = String::new();
    let mut host_with_exports = String::new();

    if any_host {
      host_import_block.push_str("  (import \"cordis:plugin/host@1.0.0\" (instance $host\n");
      if imports.log {
        host_import_block.push_str("    (type $level (enum \"trace\" \"debug\" \"info\" \"warn\" \"error\"))\n");
        host_import_block.push_str("    (export \"level\" (type $level_t (eq $level)))\n");
        host_import_block.push_str("    (export \"log\" (func $log (param \"level\" $level_t) (param \"message\" string)))\n");
        host_lower_block.push_str("  (alias export $host \"log\" (func $host_log))\n");
        host_lower_block.push_str("  (core func $host_log_lower (canon lower (func $host_log) (memory $mem)))\n");
        impl_host_imports.push_str("    (import \"host\" \"log\" (func $log (param i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"log\" (func $host_log_lower))\n");
      }
      if imports.emit {
        host_import_block.push_str("    (export \"emit\" (func $emit (param \"topic\" string) (param \"payload\" (list u8)) (result (result u32 (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"emit\" (func $host_emit))\n");
        host_lower_block.push_str("  (core func $host_emit_lower (canon lower (func $host_emit) (memory $mem) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"emit\" (func $emit (param i32 i32 i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"emit\" (func $host_emit_lower))\n");
      }
      if imports.provide {
        host_import_block.push_str("    (export \"provide\" (func $provide (param \"service\" string) (result (result (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"provide\" (func $host_provide))\n");
        host_lower_block.push_str("  (core func $host_provide_lower (canon lower (func $host_provide) (memory $mem) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"provide\" (func $provide (param i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"provide\" (func $host_provide_lower))\n");
      }
      if imports.call {
        host_import_block
          .push_str("    (export \"call\" (func $call (param \"service\" string) (param \"method\" string) (param \"payload\" (list u8)) (result (result (list u8) (error string)))))\n");
        host_lower_block.push_str("  (alias export $host \"call\" (func $host_call))\n");
        host_lower_block.push_str("  (core func $host_call_lower (canon lower (func $host_call) (memory $mem) (realloc $realloc)))\n");
        impl_host_imports.push_str("    (import \"host\" \"call\" (func $call (param i32 i32 i32 i32 i32 i32 i32)))\n");
        host_with_exports.push_str("      (export \"call\" (func $host_call_lower))\n");
      }
      host_import_block.push_str("  ))\n");
    }

    let host_with_clause = if any_host { format!("    (with \"host\" (instance\n{host_with_exports}    ))\n") } else { String::new() };

    let wat = format!(
      r#"
(component
{host_import_block}  (core module $mem_mod
    (memory (export "memory") {init_pages})
    (global $bump (mut i32) (i32.const {heap_start}))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get 2) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get 3)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $mem))
  (alias core export $mem_inst "realloc" (core func $realloc))
{host_lower_block}  (core module $impl_mod
    (import "env" "memory" (memory 1))
{impl_host_imports}{impl_body}
  )
  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $mem))))
{host_with_clause}  ))
{GUEST_EXPORT_WAT}
)
"#
    );

    wat::parse_str(&wat).expect("valid guest component WAT")
  }

  /// Builds a Component Model `.wasm` binary that executes each `(service, method, payload)` host
  /// `$call` during `apply` (optionally propagating the first error) and returns `on_call_bytes`
  /// from `on-call`.
  pub(crate) fn build_apply_calls_wasm(calls: &[(&str, &str, &[u8])], on_call_bytes: &[u8], propagate_apply_err: bool) -> Vec<u8> {
    let mut data_segs = String::new();
    let mut apply_calls = String::new();
    let mut off = 512usize;
    let align16 = |x: usize| (x + 15) & !15;
    for &(svc, method, payload) in calls {
      let svc_off = off;
      off = align16(off + svc.len().max(1));
      let m_off = off;
      off = align16(off + method.len().max(1));
      let p_off = off;
      off = align16(off + payload.len().max(1));
      let svc_hex = escape_wat_bytes(svc.as_bytes());
      let m_hex = escape_wat_bytes(method.as_bytes());
      let p_hex = escape_wat_bytes(payload);
      use std::fmt::Write;
      let _ = writeln!(data_segs, "    (data (i32.const {svc_off}) \"{svc_hex}\")");
      let _ = writeln!(data_segs, "    (data (i32.const {m_off}) \"{m_hex}\")");
      if !payload.is_empty() {
        let _ = writeln!(data_segs, "    (data (i32.const {p_off}) \"{p_hex}\")");
      }
      let _ = writeln!(
        apply_calls,
        "      (call $call (i32.const {svc_off}) (i32.const {}) (i32.const {m_off}) (i32.const {}) (i32.const {p_off}) (i32.const {}) (i32.const 128))",
        svc.len(),
        method.len(),
        payload.len()
      );
      if propagate_apply_err {
        apply_calls.push_str(
          "      (if (i32.ne (i32.load8_u (i32.const 128)) (i32.const 0)) (then (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.load (i32.const 132))) (i32.store (i32.const 264) (i32.load (i32.const 136))) (return (i32.const 256))))\n",
        );
      }
    }
    let resp_off = off;
    let resp_len = on_call_bytes.len();
    if resp_len > 0 {
      use std::fmt::Write;
      let _ = writeln!(data_segs, "    (data (i32.const {resp_off}) \"{}\")", escape_wat_bytes(on_call_bytes));
      off = align16(off + resp_len);
    }
    let heap_start = align16(off.max(4096) + 64);
    let init_pages = (heap_start + 65536).div_ceil(65536);
    let imports = if calls.is_empty() { HostImports::NONE } else { HostImports { call: true, ..HostImports::NONE } };
    let body = format!(
      r#"{data_segs}    (func (export "apply") (param i32 i32) (result i32)
{apply_calls}      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const {resp_off}))
      (i32.store (i32.const 264) (i32.const {resp_len}))
      (i32.const 256)
    )
    (func (export "dispose"))"#
    );
    build_guest_component_wasm(imports, init_pages, heap_start, &body)
  }

  /// Builds a minimal Component Model `.wasm` binary implementing `cordis:plugin/guest@1.0.0`
  /// that returns `call_bytes` from `on-call`.
  pub(crate) fn build_static_plugin_wasm(call_bytes: &[u8], _event_bytes: &[u8]) -> Vec<u8> {
    build_apply_calls_wasm(&[], call_bytes, false)
  }

  /// Builds a minimal no-op Component Model `.wasm` plugin binary.
  pub(crate) fn build_minimal_plugin_wasm() -> Vec<u8> {
    build_static_plugin_wasm(&[], &[])
  }

  /// Builds a Component Model `.wasm` binary whose `guest.apply` traps with `unreachable`.
  #[cfg(feature = "hmr")]
  pub(crate) fn build_trapping_init_plugin_wasm() -> Vec<u8> {
    build_guest_component_wasm(
      HostImports::NONE,
      1,
      4096,
      r#"    (func (export "apply") (param i32 i32) (result i32)
      unreachable
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))"#,
    )
  }

  /// Builds a Component Model `.wasm` plugin that calls `ssr::render_template` with `req`
  /// during `apply` and forwards `Ok`/`Err` payloads to `probe::ok` / `probe::err`.
  #[cfg(feature = "template")]
  pub(crate) fn build_render_template_wasm(req: &cordis_package_sdk::services::ssr::RenderTemplateRequest) -> Vec<u8> {
    let req_bytes = cordis_package_wasm::encode_postcard(req).expect("encode RenderTemplateRequest");
    let req_hex = escape_wat_bytes(&req_bytes);
    let req_len = req_bytes.len();
    let body = format!(
      r#"    (data (i32.const 512) "ssr")
    (data (i32.const 520) "render_template")
    (data (i32.const 544) "probe")
    (data (i32.const 552) "ok")
    (data (i32.const 560) "err")
    (data (i32.const 1024) "{req_hex}")
    (func (export "apply") (param i32 i32) (result i32)
      (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const 15) (i32.const 1024) (i32.const {req_len}) (i32.const 128))
      (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
        (then (call $call (i32.const 544) (i32.const 5) (i32.const 552) (i32.const 2) (i32.load (i32.const 132)) (i32.load (i32.const 136)) (i32.const 160)))
        (else (call $call (i32.const 544) (i32.const 5) (i32.const 560) (i32.const 3) (i32.load (i32.const 132)) (i32.load (i32.const 136)) (i32.const 160)))
      )
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))"#
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &body)
  }

  #[cfg(feature = "hmr")]
  pub(crate) fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    let local = Arc::new(LocalFs::new());
    let guard = fs.mount("file:", local as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
  }

  #[cfg(feature = "hmr")]
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub(crate) struct PluginVersion {
    pub(crate) version: String,
    pub(crate) build: u32,
  }

  #[cfg(feature = "hmr")]
  pub(crate) fn extract_body_bytes(resp: cordis_server::HttpResponseData) -> Vec<u8> {
    match resp.body {
      cordis_server::FinalizedBody::Bytes(bytes) => bytes.to_vec(),
      cordis_server::FinalizedBody::Empty => Vec::new(),
      _ => panic!("expected in-memory Bytes body"),
    }
  }

  /// Writes `wasm_bytes` to `wasm_path`, signs it with `kp`, and writes the `.wasm.sig` sidecar.
  pub(crate) fn write_signed_wasm(kp: &cordis_integrity::MlDsa65Keypair, wasm_path: &std::path::Path, wasm_bytes: &[u8], plugin_name: Option<&str>) -> std::path::PathBuf {
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(wasm_path);
    let env = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, plugin_name.map(str::to_owned), None).expect("sign wasm artifact");
    let sig_bytes = cordis_package_wasm::encode_wasm_envelope(&env).expect("encode wasm signature envelope");
    std::fs::write(wasm_path, wasm_bytes).expect("write wasm");
    std::fs::write(&sig_path, sig_bytes).expect("write wasm sig");
    sig_path
  }

  /// Signs `wasm_bytes` bound to `manifest` and attaches the signature.
  pub(crate) fn sign_manifest_in_place(kp: &cordis_integrity::MlDsa65Keypair, manifest: &mut cordis_package_wasm::WasmPluginManifest, wasm_bytes: &[u8]) {
    let sig = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(&*manifest)).expect("sign manifest");
    manifest.signature = Some(sig);
  }

  /// Creates a `WasmPluginLoader` with `limits` and `WasmTrustPolicy::AllowUnsigned`.
  pub(crate) fn allow_unsigned_loader_with_limits(limits: cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmPluginLoader {
    cordis_package_wasm::WasmPluginLoader::new(limits).expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
  }

  /// Creates a `WasmPluginLoader` with `WasmTrustPolicy::Strict` trusting `keys`.
  pub(crate) fn strict_wasm_loader(keys: &[&cordis_integrity::MlDsa65PublicKey]) -> cordis_package_wasm::WasmPluginLoader {
    let mut store = cordis_integrity::TrustStore::new();
    for &k in keys {
      store = store.with_key(k.clone());
    }
    cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(cordis_package_wasm::WasmTrustPolicy::Strict)
  }

  /// Compiles in-memory WASM bytes and converts them into a `cordis_core::Component`.
  pub(crate) async fn compile_bytes_component_with(loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions) -> cordis_core::Component {
    let compiled =
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: name.into(), bytes }, cordis_package_wasm::CompileOptions::default()).await.expect("compile wasm").expect("compiled wasm");
    loader.into_component(compiled, opts).expect("into_component")
  }

  /// Compiles in-memory WASM bytes into a `Component` injecting `inject` service names.
  pub(crate) async fn compile_bytes_component(loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, inject: &[&str]) -> cordis_core::Component {
    let opts = cordis_package_wasm::ComponentOptions {
      inject: if inject.is_empty() { cordis_core::Inject::default() } else { cordis_core::Inject::from_names(inject.iter().copied()) },
      ..cordis_package_wasm::ComponentOptions::default()
    };
    compile_bytes_component_with(loader, name, bytes, opts).await
  }

  /// Compiles, mounts with empty `WasmPluginConfig`, and settles a WASM plugin fiber.
  pub(crate) async fn mount_wasm_bytes_with(
    ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions,
  ) -> cordis_core::Fiber {
    let comp = compile_bytes_component_with(loader, name, bytes, opts).await;
    let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).expect("mount wasm component");
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
    fiber
  }

  /// Compiles, mounts with empty `WasmPluginConfig`, and settles a WASM plugin fiber injecting `inject`.
  pub(crate) async fn mount_wasm_bytes(ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, inject: &[&str]) -> cordis_core::Fiber {
    let comp = compile_bytes_component(loader, name, bytes, inject).await;
    let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).expect("mount wasm component");
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
    fiber
  }

  #[cfg(feature = "server")]
  pub(crate) fn build_wasi_http_responder_wasm(status: u16, body: &str) -> Vec<u8> {
    let body_len = body.len();
    let wat = format!(
      r#"(component
  (import "wasi:io/error@0.2.0" (instance $io-error (export "error" (type $e (sub resource)))))
  (alias export $io-error "error" (type $error))
  (import "wasi:io/poll@0.2.0" (instance $io-poll
    (export "pollable" (type $p (sub resource)))
    (export "[method]pollable.ready" (func (param "self" (borrow $p)) (result bool)))
    (export "[method]pollable.block" (func (param "self" (borrow $p))))
  ))
  (alias export $io-poll "pollable" (type $pollable))
  (import "wasi:io/streams@0.2.0" (instance $io-streams
    (alias outer 1 $error (type $e-outer)) (export "error" (type $e (eq $e-outer)))
    (alias outer 1 $pollable (type $p-outer)) (export "pollable" (type $p (eq $p-outer)))
    (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
    (export "stream-error" (type $se (eq $se-def)))
    (export "input-stream" (type $is (sub resource)))
    (export "output-stream" (type $os (sub resource)))
    (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))
  ))
  (alias export $io-streams "output-stream" (type $output-stream))
  (import "wasi:http/types@0.2.0" (instance $http-types
    (alias outer 1 $output-stream (type $os-outer)) (export "output-stream" (type $os (eq $os-outer)))
    (type $dns-def (record (field "rcode" (option string)) (field "info-code" (option u16))))
    (export "DNS-error-payload" (type $dns (eq $dns-def)))
    (type $tls-def (record (field "alert-id" (option u8)) (field "alert-message" (option string))))
    (export "TLS-alert-received-payload" (type $tls (eq $tls-def)))
    (type $fsp-def (record (field "field-name" (option string)) (field "field-size" (option u32))))
    (export "field-size-payload" (type $fsp (eq $fsp-def)))
    (type $ec-def (variant
      (case "DNS-timeout") (case "DNS-error" $dns) (case "destination-not-found") (case "destination-unavailable")
      (case "destination-IP-prohibited") (case "destination-IP-unroutable") (case "connection-refused") (case "connection-terminated")
      (case "connection-timeout") (case "connection-read-timeout") (case "connection-write-timeout") (case "connection-limit-reached")
      (case "TLS-protocol-error") (case "TLS-certificate-error") (case "TLS-alert-received" $tls) (case "HTTP-request-denied")
      (case "HTTP-request-length-required") (case "HTTP-request-body-size" (option u64)) (case "HTTP-request-method-invalid")
      (case "HTTP-request-URI-invalid") (case "HTTP-request-URI-too-long") (case "HTTP-request-header-section-size" (option u32))
      (case "HTTP-request-header-size" (option $fsp)) (case "HTTP-request-trailer-section-size" (option u32))
      (case "HTTP-request-trailer-size" $fsp) (case "HTTP-response-incomplete") (case "HTTP-response-header-section-size" (option u32))
      (case "HTTP-response-header-size" $fsp) (case "HTTP-response-body-size" (option u64)) (case "HTTP-response-trailer-section-size" (option u32))
      (case "HTTP-response-trailer-size" $fsp) (case "HTTP-response-transfer-coding" (option string)) (case "HTTP-response-content-coding" (option string))
      (case "HTTP-response-timeout") (case "HTTP-upgrade-failed") (case "HTTP-protocol-error") (case "loop-detected")
      (case "configuration-error") (case "internal-error" (option string))
    ))
    (export "error-code" (type $ec (eq $ec-def)))
    (type $he-def (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
    (export "header-error" (type $he (eq $he-def)))
    (export "fields" (type $fields (sub resource))) (export "incoming-request" (type $inc-req (sub resource)))
    (export "response-outparam" (type $resp-out (sub resource))) (export "outgoing-response" (type $out-resp (sub resource)))
    (export "outgoing-body" (type $out-body (sub resource)))
    (export "[constructor]fields" (func (result (own $fields))))
    (export "[method]fields.append" (func (param "self" (borrow $fields)) (param "name" string) (param "value" (list u8)) (result (result (error $he)))))
    (export "[constructor]outgoing-response" (func (param "headers" (own $fields)) (result (own $out-resp))))
    (export "[method]outgoing-response.set-status-code" (func (param "self" (borrow $out-resp)) (param "status-code" u16) (result (result))))
    (export "[method]outgoing-response.body" (func (param "self" (borrow $out-resp)) (result (result (own $out-body)))))
    (export "[method]outgoing-body.write" (func (param "self" (borrow $out-body)) (result (result (own $os)))))
    (export "[static]outgoing-body.finish" (func (param "this" (own $out-body)) (param "trailers" (option (own $fields))) (result (result (error $ec)))))
    (export "[static]response-outparam.set" (func (param "param" (own $resp-out)) (param "response" (result (own $out-resp) (error $ec)))))
  ))
  (core module $mem-mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 4096)
    (data (i32.const 1024) "content-type") (data (i32.const 1040) "text/plain") (data (i32.const 1100) "{body}")
  )
  (core instance $mem-inst (instantiate $mem-mod))
  (alias core export $mem-inst "memory" (core memory $mem)) (alias core export $mem-inst "realloc" (core func $realloc))
  (alias export $http-types "[constructor]fields" (func $fields-new)) (alias export $http-types "[method]fields.append" (func $fields-append))
  (alias export $http-types "[constructor]outgoing-response" (func $resp-new)) (alias export $http-types "[method]outgoing-response.set-status-code" (func $resp-set-status))
  (alias export $http-types "[method]outgoing-response.body" (func $resp-body)) (alias export $http-types "[method]outgoing-body.write" (func $body-write))
  (alias export $http-types "[static]outgoing-body.finish" (func $body-finish)) (alias export $http-types "[static]response-outparam.set" (func $outparam-set))
  (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $stream-write)) (alias export $io-streams "output-stream" (type $os-ty))
  (core func $c-fields-new (canon lower (func $fields-new))) (core func $c-fields-append (canon lower (func $fields-append) (memory $mem)))
  (core func $c-resp-new (canon lower (func $resp-new))) (core func $c-resp-set-status (canon lower (func $resp-set-status)))
  (core func $c-resp-body (canon lower (func $resp-body) (memory $mem))) (core func $c-body-write (canon lower (func $body-write) (memory $mem)))
  (core func $c-body-finish (canon lower (func $body-finish) (memory $mem) (realloc $realloc))) (core func $c-outparam-set (canon lower (func $outparam-set) (memory $mem)))
  (core func $c-stream-write (canon lower (func $stream-write) (memory $mem) (realloc $realloc))) (core func $c-stream-drop (canon resource.drop $os-ty))
  (core module $impl
    (import "env" "memory" (memory 1)) (import "env" "fields-new" (func $fields-new (result i32)))
    (import "env" "fields-append" (func $fields-append (param i32 i32 i32 i32 i32 i32))) (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
    (import "env" "resp-set-status" (func $resp-set-status (param i32 i32) (result i32))) (import "env" "resp-body" (func $resp-body (param i32 i32)))
    (import "env" "body-write" (func $body-write (param i32 i32))) (import "env" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32))) (import "env" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
    (import "env" "stream-drop" (func $stream-drop (param i32)))
    (func (export "handle") (param $req i32) (param $out i32)
      (local $hdrs i32) (local $resp i32) (local $body i32) (local $stream i32)
      (local.set $hdrs (call $fields-new))
      (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 12) (i32.const 1040) (i32.const 10) (i32.const 2048))
      (local.set $resp (call $resp-new (local.get $hdrs)))
      (drop (call $resp-set-status (local.get $resp) (i32.const {status})))
      (call $resp-body (local.get $resp) (i32.const 2048)) (local.set $body (i32.load (i32.const 2052)))
      (call $body-write (local.get $body) (i32.const 2048)) (local.set $stream (i32.load (i32.const 2052)))
      (call $stream-write (local.get $stream) (i32.const 1100) (i32.const {body_len}) (i32.const 2048))
      (call $stream-drop (local.get $stream))
      (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
      (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
    )
  )
  (core instance $impl-inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $mem)) (export "fields-new" (func $c-fields-new)) (export "fields-append" (func $c-fields-append))
    (export "resp-new" (func $c-resp-new)) (export "resp-set-status" (func $c-resp-set-status)) (export "resp-body" (func $c-resp-body))
    (export "body-write" (func $c-body-write)) (export "body-finish" (func $c-body-finish)) (export "outparam-set" (func $c-outparam-set))
    (export "stream-write" (func $c-stream-write)) (export "stream-drop" (func $c-stream-drop))
  ))))
  (alias export $http-types "incoming-request" (type $inc-req)) (alias export $http-types "response-outparam" (type $resp-out))
  (func $lifted-handle (param "request" (own $inc-req)) (param "response-out" (own $resp-out)) (canon lift (core func $impl-inst "handle")))
  (instance $ih (export "incoming-request" (type $inc-req)) (export "response-outparam" (type $resp-out)) (export "handle" (func $lifted-handle)))
  (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
)"#
    );
    wat::parse_str(&wat).expect("parse wasi:http responder component WAT")
  }

  #[cfg(feature = "hmr")]
  pub(crate) async fn next_hmr_event(rx: &mut tokio::sync::broadcast::Receiver<cordis_cli::HmrEventEnvelope>, mut pred: impl FnMut(&cordis_cli::ReloadEvent) -> bool) -> cordis_cli::ReloadEvent {
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
      loop {
        let env = rx.recv().await.expect("hmr broadcast recv");
        if pred(&env.event) {
          return env.event;
        }
      }
    })
    .await
    .expect("timed out waiting for HMR event")
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use wasm_helpers::*;
