#![allow(dead_code)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use crate::common_temp_dir::TempDir;
use std::ops::Deref;
use std::path::{Path, PathBuf};
#[track_caller]
pub(crate) fn assert_err_contains<T, E: std::fmt::Display>(res: Result<T, E>, needle: &str) {
  let err = match res {
    Err(e) => e.to_string(),
    Ok(_) => panic!("expected Err containing {needle:?}, got Ok"),
  };
  assert!(err.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()), "expected error containing {needle:?}, got: {err}");
}
#[cfg(feature = "runtime")]
pub(crate) fn obj(entries: impl IntoIterator<Item = (&'static str, cordis_spec::ConfigValue)>) -> cordis_spec::ConfigValue {
  cordis_spec::ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}
#[cfg(feature = "runtime")]
pub(crate) use crate::common_cfg_val::cfg_val;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_string()).collect()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn no_env_opts() -> cordis_cli::EnvLoadOptions {
  cordis_cli::EnvLoadOptions { no_env: true, ..cordis_cli::EnvLoadOptions::default() }
}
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
    Self { cfg_path: path.join("cordis.yml"), dir: TempDir::from_existing(path) }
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
  pub(crate) fn worker_config_no_env(&self) -> cordis_cli::WorkerConfig {
    cordis_cli::WorkerConfig { watch: false, env: no_env_opts(), ..self.worker_config() }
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn doctor_opts(cfg_path: impl AsRef<Path>) -> cordis_cli::DoctorOptions {
  cordis_cli::DoctorOptions { path: cfg_path.as_ref().to_string_lossy().into_owned(), env: no_env_opts(), ..cordis_cli::DoctorOptions::default() }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn build_opts(cfg_path: impl AsRef<Path>) -> cordis_cli::BuildOptions {
  cordis_cli::BuildOptions { path: cfg_path.as_ref().to_string_lossy().into_owned(), env: no_env_opts(), ..cordis_cli::BuildOptions::default() }
}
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: Option<&std::collections::BTreeMap<String, String>>) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  try_boot_runtime_with_trust_keys(cfg, env, &[]).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: &std::collections::BTreeMap<String, String>) -> cordis_cli::NativeRuntime {
  try_boot_runtime_with_env(cfg, Some(env)).await.expect("boot runtime")
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime(cfg: &cordis_cli::WorkerConfig) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  try_boot_runtime_with_env(cfg, Some(&std::collections::BTreeMap::new())).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime(cfg: &cordis_cli::WorkerConfig) -> cordis_cli::NativeRuntime {
  try_boot_runtime(cfg).await.expect("boot runtime")
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_trust_keys(
  cfg: &cordis_cli::WorkerConfig, env: Option<&std::collections::BTreeMap<String, String>>, keys: &[cordis_integrity::MlDsa65PublicKey],
) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  let svc = cordis_cli::build_logger(cfg)?;
  cordis_cli::NativeRuntime::boot(cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: env, extra_trust_keys: keys, ..Default::default() }).await
}
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub(crate) fn ssr_rpc_pair() -> (cordis_cli::wasm_bridges::SsrBridge, cordis_package_wasm::WasmRpcService) {
  let bridge = cordis_cli::wasm_bridges::SsrBridge::new();
  let rpc = cordis_cli::wasm_bridges::ssr_rpc_service(bridge.clone());
  (bridge, rpc)
}
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub(crate) fn provide_ssr_bridge(ctx: &cordis_core::Context) -> (cordis_cli::wasm_bridges::SsrBridge, cordis_core::Disposable) {
  let (bridge, rpc) = ssr_rpc_pair();
  let disp = ctx.provide_named(cordis_package_sdk::SERVICE_SSR, std::sync::Arc::new(rpc)).expect("provide SERVICE_SSR");
  (bridge, disp)
}
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) fn hmr_unsigned_harness() -> (cordis_core::Context, cordis_package_wasm::WasmPluginLoader, cordis_cli::WasmHmr) {
  let ctx = cordis_core::Context::new();
  let loader = allow_unsigned_wasm_loader();
  let hmr = cordis_cli::WasmHmr::with_defaults(ctx.clone(), loader.clone());
  (ctx, loader, hmr)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! mt_test {
  ($(#[$meta:meta])* $name:ident, $body:expr) => {
    $(#[$meta])* #[tokio::test(flavor = "multi_thread", worker_threads = 2)] async fn $name() { $body.await }
  };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use mt_test;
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn base_worker_config(cfg_path: impl AsRef<Path>) -> cordis_cli::WorkerConfig {
  cordis_cli::WorkerConfig { path: cfg_path.as_ref().to_string_lossy().into_owned(), ..cordis_cli::WorkerConfig::default() }
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) fn allow_unsigned_wasm_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub(crate) async fn start_loopback_server(ctx: &cordis_core::Context) -> cordis_server::Server {
  cordis_server::Server::start(ctx, cordis_server::ServerConfig { host: "127.0.0.1".into(), port: 0, ..cordis_server::ServerConfig::default() }).await.expect("start loopback server")
}
#[cfg(all(any(feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn send_raw_http_request(port: u16, raw_req: &str) -> String {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback HTTP");
  stream.write_all(raw_req.as_bytes()).await.expect("write raw HTTP request");
  let mut resp = String::new();
  stream.read_to_string(&mut resp).await.expect("read raw HTTP response");
  resp
}
#[cfg(all(any(feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn send_raw_http_get(port: u16, path: &str) -> String {
  send_raw_http_request(port, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn register_config_recorder<T: Send + 'static>(
  comps: &cordis_cli::ComponentMap, name: &str, extract: impl Fn(&cordis_spec::ConfigValue) -> Option<T> + Send + Sync + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<T>>> {
  let (seen, extract) = (std::sync::Arc::new(std::sync::Mutex::new(Vec::new())), std::sync::Arc::new(extract));
  let seen_c = std::sync::Arc::clone(&seen);
  comps.register(
    name,
    cordis_core::Component::with_config::<cordis_spec::ConfigValue, _>(move |ctx, cfg| {
      if let Some(v) = extract(&cfg) {
        seen_c.lock().unwrap().push(v);
      }
      let (sc, ex) = (std::sync::Arc::clone(&seen_c), std::sync::Arc::clone(&extract));
      let _ = ctx.fiber().on_update(move |next, _| {
        let (sc, ex) = (std::sync::Arc::clone(&sc), std::sync::Arc::clone(&ex));
        Box::pin(async move {
          if let Ok(c) = next.downcast::<cordis_spec::ConfigValue>()
            && let Some(v) = ex(&c)
          {
            sc.lock().unwrap().push(v);
          }
          Ok(())
        })
      });
      Ok(cordis_core::EffectOutput::None)
    }),
  );
  seen
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn register_latest_int_recorder(comps: &cordis_cli::ComponentMap, name: &str, field: &'static str) -> (std::sync::Arc<std::sync::Mutex<i64>>, std::sync::Arc<tokio::sync::Notify>) {
  let (latest, updated) = (std::sync::Arc::new(std::sync::Mutex::new(0i64)), std::sync::Arc::new(tokio::sync::Notify::new()));
  let (latest_c, updated_c) = (std::sync::Arc::clone(&latest), std::sync::Arc::clone(&updated));
  comps.register(
    name,
    cordis_core::Component::with_config::<cordis_spec::ConfigValue, _>(move |ctx, cfg| {
      if let Some(cordis_spec::ConfigValue::Int(n)) = cfg.get(field) {
        *latest_c.lock().unwrap() = *n;
      }
      let (lc, notify) = (std::sync::Arc::clone(&latest_c), std::sync::Arc::clone(&updated_c));
      let _ = ctx.fiber().on_update(move |next, _| {
        let (lc, notify) = (std::sync::Arc::clone(&lc), std::sync::Arc::clone(&notify));
        Box::pin(async move {
          if let Ok(c) = next.downcast::<cordis_spec::ConfigValue>()
            && let Some(cordis_spec::ConfigValue::Int(n)) = c.get(field)
          {
            *lc.lock().unwrap() = *n;
            notify.notify_waiters();
          }
          Ok(())
        })
      });
      Ok(cordis_core::EffectOutput::None)
    }),
  );
  (latest, updated)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[path = "../../../../tests/common_async.rs"]
pub(crate) mod common_async;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use common_async::wait_notified;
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
  let (signal, rx) = common_async::ready_signal();
  let _unsub = watcher.on_ready(signal);
  common_async::wait_ready(std::time::Duration::from_secs(4), rx, "watcher").await;
}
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
  std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port").local_addr().expect("loopback local_addr").port()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[path = "../../../../tests/common_wat.rs"]
pub(crate) mod common_wat;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) mod wasm_helpers {
  use super::common_wat;
  pub(crate) use common_wat::{HostImports, build_apply_calls_wasm, build_guest_component_wasm, escape_wat_bytes};
  #[cfg(feature = "hmr")]
  use cordis_fs::{Fs, FsProvider, local::LocalFs};
  #[cfg(feature = "hmr")]
  use serde::{Deserialize, Serialize};
  #[cfg(feature = "hmr")]
  use std::sync::Arc;
  pub(crate) fn build_static_plugin_wasm(call_bytes: &[u8], _event_bytes: &[u8]) -> Vec<u8> {
    build_apply_calls_wasm(&[], call_bytes, false)
  }
  pub(crate) fn build_minimal_plugin_wasm() -> Vec<u8> {
    build_static_plugin_wasm(&[], &[])
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn build_trapping_init_plugin_wasm() -> Vec<u8> {
    build_guest_component_wasm(
      HostImports::NONE,
      1,
      4096,
      r#"(func (export "apply") (param i32 i32) (result i32) unreachable)
(func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
(func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
(func (export "dispose"))"#,
    )
  }
  #[cfg(feature = "template")]
  pub(crate) fn build_render_template_wasm(req: &cordis_package_sdk::services::ssr::RenderTemplateRequest) -> Vec<u8> {
    let req_bytes = cordis_package_wasm::encode_postcard(req).expect("encode RenderTemplateRequest");
    let (req_hex, req_len) = (escape_wat_bytes(&req_bytes), req_bytes.len());
    let body = format!(
      r#"(data (i32.const 512) "ssr") (data (i32.const 520) "render_template") (data (i32.const 544) "probe") (data (i32.const 552) "ok") (data (i32.const 560) "err") (data (i32.const 1024) "{req_hex}")
(func (export "apply") (param i32 i32) (result i32)
  (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const 15) (i32.const 1024) (i32.const {req_len}) (i32.const 128))
  (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
    (then (call $call (i32.const 544) (i32.const 5) (i32.const 552) (i32.const 2) (i32.load (i32.const 132)) (i32.load (i32.const 136)) (i32.const 160)))
    (else (call $call (i32.const 544) (i32.const 5) (i32.const 560) (i32.const 3) (i32.load (i32.const 132)) (i32.load (i32.const 136)) (i32.const 160))))
  (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
(func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
(func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
(func (export "dispose"))"#
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &body)
  }
  pub(crate) const WASI_FS_OPEN_AT_IMPORTS_WAT: &str = r#"(import "wasi:filesystem/types@0.2.0" (instance $ft
    (export "descriptor" (type $descriptor (sub resource))) (type $path-flags' (flags "symlink-follow")) (export "path-flags" (type $path-flags (eq $path-flags')))
    (type $open-flags' (flags "create" "directory" "exclusive" "truncate")) (export "open-flags" (type $open-flags (eq $open-flags')))
    (type $descriptor-flags' (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory")) (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags')))
    (type $error-code' (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
    (export "error-code" (type $error-code (eq $error-code'))) (type $bdesc (borrow $descriptor)) (type $odesc (own $descriptor))
    (export "[method]descriptor.open-at" (func (param "self" $bdesc) (param "path-flags" $path-flags) (param "path" string) (param "open-flags" $open-flags) (param "flags" $descriptor-flags) (result (result $odesc (error $error-code)))))))
  (alias export $ft "descriptor" (type $d)) (type $pe (tuple (own $d) string))
  (import "wasi:filesystem/preopens@0.2.0" (instance $fp (export "get-directories" (func (result (list $pe))))))"#;
  #[cfg(feature = "hmr")]
  pub(crate) fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    std::mem::forget(fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>));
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
  pub(crate) fn write_signed_wasm(kp: &cordis_integrity::MlDsa65Keypair, wasm_path: &std::path::Path, wasm_bytes: &[u8], plugin_name: Option<&str>) -> std::path::PathBuf {
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(wasm_path);
    let env = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, plugin_name.map(str::to_owned), None).expect("sign wasm artifact");
    std::fs::write(wasm_path, wasm_bytes).expect("write wasm");
    std::fs::write(&sig_path, cordis_package_wasm::encode_wasm_envelope(&env).expect("encode wasm signature envelope")).expect("write wasm sig");
    sig_path
  }
  pub(crate) fn sign_manifest_in_place(kp: &cordis_integrity::MlDsa65Keypair, manifest: &mut cordis_package_wasm::WasmPluginManifest, wasm_bytes: &[u8]) {
    manifest.signature = Some(cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(&*manifest)).expect("sign manifest"));
  }
  pub(crate) fn allow_unsigned_loader_with_limits(limits: cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmPluginLoader {
    cordis_package_wasm::WasmPluginLoader::new(limits).expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
  }
  pub(crate) fn strict_wasm_loader(keys: &[&cordis_integrity::MlDsa65PublicKey]) -> cordis_package_wasm::WasmPluginLoader {
    let store = keys.iter().fold(cordis_integrity::TrustStore::new(), |s, &k| s.with_key(k.clone()));
    cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(cordis_package_wasm::WasmTrustPolicy::Strict)
  }
  pub(crate) async fn compile_bytes_component_with(loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions) -> cordis_core::Component {
    let compiled =
      loader.compile(cordis_package_wasm::WasmSource::Bytes { name: name.into(), bytes }, cordis_package_wasm::CompileOptions::default()).await.expect("compile wasm").expect("compiled wasm");
    loader.into_component(compiled, opts).expect("into_component")
  }
  pub(crate) async fn compile_bytes_component(loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, inject: &[&str]) -> cordis_core::Component {
    let inject = if inject.is_empty() { cordis_core::Inject::default() } else { cordis_core::Inject::from_names(inject.iter().copied()) };
    compile_bytes_component_with(loader, name, bytes, cordis_package_wasm::ComponentOptions { inject, ..cordis_package_wasm::ComponentOptions::default() }).await
  }
  pub(crate) async fn mount_wasm_bytes_with(
    ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions,
  ) -> cordis_core::Fiber {
    let comp = compile_bytes_component_with(loader, name, bytes, opts).await;
    let fiber = ctx.use_component_with(comp, std::sync::Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), cordis_core::FiberOptions::default()).expect("mount wasm component");
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
    fiber
  }
  pub(crate) async fn mount_wasm_bytes(ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, inject: &[&str]) -> cordis_core::Fiber {
    let inject = if inject.is_empty() { cordis_core::Inject::default() } else { cordis_core::Inject::from_names(inject.iter().copied()) };
    mount_wasm_bytes_with(ctx, loader, name, bytes, cordis_package_wasm::ComponentOptions { inject, ..cordis_package_wasm::ComponentOptions::default() }).await
  }
  #[cfg(feature = "server")]
  pub(crate) fn build_wasi_http_responder_wasm(status: u16, body: &str) -> Vec<u8> {
    common_wat::build_wasi_http_responder_wasm(status, body, &[])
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
