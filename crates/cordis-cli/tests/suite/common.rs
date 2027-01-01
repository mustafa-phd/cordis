#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use crate::common_temp_dir::TempDir;
use std::collections::BTreeMap;
#[cfg(feature = "runtime")]
use std::collections::{HashMap, HashSet};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use std::ops::Deref;
#[cfg(feature = "runtime")]
use std::path::Path;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use std::path::PathBuf;
#[cfg(feature = "runtime")]
use std::sync::Arc;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) const VALID_COMPONENT_WASM_A: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) const VALID_COMPONENT_WASM_B: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00];
#[cfg(feature = "runtime")]
pub(crate) fn ps(p: impl AsRef<Path>) -> String {
  p.as_ref().to_string_lossy().into_owned()
}
#[cfg(feature = "runtime")]
pub(crate) fn wr(p: impl AsRef<Path>, s: impl AsRef<[u8]>) {
  std::fs::write(p, s).unwrap();
}
#[cfg(feature = "runtime")]
pub(crate) fn rd(p: impl AsRef<Path>) -> String {
  std::fs::read_to_string(p).unwrap()
}
#[cfg(feature = "runtime")]
pub(crate) fn md(p: impl AsRef<Path>) {
  std::fs::create_dir_all(p).unwrap();
}
pub(crate) fn bmap(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
  pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}
#[cfg(feature = "runtime")]
pub(crate) fn hmap(pairs: &[(&str, &str)]) -> HashMap<String, String> {
  pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}
#[cfg(feature = "runtime")]
pub(crate) fn sset(xs: &[&str]) -> Arc<HashSet<String>> {
  Arc::new(xs.iter().map(|s| (*s).to_owned()).collect())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn host_path_env() -> BTreeMap<String, String> {
  BTreeMap::from([("PATH".into(), std::env::var("PATH").unwrap_or_default())])
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[track_caller]
pub(crate) fn has_all(hay: &str, needles: &[&str]) {
  for &n in needles {
    assert!(hay.contains(n), "missing `{n}` in:\n{hay}");
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[track_caller]
pub(crate) fn has_none(hay: &str, needles: &[&str]) {
  for &n in needles {
    assert!(!hay.contains(n), "unexpected `{n}` in:\n{hay}");
  }
}
#[cfg(feature = "runtime")]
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_string()).collect()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn no_env_opts() -> cordis_cli::EnvLoadOptions {
  cordis_cli::EnvLoadOptions { no_env: true, ..cordis_cli::EnvLoadOptions::default() }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn keygen(sk: &Path, pk: &Path, force: bool) -> Result<cordis_cli::KeygenOutput, String> {
  cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: ps(sk),
    out_public: ps(pk),
    role: Default::default(),
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force,
    json: false,
  })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn gen_key(dir: &TestProject, pfx: &str, role: cordis_cli::KeygenRole, ts: Option<String>, force: bool) -> Result<cordis_cli::KeygenOutput, String> {
  cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: ps(dir.path().join(format!("{pfx}.sk"))),
    out_public: ps(dir.path().join(format!("{pfx}.pk"))),
    role,
    out_trust_store: ts,
    encrypt: false,
    password_stdin: false,
    force,
    json: false,
  })
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) fn dev_opts(config: cordis_cli::WorkerConfig, plugins: Vec<String>) -> cordis_cli::DevOptions {
  cordis_cli::DevOptions { config, plugins, env: no_env_opts(), debounce_ms: 40, no_hmr: true, ..Default::default() }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn base_config_opts(cfg_path: &Path) -> cordis_cli::ConfigOptions {
  cordis_cli::ConfigOptions {
    path: ps(cfg_path),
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
  cordis_cli::WorkerConfig { path: ps(cfg_path), ..Default::default() }
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) fn allow_unsigned_wasm_loader() -> cordis_package_wasm::WasmPluginLoader {
  cordis_package_wasm::WasmPluginLoader::with_defaults().expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn pcaller(id: u64, limits: &cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmRpcCallerContext {
  cordis_package_wasm::WasmRpcCallerContext::for_plugin(id, Arc::new(HashSet::new()), limits)
}
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub(crate) fn ssr_rpc_pair() -> (cordis_cli::wasm_bridges::SsrBridge, cordis_package_wasm::WasmRpcService) {
  let bridge = cordis_cli::wasm_bridges::SsrBridge::new();
  (bridge.clone(), cordis_cli::wasm_bridges::ssr_rpc_service(bridge))
}
#[cfg(all(feature = "template", not(target_arch = "wasm32")))]
pub(crate) fn provide_ssr_bridge(ctx: &cordis_core::Context) -> (cordis_cli::wasm_bridges::SsrBridge, cordis_core::Disposable) {
  let (bridge, rpc) = ssr_rpc_pair();
  let disp = ctx.provide_named(cordis_package_sdk::SERVICE_SSR, Arc::new(rpc)).expect("provide SERVICE_SSR");
  (bridge, disp)
}
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) fn hmr_unsigned_harness() -> (cordis_core::Context, cordis_package_wasm::WasmPluginLoader, cordis_cli::WasmHmr) {
  let (ctx, loader) = (cordis_core::Context::new(), allow_unsigned_wasm_loader());
  (ctx.clone(), loader.clone(), cordis_cli::WasmHmr::with_defaults(ctx, loader))
}
#[cfg(all(feature = "builder", feature = "hmr", not(target_arch = "wasm32")))]
fn is_addr_in_use_msg(msg: &str) -> bool {
  let lower = msg.to_ascii_lowercase();
  lower.contains("address already in use") || lower.contains("addrinuse") || lower.contains("in use") || lower.contains("no port")
}
#[cfg(all(feature = "builder", feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) async fn spawn_dev_with_port_retry(
  mut make_opts: impl FnMut(u16) -> cordis_cli::DevOptions, penv: Option<BTreeMap<String, String>>, quiet: bool, secs: u64,
) -> (u16, tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<Result<i32, cordis_cli::BuildError>>) {
  for attempt in 0..8 {
    let port = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port").local_addr().expect("loopback local_addr").port();
    let mut opts = make_opts(port);
    opts.strict_port = true;
    let penv_c = penv.clone();
    let ((rtx, rrx), (stx, srx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
    let h = tokio::spawn(async move {
      let exec = cordis_cli::DevExec { process_env: penv_c.as_ref(), output: cordis_cli::CliOutputOptions { quiet, ..Default::default() }, ready: Some(rtx), ..Default::default() };
      cordis_cli::run_dev(opts, exec, async move {
        let _ = srx.await;
      })
      .await
    });
    match tmo(secs, "dev startup timed out", rrx).await {
      Ok(()) => return (port, stx, h),
      Err(_) => match h.await {
        Ok(Err(err)) if attempt + 1 < 8 && is_addr_in_use_msg(&err.to_string()) => continue,
        other => panic!("dev exited early on port {port}: {other:?}"),
      },
    }
  }
  unreachable!("port retry loop exhausted")
}
#[cfg(feature = "runtime")]
pub(crate) use crate::common_cfg_val::cfg_val;
#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn tmo<F: Future>(secs: u64, msg: &str, f: F) -> F::Output {
  tokio::time::timeout(std::time::Duration::from_secs(secs), f).await.expect(msg)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) struct TestProject {
  dir: TempDir,
  cfg_path: PathBuf,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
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
    let guard = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new()) as Arc<dyn cordis_fs::FsProvider>).expect("mount local fs");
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
    cordis_cli::WorkerConfig { base_url: Some(ps(self.dir.path())), ..base_worker_config(&self.cfg_path) }
  }
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) fn worker_config_no_env(&self) -> cordis_cli::WorkerConfig {
    cordis_cli::WorkerConfig { watch: false, env: no_env_opts(), ..self.worker_config() }
  }
  #[cfg(all(feature = "runtime", feature = "json", not(target_arch = "wasm32")))]
  pub(crate) fn config_opts(&self) -> cordis_cli::ConfigOptions {
    base_config_opts(&self.cfg_path)
  }
  #[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
  pub(crate) fn dev_opts(&self, cfg: cordis_cli::WorkerConfig, plugins: Vec<String>) -> cordis_cli::DevOptions {
    dev_opts(cfg, plugins)
  }
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) async fn start_inc_cfg(&self, cfg: cordis_cli::IncludeConfig, comps: cordis_cli::ComponentMap) -> (cordis_core::Context, cordis_fs::MountGuard, cordis_cli::Include) {
    let (fs, guard) = self.local_fs();
    let ctx = cordis_core::Context::new();
    let inc = cordis_cli::Include::start(ctx.clone(), fs, cfg, comps).await.expect("Include::start");
    inc.settle().await.expect("Include::settle");
    (ctx, guard, inc)
  }
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) async fn start_inc(&self, comps: cordis_cli::ComponentMap) -> (cordis_core::Context, cordis_fs::MountGuard, cordis_cli::Include) {
    self.start_inc_cfg(cordis_cli::IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Deref for TestProject {
  type Target = Path;
  fn deref(&self) -> &Self::Target {
    self.dir.path()
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl AsRef<Path> for TestProject {
  fn as_ref(&self) -> &Path {
    self.dir.path()
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl AsRef<std::ffi::OsStr> for TestProject {
  fn as_ref(&self) -> &std::ffi::OsStr {
    self.dir.path().as_os_str()
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: Option<&BTreeMap<String, String>>) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  try_boot_runtime_with_trust_keys(cfg, env, &[]).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime_with_env(cfg: &cordis_cli::WorkerConfig, env: &BTreeMap<String, String>) -> cordis_cli::NativeRuntime {
  try_boot_runtime_with_env(cfg, Some(env)).await.expect("boot runtime")
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime(cfg: &cordis_cli::WorkerConfig) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  try_boot_runtime_with_env(cfg, Some(&BTreeMap::new())).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn boot_runtime(cfg: &cordis_cli::WorkerConfig) -> cordis_cli::NativeRuntime {
  try_boot_runtime(cfg).await.expect("boot runtime")
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn try_boot_runtime_with_trust_keys(
  cfg: &cordis_cli::WorkerConfig, env: Option<&BTreeMap<String, String>>, keys: &[cordis_integrity::MlDsa65PublicKey],
) -> Result<cordis_cli::NativeRuntime, cordis_cli::StartupError> {
  let svc = cordis_cli::build_logger(cfg)?;
  cordis_cli::NativeRuntime::boot(cfg, &svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: env, extra_trust_keys: keys, ..Default::default() }).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn rpc_ok<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
  svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str, req: &Req,
) -> Resp {
  let raw = svc.call_with_context(caller, method, cordis_package_wasm::encode_postcard(req).unwrap()).await.unwrap_or_else(|e| panic!("{method} failed: {e}"));
  cordis_package_wasm::decode_postcard(&raw).unwrap_or_else(|e| panic!("decode {method}: {e}"))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn rpc_unit<Req: serde::Serialize>(svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str, req: &Req) {
  svc.call_with_context(caller, method, cordis_package_wasm::encode_postcard(req).unwrap()).await.unwrap_or_else(|e| panic!("{method} failed: {e}"));
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn rpc_err<Req: serde::Serialize>(svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str, req: &Req) -> String {
  svc.call_with_context(caller, method, cordis_package_wasm::encode_postcard(req).unwrap()).await.unwrap_err()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn rpc_empty_ok<Resp: serde::de::DeserializeOwned>(svc: &cordis_package_wasm::WasmRpcService, caller: &cordis_package_wasm::WasmRpcCallerContext, method: &str) -> Resp {
  let raw = svc.call_with_context(caller, method, vec![]).await.unwrap_or_else(|e| panic!("{method} failed: {e}"));
  cordis_package_wasm::decode_postcard(&raw).unwrap_or_else(|e| panic!("decode {method}: {e}"))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! mt_test {
  ($(#[$meta:meta])* $name:ident, $body:expr) => {
    $(#[$meta])* #[tokio::test(flavor = "multi_thread", worker_threads = 2)] async fn $name() { $body.await }
  };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use mt_test;
#[cfg(all(feature = "server", any(feature = "http", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn start_loopback_server(ctx: &cordis_core::Context) -> cordis_server::Server {
  cordis_server::Server::start(ctx, cordis_server::ServerConfig { host: "127.0.0.1".into(), port: 0, ..Default::default() }).await.expect("start loopback server")
}
#[cfg(all(any(feature = "server", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn send_raw_http_request(port: u16, raw_req: &str) -> String {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback HTTP");
  stream.write_all(raw_req.as_bytes()).await.expect("write raw HTTP request");
  let mut resp = Vec::new();
  stream.read_to_end(&mut resp).await.expect("read raw HTTP response");
  String::from_utf8_lossy(&resp).into_owned()
}
#[cfg(all(any(feature = "server", all(feature = "hmr", feature = "template")), not(target_arch = "wasm32")))]
pub(crate) async fn send_raw_http_get(port: u16, path: &str) -> String {
  send_raw_http_request(port, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")).await
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn register_config_recorder<T: Send + 'static>(
  comps: &cordis_cli::ComponentMap, name: &str, extract: impl Fn(&cordis_spec::ConfigValue) -> Option<T> + Send + Sync + 'static,
) -> Arc<std::sync::Mutex<Vec<T>>> {
  let (seen, extract) = (Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(extract));
  let seen_c = Arc::clone(&seen);
  comps.register(
    name,
    cordis_core::Component::with_config::<cordis_spec::ConfigValue, _>(move |ctx, cfg| {
      if let Some(v) = extract(&cfg) {
        seen_c.lock().unwrap().push(v);
      }
      let (sc, ex) = (Arc::clone(&seen_c), Arc::clone(&extract));
      let _ = ctx.fiber().on_update(move |next, _| {
        let (sc, ex) = (Arc::clone(&sc), Arc::clone(&ex));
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
pub(crate) fn register_latest_int_recorder(comps: &cordis_cli::ComponentMap, name: &str, field: &'static str) -> (Arc<std::sync::Mutex<i64>>, Arc<tokio::sync::Notify>) {
  let (latest, updated) = (Arc::new(std::sync::Mutex::new(0i64)), Arc::new(tokio::sync::Notify::new()));
  let (latest_c, updated_c) = (Arc::clone(&latest), Arc::clone(&updated));
  comps.register(
    name,
    cordis_core::Component::with_config::<cordis_spec::ConfigValue, _>(move |ctx, cfg| {
      if let Some(cordis_spec::ConfigValue::Int(n)) = cfg.get(field) {
        *latest_c.lock().unwrap() = *n;
        updated_c.notify_waiters();
      }
      let (lc, notify) = (Arc::clone(&latest_c), Arc::clone(&updated_c));
      let _ = ctx.fiber().on_update(move |next, _| {
        let (lc, notify) = (Arc::clone(&lc), Arc::clone(&notify));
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
pub(crate) fn subscribe_service_notify(rt: &cordis_cli::NativeRuntime) -> (Arc<tokio::sync::Notify>, cordis_core::Disposable) {
  let notify = Arc::new(tokio::sync::Notify::new());
  let notify_c = Arc::clone(&notify);
  let sub = rt
    .ctx()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        notify_c.notify_one();
        Ok(())
      },
      Default::default(),
    )
    .expect("subscribe to service events");
  (notify, sub)
}
#[cfg(all(feature = "hmr", feature = "template", feature = "builder", not(target_arch = "wasm32")))]
pub(crate) async fn wait_watcher_ready(watcher: &Arc<cordis_fs::Watcher>) {
  let (signal, rx) = common_async::ready_signal();
  let _unsub = watcher.on_ready(signal);
  common_async::wait_ready(std::time::Duration::from_secs(4), rx, "watcher").await;
}
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) struct SseBodyStream(cordis_server::BoxNativeByteStream);
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
impl SseBodyStream {
  pub(crate) fn from_response(resp: &mut cordis_server::HttpResponseData) -> Self {
    let stream = std::mem::replace(&mut resp.body, cordis_server::FinalizedBody::Empty).into_native_stream().expect("expected streaming SSE body");
    Self(stream)
  }
  pub(crate) async fn next_chunk_raw(&mut self) -> Option<Result<Vec<u8>, cordis_server::ServerError>> {
    futures_util::StreamExt::next(&mut self.0).await.map(|r| r.map(|b| b.to_vec()))
  }
  pub(crate) async fn next_chunk(&mut self) -> String {
    let chunk = tmo(2, "SSE chunk timeout", self.next_chunk_raw()).await.expect("SSE stream ended").expect("SSE chunk ok");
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
  handle: Arc<cordis_server::FallbackHandle>,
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
    let server = cordis_server::Server::new_in_memory(&ctx, Default::default()).expect("in-memory server");
    let handle = ctrl.mount(&ctx, &server).expect("mount HMR HTTP control");
    Self { _ctx: ctx, server, handle }
  }
  pub(crate) async fn send(&self, method: &str, uri: &str, headers: &[(&str, &str)], body: &[u8]) -> cordis_server::HttpResponseData {
    let mut hdrs = cordis_server::Headers::new();
    for (k, v) in headers {
      hdrs.append(*k, *v);
    }
    self.server.inject(cordis_server::Request::new(method, uri, hdrs, (!body.is_empty()).then(|| body.to_vec()), Default::default())).await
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
  Fut: Future<Output = ()> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind test HTTP listener");
  let addr = listener.local_addr().expect("test HTTP local_addr");
  let handler = Arc::new(handler);
  let task = tokio::spawn(async move {
    while let Ok((sock, _)) = listener.accept().await {
      let h = Arc::clone(&handler);
      tokio::spawn(async move { h(sock).await });
    }
  });
  (addr, task)
}
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub(crate) async fn spawn_static_http(resp: &'static [u8]) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  spawn_test_http_server(move |mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(resp).await;
  })
  .await
}
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) async fn spawn_dev_ready(
  opts: cordis_cli::DevOptions, penv: BTreeMap<String, String>, secs: u64,
) -> (tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<Result<i32, cordis_cli::BuildError>>) {
  let ((rtx, rrx), (stx, srx)) = (tokio::sync::oneshot::channel::<()>(), tokio::sync::oneshot::channel::<()>());
  let h = tokio::spawn(async move {
    cordis_cli::run_dev(opts, cordis_cli::DevExec { process_env: Some(&penv), ..Default::default() }, async move {
      let _ = rtx.send(());
      let _ = srx.await;
    })
    .await
  });
  if tmo(secs, "dev startup timed out", rrx).await.is_err() {
    panic!("dev exited early: {:?}", h.await);
  }
  (stx, h)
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
  #[cfg(any(feature = "hmr", feature = "ssr"))]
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
  #[cfg(feature = "hmr")]
  pub(crate) fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    std::mem::forget(fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>));
    fs
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn extract_body_bytes(resp: cordis_server::HttpResponseData) -> Vec<u8> {
    match resp.body {
      cordis_server::FinalizedBody::Bytes(bytes) => bytes.to_vec(),
      cordis_server::FinalizedBody::Empty => Vec::new(),
      _ => panic!("expected in-memory Bytes body"),
    }
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn write_signed_wasm(kp: &cordis_integrity::MlDsa65Keypair, wasm_path: &std::path::Path, wasm_bytes: &[u8], plugin_name: Option<&str>) -> std::path::PathBuf {
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(wasm_path);
    let env = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, plugin_name.map(str::to_owned), None).expect("sign wasm artifact");
    super::wr(wasm_path, wasm_bytes);
    super::wr(&sig_path, cordis_package_wasm::encode_wasm_envelope(&env).expect("encode wasm signature envelope"));
    sig_path
  }
  pub(crate) fn sign_manifest_in_place(kp: &cordis_integrity::MlDsa65Keypair, manifest: &mut cordis_package_wasm::WasmPluginManifest, wasm_bytes: &[u8]) {
    manifest.signature = Some(cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(&*manifest)).expect("sign manifest"));
  }
  #[cfg(feature = "ssr")]
  pub(crate) fn allow_unsigned_loader_with_limits(limits: cordis_package_wasm::WasmResourceLimits) -> cordis_package_wasm::WasmPluginLoader {
    cordis_package_wasm::WasmPluginLoader::new(limits).expect("create WasmPluginLoader").with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn strict_wasm_loader(keys: &[&cordis_integrity::MlDsa65PublicKey]) -> cordis_package_wasm::WasmPluginLoader {
    let store = keys.iter().fold(cordis_integrity::TrustStore::new(), |s, &k| s.with_key(k.clone()));
    cordis_package_wasm::WasmPluginLoader::with_defaults().expect("loader").with_trust_store(store).with_trust_policy(cordis_package_wasm::WasmTrustPolicy::Strict)
  }
  #[cfg(feature = "server")]
  pub(crate) fn build_wasi_http_responder_wasm(status: u16, body: &str) -> Vec<u8> {
    common_wat::build_wasi_http_responder_wasm(status, body, &[])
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
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub(crate) struct PluginVersion {
    pub(crate) version: String,
    pub(crate) build: u32,
  }
  #[cfg(feature = "ssr")]
  pub(crate) async fn compile_bytes_component_with(loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions) -> cordis_core::Component {
    let compiled = loader.compile(cordis_package_wasm::WasmSource::Bytes { name: name.into(), bytes }, Default::default()).await.expect("compile wasm").expect("compiled wasm");
    loader.into_component(compiled, opts).expect("into_component")
  }
  #[cfg(feature = "ssr")]
  pub(crate) async fn mount_wasm_bytes_with(
    ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, opts: cordis_package_wasm::ComponentOptions,
  ) -> cordis_core::Fiber {
    let comp = compile_bytes_component_with(loader, name, bytes, opts).await;
    let fiber = ctx.use_component_with(comp, Arc::new(cordis_package_wasm::WasmPluginConfig::empty()), Default::default()).expect("mount wasm component");
    assert_eq!(fiber.settle().await, cordis_core::FiberSnapshot::Active);
    fiber
  }
  #[cfg(feature = "ssr")]
  pub(crate) async fn mount_wasm_bytes(ctx: &cordis_core::Context, loader: &cordis_package_wasm::WasmPluginLoader, name: &str, bytes: Vec<u8>, inject: &[&str]) -> cordis_core::Fiber {
    let inject = if inject.is_empty() { cordis_core::Inject::default() } else { cordis_core::Inject::from_names(inject.iter().copied()) };
    mount_wasm_bytes_with(ctx, loader, name, bytes, cordis_package_wasm::ComponentOptions { inject, ..Default::default() }).await
  }
  #[cfg(feature = "hmr")]
  pub(crate) async fn next_hmr_event(rx: &mut tokio::sync::broadcast::Receiver<cordis_cli::HmrEventEnvelope>, mut pred: impl FnMut(&cordis_cli::ReloadEvent) -> bool) -> cordis_cli::ReloadEvent {
    super::tmo(4, "timed out waiting for HMR event", async {
      loop {
        let env = rx.recv().await.expect("hmr broadcast recv");
        if pred(&env.event) {
          return env.event;
        }
      }
    })
    .await
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn wait_dir_change_until(dir: &Path, timeout: std::time::Duration, mut pred: impl FnMut() -> bool) -> bool {
  if pred() {
    return true;
  }
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
  let url = url::Url::from_directory_path(&canon).unwrap();
  let notify = Arc::new(tokio::sync::Notify::new());
  let n = Arc::clone(&notify);
  let w = fs.watch_async_with(url, cordis_fs::WatchOptions { debounce_ms: Some(10), recursive: true, ..Default::default() }).await.unwrap();
  let unsub = w.on_event(move |_| n.notify_one());
  let _ = w.wait_ready().await;
  let ok = wait_notified(&notify, timeout, pred).await;
  unsub();
  w.dispose();
  ok
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type ReadHook = Box<dyn Fn(&url::Url, Option<&[u8]>) + Send + Sync>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type WatchHook = Box<dyn Fn(&Arc<cordis_fs::Watcher>, Option<&cordis_fs::LocalFs>) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> + Send + Sync>;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) struct HookFsProvider {
  inner: Option<cordis_fs::LocalFs>,
  on_read: Option<ReadHook>,
  on_watch: Option<WatchHook>,
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl HookFsProvider {
  pub(crate) fn local() -> Self {
    Self { inner: Some(cordis_fs::LocalFs::new()), on_read: None, on_watch: None }
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn watch_only(f: impl Fn(&Arc<cordis_fs::Watcher>) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> + Send + Sync + 'static) -> Self {
    Self { inner: None, on_read: None, on_watch: Some(Box::new(move |w, _| f(w))) }
  }
  pub(crate) fn with_on_read(mut self, f: impl Fn(&url::Url, Option<&[u8]>) + Send + Sync + 'static) -> Self {
    self.on_read = Some(Box::new(f));
    self
  }
  pub(crate) fn with_on_watch(mut self, f: impl Fn(&Arc<cordis_fs::Watcher>, &cordis_fs::LocalFs) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> + Send + Sync + 'static) -> Self {
    self.on_watch = Some(Box::new(move |w, inner| match inner {
      Some(local) => f(w, local),
      None => Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(w.url().clone()), "watch requires local provider")),
    }));
    self
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl cordis_fs::FsProvider for HookFsProvider {
  fn capabilities(&self) -> cordis_fs::Capabilities {
    self.inner.as_ref().map_or_else(Default::default, cordis_fs::FsProvider::capabilities)
  }
  fn supported_ops(&self) -> cordis_fs::SupportedOps {
    self.inner.as_ref().map_or_else(|| cordis_fs::SupportedOps { watch: self.on_watch.is_some(), ..Default::default() }, cordis_fs::FsProvider::supported_ops)
  }
  fn read(&self, url: url::Url, opts: cordis_fs::ReadOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
    if let Some(hook) = &self.on_read {
      hook(&url, None);
    }
    match &self.inner {
      Some(inner) => inner.read(url, opts, ctx),
      None => Box::pin(std::future::ready(Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(url), "read unsupported")))),
    }
  }
  fn read_bytes(&self, url: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<Vec<u8>>> {
    let Some(inner) = &self.inner else {
      return Box::pin(std::future::ready(Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(url), "read_bytes unsupported"))));
    };
    let Some(hook) = &self.on_read else {
      return inner.read_bytes(url, ctx);
    };
    let fut = inner.read_bytes(url.clone(), ctx);
    Box::pin(async move {
      let bytes = fut.await?;
      hook(&url, Some(&bytes));
      Ok(bytes)
    })
  }
  fn stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
    match &self.inner {
      Some(inner) => inner.stat(url, follow, ctx),
      None => Box::pin(std::future::ready(Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(url), "stat unsupported")))),
    }
  }
  fn realpath(&self, url: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
    match &self.inner {
      Some(inner) => inner.realpath(url, ctx),
      None => Box::pin(std::future::ready(Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(url), "realpath unsupported")))),
    }
  }
  fn watch(&self, watcher: Arc<cordis_fs::Watcher>) -> cordis_fs::FsResult<cordis_fs::WatchDisposer> {
    if let Some(hook) = &self.on_watch {
      return hook(&watcher, self.inner.as_ref());
    }
    match &self.inner {
      Some(inner) => inner.watch(watcher),
      None => Err(cordis_fs::FsError::new(cordis_fs::FsErrorCode::NotSupported, Some(watcher.url().clone()), "watch unsupported")),
    }
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) use wasm_helpers::*;
