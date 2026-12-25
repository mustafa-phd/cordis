#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Debug;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_template::{
  CompiledTemplate, ComponentLibrary, RenderContext, TemplateCache, TemplateCompiler, TemplateError, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService, TemplateValue,
  render_stream, render_to_string, render_to_string_async, template_component,
};
use futures_util::{Stream, StreamExt};

mod cache_and_ssr;
mod declarative_engine;
mod perf_bench;

pub fn compile(src: &str) -> CompiledTemplate {
  TemplateCompiler::new().compile(src).unwrap()
}

pub fn render(src: &str, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let tpl = TemplateCompiler::new().compile(src)?;
  render_to_string(&tpl, props, ctx)
}

pub fn render_ok(src: &str, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> String {
  render(src, props, ctx).unwrap()
}

pub fn render_empty(src: &str) -> String {
  render_ok(src, &HashMap::new(), &RenderContext::new())
}

pub fn assert_parse_err(src: &str, expected_sub: &str) {
  let err = TemplateCompiler::new().compile(src).expect_err(&format!("expected parse error for `{src}`"));
  match err {
    TemplateError::Parse { message, .. } => assert!(message.contains(expected_sub), "expected `{expected_sub}` in `{message}` for `{src}`"),
    other => panic!("expected Parse error containing `{expected_sub}`, got {other:?}"),
  }
}

pub fn props<const N: usize>(entries: [(&str, TemplateValue); N]) -> HashMap<String, TemplateValue> {
  entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

pub fn map<const N: usize>(entries: [(&str, TemplateValue); N]) -> BTreeMap<String, TemplateValue> {
  entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

pub fn ctx_with_components<const N: usize>(entries: [(&str, &str); N]) -> RenderContext {
  let comps: ComponentLibrary = entries.into_iter().map(|(name, src)| (name.to_owned(), Arc::new(compile(src)))).collect();
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(comps);
  ctx
}

pub struct DropSignal(pub Arc<AtomicBool>);
impl Drop for DropSignal {
  fn drop(&mut self) {
    self.0.store(true, Ordering::Release);
  }
}

pub async fn collect_stream<S, E>(stream: S) -> String
where
  S: Stream<Item = Result<String, E>> + Unpin,
  E: Debug,
{
  stream.map(Result::unwrap).collect::<Vec<_>>().await.concat()
}

pub async fn render_all_modes(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> String {
  let sync_html = render_to_string(tpl, props, ctx).unwrap();
  let async_html = render_to_string_async(tpl, props, ctx).await.unwrap();
  let stream_html = collect_stream(render_stream(tpl, props, ctx).unwrap()).await;
  assert_eq!(sync_html, async_html);
  assert_eq!(sync_html, stream_html);
  sync_html
}

pub fn register_templates(svc: &TemplateService, entries: &[(&str, &str)]) {
  for &(path, src) in entries {
    svc.register_template(path, src).unwrap();
  }
}

pub fn insert_templates(cache: &mut TemplateCache, entries: &[(&str, &str)]) {
  for &(path, src) in entries {
    cache.compile_and_insert(path, src).unwrap();
  }
}

pub fn scoped_service(parent: &cordis_core::Context, ns: &str) -> (cordis_core::Context, cordis_core::Scoped<TemplateService>) {
  let child = parent.extend().intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some(ns.to_owned()) });
  let svc = child.get_service::<TemplateService>().unwrap();
  (child, svc)
}

pub fn call_path(svc: &cordis_core::Scoped<TemplateService>, path: &str) -> Result<TemplateResponse, TemplateError> {
  svc.call(TemplateRequest { path: path.to_owned(), props: HashMap::new() })
}

pub fn no_nonce_opts() -> cordis_ssr::RenderOptions {
  cordis_ssr::RenderOptions::new().with_nonce_policy(cordis_ssr::NoncePolicy::Disabled)
}

pub async fn start_template_service_with_config(cfg: cordis_template::TemplateConfig) -> (cordis_core::Context, cordis_core::Scoped<TemplateService>) {
  let app = cordis_core::Context::new();
  let fiber = app.use_component(cordis_template::template_component_with_config(cfg)).unwrap();
  fiber.await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();
  (app, svc)
}

pub async fn start_template_service() -> (cordis_core::Context, cordis_core::Scoped<TemplateService>) {
  let app = cordis_core::Context::new();
  let fiber = app.use_component(template_component()).unwrap();
  fiber.await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();
  (app, svc)
}

#[cfg(not(target_arch = "wasm32"))]
pub struct TempDirGuard(std::path::PathBuf);

#[cfg(not(target_arch = "wasm32"))]
impl TempDirGuard {
  pub fn new(prefix: &str) -> Self {
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};
    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("{prefix}-{}-{}-{nonce}", std::process::id(), NEXT_DIR.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&path).unwrap();
    Self(path)
  }

  pub fn path(&self) -> &std::path::Path {
    &self.0
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for TempDirGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct MemWatcherHarness {
  pub fs_watcher: Arc<cordis_fs::Watcher>,
  pub _tpl_watcher: cordis_template::TemplateWatcher,
  pub events: Arc<std::sync::Mutex<Vec<cordis_template::TemplateWatchInvalidation>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MemWatcherHarness {
  pub fn new(root_url: &str, cache: Arc<std::sync::RwLock<TemplateCache>>) -> Self {
    let fs_watcher = Arc::new(cordis_fs::Watcher::new(url::Url::parse(root_url).unwrap(), cordis_fs::WatchOptions { filter: None, debounce_ms: None }));
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ev_ref = Arc::clone(&events);
    let _tpl_watcher = cordis_template::TemplateWatcher::attach(
      Arc::clone(&fs_watcher),
      cache,
      Some(Arc::new(move |inv| {
        ev_ref.lock().unwrap().push(inv);
      })),
    );
    Self { fs_watcher, _tpl_watcher, events }
  }

  pub fn emit(&self, event_url: &str, kind: cordis_fs::WatchEventKind) {
    self.fs_watcher.emit_event(cordis_fs::WatchEvent { kind, url: url::Url::parse(event_url).unwrap() });
  }

  pub fn take_events(&self) -> Vec<cordis_template::TemplateWatchInvalidation> {
    std::mem::take(&mut *self.events.lock().unwrap())
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn attach_ready_watcher(
  fs: &cordis_fs::Fs, watch_url: url::Url, cache: Arc<std::sync::RwLock<TemplateCache>>, on_inv: cordis_template::InvalidationListener, label: &str,
) -> cordis_template::TemplateWatcher {
  use std::sync::Mutex;
  use std::time::Duration;

  let fs_watcher = fs.watch_with(watch_url, cordis_fs::WatchOptions { filter: None, debounce_ms: Some(10) }).unwrap();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
  let _ready_unsub = fs_watcher.on_ready(move || {
    if let Some(tx) = ready_cell.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });
  let watcher = cordis_template::TemplateWatcher::attach(fs_watcher, cache, Some(on_inv));
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.unwrap_or_else(|_| panic!("timed out waiting for {label} readiness")).expect("watcher ready channel closed");
  watcher
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn wait_until_notified(notify: &tokio::sync::Notify, timeout: std::time::Duration, mut pred: impl FnMut() -> bool, msg: &str) {
  tokio::time::timeout(timeout, async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        break;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("{msg}"));
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn start_server_with_templates(cfg: Option<cordis_template::TemplateConfig>) -> (cordis_core::Context, cordis_server::Server, cordis_core::Scoped<TemplateService>) {
  use cordis_server::{Server, ServerConfig};
  use cordis_template::template_component_with_config;

  let ctx = cordis_core::Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  let comp = cfg.map_or_else(template_component, template_component_with_config);
  let fiber = ctx.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();
  (ctx, server, svc)
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub fn observe_server_errors(ctx: &cordis_core::Context) -> Arc<std::sync::Mutex<Vec<String>>> {
  let observed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let hook = Arc::clone(&observed);
  ctx
    .on_cascade_async::<cordis_server::ServerErrorEvent, _>(
      move |p, next| {
        let hook = Arc::clone(&hook);
        Box::pin(async move {
          hook.lock().unwrap().push(p.error.to_string());
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
  observed
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub fn extract_csp_nonce(csp: &str) -> String {
  let n = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix("' 'strict-dynamic'")).expect("valid CSP nonce header");
  assert_eq!(n.len(), 22, "expected 128-bit base64url nonce: {n}");
  n.to_owned()
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn inject_bytes(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, String) {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};

  let resp = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
  let FinalizedBody::Bytes(bytes) = resp.body else {
    panic!("expected buffered bytes body for `{path}`");
  };
  (resp.status, resp.headers, String::from_utf8(bytes.to_vec()).unwrap())
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn drain_finalized_body(body: cordis_server::FinalizedBody, label: &str) -> String {
  let cordis_server::FinalizedBody::Stream { stream, .. } = body else {
    panic!("expected streaming body for `{label}`");
  };
  let mut s = stream.into_inner().unwrap();
  let mut out = Vec::new();
  while let Some(chunk) = s.next().await {
    out.extend_from_slice(&chunk.expect("stream chunk ok"));
  }
  String::from_utf8(out).unwrap()
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn inject_stream(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, String) {
  use cordis_server::{BodyLimit, Headers, Request};

  let resp = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
  let body = drain_finalized_body(resp.body, path).await;
  (resp.status, resp.headers, body)
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub fn install_custom_csp_middleware(ctx: &cordis_core::Context, path: &'static str, csp: &'static str) {
  ctx
    .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
      move |p, next| {
        Box::pin(async move {
          if p.req.path() == path {
            p.res.set_header("content-security-policy", csp);
          }
          next().await
        })
      },
      Default::default(),
    )
    .unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub fn assert_html_security_headers(headers: &cordis_server::Headers) {
  assert_eq!(headers.get("content-type"), Some("text/html; charset=utf-8"));
  assert_eq!(headers.get("x-content-type-options"), Some("nosniff"));
  assert_eq!(headers.get("cache-control"), Some("no-store"));
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn assert_single_permit_route_contention(cfg: cordis_template::TemplateConfig, route: &str, host_fn_name: &str, expected_val: &str) {
  let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
  assert_eq!(svc.max_concurrent_renders(), 1);
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(std::sync::Barrier::new(2));
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  let val = expected_val.to_owned();
  svc.register_host_fn(host_fn_name, move |_| {
    e_cl.notify_one();
    r_cl.wait();
    Ok(TemplateValue::String(val.clone()))
  });
  svc.register_template("hold.cordis", &format!("<p>{{{host_fn_name}()}}</p>")).unwrap();
  cordis_template::mount_template_route(&ctx, route, "hold.cordis", |_| HashMap::new()).unwrap();

  let in_flight = tokio::spawn({
    let srv = server.clone();
    let route = route.to_owned();
    async move { inject_bytes(&srv, &route).await }
  });
  entered.notified().await;
  let (st503, hdr503, _) = inject_bytes(&server, route).await;
  assert_eq!(st503, 503);
  assert_eq!(hdr503.get("retry-after"), Some("1"));
  release.wait();
  let (st200, _, body200) = in_flight.await.unwrap();
  assert_eq!((st200, body200.as_str()), (200, format!("<p>{expected_val}</p>").as_str()));
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn start_tcp_server_with_templates(cfg: cordis_template::TemplateConfig) -> (cordis_core::Context, cordis_server::Server, cordis_core::Scoped<TemplateService>, String) {
  let ctx = cordis_core::Context::new();
  let srv = cordis_server::Server::start(&ctx, cordis_server::ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.unwrap();
  ctx.use_component(cordis_template::template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = ctx.get_service::<TemplateService>().unwrap();
  let addr = format!("127.0.0.1:{}", srv.port());
  (ctx, srv, svc, addr)
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub async fn tcp_get(addr: &str, path: &str) -> (u16, String, String) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
  let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  stream.write_all(req.as_bytes()).await.unwrap();
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap();
  let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
  let head = std::str::from_utf8(&raw[..split]).unwrap().to_owned();
  let status = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
  let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked_strict(&raw[split + 4..]).unwrap() } else { raw[split + 4..].to_vec() };
  (status, head, String::from_utf8(body).unwrap())
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub fn decode_chunked_strict(mut raw: &[u8]) -> Result<Vec<u8>, String> {
  let mut out = Vec::new();
  loop {
    let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
      return Err("missing chunk size CRLF".into());
    };
    let size_line = std::str::from_utf8(&raw[..pos]).map_err(|_| "non-utf8 chunk size")?;
    let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| format!("invalid chunk size `{size_line}`"))?;
    raw = &raw[pos + 2..];
    if size == 0 {
      return if raw == b"\r\n" { Ok(out) } else { Err("missing final CRLF after zero chunk".into()) };
    }
    if raw.len() < size + 2 || &raw[size..size + 2] != b"\r\n" {
      return Err("truncated chunk payload or missing trailing CRLF".into());
    }
    out.extend_from_slice(&raw[..size]);
    raw = &raw[size + 2..];
  }
}
