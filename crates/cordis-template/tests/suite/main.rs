#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Debug;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_template::{
  CompiledTemplate, RenderContext, TemplateCache, TemplateCompiler, TemplateError, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService, TemplateValue, render_stream,
  render_to_string, render_to_string_async,
};
use futures_util::{Stream, StreamExt};

mod cache_and_ssr;
#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
mod declarative_engine;
mod perf_bench;
mod render_equivalence;
mod sanitization_parity;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use common_temp_dir::TempDir;

pub fn compile(src: &str) -> CompiledTemplate {
  TemplateCompiler::new().compile(src).unwrap()
}
pub fn render(src: &str, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  render_to_string(&TemplateCompiler::new().compile(src)?, props, ctx)
}
pub fn render_ok(src: &str, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> String {
  render(src, props, ctx).unwrap()
}
pub fn render_empty(src: &str) -> String {
  render_ok(src, &HashMap::new(), &RenderContext::new())
}
pub fn assert_parse_err(src: &str, expected_sub: &str) {
  match TemplateCompiler::new().compile(src).expect_err(&format!("expected parse error for `{src}`")) {
    TemplateError::Parse { message, .. } => assert!(message.contains(expected_sub), "expected `{expected_sub}` in `{message}` for `{src}`"),
    other => panic!("expected Parse error containing `{expected_sub}`, got {other:?}"),
  }
}
#[allow(clippy::needless_pass_by_value)]
pub fn assert_cache_err<T: Debug>(res: Result<T, TemplateError>, sub: &str) {
  assert!(matches!(&res, Err(TemplateError::Cache(m)) if m.contains(sub)), "expected Cache error containing `{sub}`, got {res:?}");
}
#[allow(clippy::needless_pass_by_value)]
pub fn assert_cancelled<T: Debug>(res: Result<T, TemplateError>) {
  assert!(matches!(res, Err(TemplateError::Vm { kind: cordis_template::VmErrorKind::Cancelled, .. })), "expected Cancelled, got {res:?}");
}
pub fn props<const N: usize>(entries: [(&str, TemplateValue); N]) -> HashMap<String, TemplateValue> {
  entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}
pub fn map<const N: usize>(entries: [(&str, TemplateValue); N]) -> BTreeMap<String, TemplateValue> {
  entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}
pub fn ctx_with_limits(f: impl FnOnce(&mut cordis_template::VmLimits)) -> RenderContext {
  let mut ctx = RenderContext::new();
  f(&mut ctx.limits);
  ctx
}
pub fn ctx_with_components<const N: usize>(entries: [(&str, &str); N]) -> RenderContext {
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(entries.into_iter().map(|(name, src)| (name.to_owned(), Arc::new(compile(src)))).collect());
  ctx
}
pub struct DropSignal(pub Arc<AtomicBool>);
impl Drop for DropSignal {
  fn drop(&mut self) {
    self.0.store(true, Ordering::Release);
  }
}
pub async fn collect_stream<S: Stream<Item = Result<String, E>> + Unpin, E: Debug>(stream: S) -> String {
  stream.map(Result::unwrap).collect::<Vec<_>>().await.concat()
}
pub async fn render_all_modes(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> String {
  let sync_html = render_to_string(tpl, props, ctx).unwrap();
  assert_eq!(sync_html, render_to_string_async(tpl, props, ctx).await.unwrap());
  assert_eq!(sync_html, collect_stream(render_stream(tpl, props, ctx).unwrap()).await);
  sync_html
}
pub fn register_templates(svc: &TemplateService, pairs: &[&str]) {
  pairs.as_chunks::<2>().0.iter().for_each(|p| {
    svc.register_template(p[0], p[1]).unwrap();
  });
}
pub fn insert_templates(cache: &mut TemplateCache, pairs: &[&str]) {
  pairs.as_chunks::<2>().0.iter().for_each(|p| {
    cache.compile_and_insert(p[0], p[1]).unwrap();
  });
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
pub fn fnv_shard(path: &str) -> usize {
  let h = path.as_bytes().iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
  ((h ^ (h >> 32)) as usize) & 63
}
pub async fn start_template_service_with_config(cfg: cordis_template::TemplateConfig) -> (cordis_core::Context, cordis_core::Scoped<TemplateService>) {
  let app = cordis_core::Context::new();
  app.use_component(cordis_template::template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
  let svc = app.get_service::<TemplateService>().unwrap();
  (app, svc)
}
pub async fn start_template_service() -> (cordis_core::Context, cordis_core::Scoped<TemplateService>) {
  start_template_service_with_config(cordis_template::TemplateConfig::default()).await
}

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_async.rs"]
mod common_async;

#[cfg(not(target_arch = "wasm32"))]
mod native_helpers {
  use super::*;
  pub struct MemWatcherHarness {
    pub fs_watcher: Arc<cordis_fs::Watcher>,
    pub _tpl_watcher: cordis_template::TemplateWatcher,
    pub events: Arc<std::sync::Mutex<Vec<cordis_template::TemplateWatchInvalidation>>>,
  }
  impl MemWatcherHarness {
    pub fn new(root_url: &str, cache: Arc<std::sync::RwLock<TemplateCache>>) -> Self {
      Self::with_options(root_url, cache, cordis_template::TemplateWatchOptions::default())
    }
    pub fn with_options(root_url: &str, cache: Arc<std::sync::RwLock<TemplateCache>>, opts: cordis_template::TemplateWatchOptions) -> Self {
      let (fs_watcher, events) = (
        Arc::new(cordis_fs::Watcher::new(url::Url::parse(root_url).unwrap(), cordis_fs::WatchOptions { filter: None, debounce_ms: None, recursive: true, ..Default::default() })),
        Arc::new(std::sync::Mutex::new(Vec::new())),
      );
      let ev_ref = Arc::clone(&events);
      let _tpl_watcher = cordis_template::TemplateWatcher::attach_with_options(Arc::clone(&fs_watcher), cache, opts, Some(Arc::new(move |inv| ev_ref.lock().unwrap().push(inv))));
      Self { fs_watcher, _tpl_watcher, events }
    }
    pub fn emit(&self, event_url: &str, kind: cordis_fs::WatchEventKind) {
      self.fs_watcher.emit_event(cordis_fs::WatchEvent { kind, url: url::Url::parse(event_url).unwrap(), from_url: None });
    }
    pub fn take_events(&self) -> Vec<cordis_template::TemplateWatchInvalidation> {
      std::mem::take(&mut *self.events.lock().unwrap())
    }
  }
  pub async fn attach_ready_watcher(
    fs: &cordis_fs::Fs, watch_url: url::Url, cache: Arc<std::sync::RwLock<TemplateCache>>, on_inv: cordis_template::InvalidationListener, label: &str,
  ) -> cordis_template::TemplateWatcher {
    let fs_watcher = fs.watch_async_with(watch_url, cordis_fs::WatchOptions { filter: None, debounce_ms: Some(10), recursive: true, ..Default::default() }).await.unwrap();
    let (signal, ready_rx) = common_async::ready_signal();
    let _ready_unsub = fs_watcher.on_ready(signal);
    let watcher = cordis_template::TemplateWatcher::attach(fs_watcher, cache, Some(on_inv));
    common_async::wait_ready(std::time::Duration::from_secs(5), ready_rx, label).await;
    watcher
  }
  pub async fn wait_until_notified(notify: &tokio::sync::Notify, timeout: std::time::Duration, pred: impl FnMut() -> bool, msg: &str) {
    common_async::wait_notified_or_panic(notify, timeout, pred, msg).await;
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native_helpers::*;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_helpers {
  use super::*;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  pub async fn start_server_with_templates(cfg: Option<cordis_template::TemplateConfig>) -> (cordis_core::Context, cordis_server::Server, cordis_core::Scoped<TemplateService>) {
    let ctx = cordis_core::Context::new();
    let server = cordis_server::Server::new_in_memory(&ctx, cordis_server::ServerConfig::default()).unwrap();
    ctx.use_component(cfg.map_or_else(cordis_template::template_component, cordis_template::template_component_with_config)).unwrap().await_active().await.unwrap();
    let svc = ctx.get_service::<TemplateService>().unwrap();
    (ctx, server, svc)
  }
  pub fn observe_server_errors(ctx: &cordis_core::Context) -> Arc<std::sync::Mutex<Vec<String>>> {
    let (observed, hook) = {
      let o = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
      (Arc::clone(&o), o)
    };
    ctx
      .on_cascade_async::<cordis_server::ServerErrorEvent, _>(
        move |p, next| {
          hook.lock().unwrap().push(p.error.to_string());
          Box::pin(next())
        },
        Default::default(),
      )
      .unwrap();
    observed
  }
  pub fn extract_csp_nonce(csp: &str) -> String {
    let rest = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix("' 'self'; object-src 'none'; base-uri 'none'")).expect("valid CSP nonce header");
    let (script_n, style_n) = rest.split_once("' 'strict-dynamic'; style-src 'nonce-").expect("valid CSP nonce header");
    assert_eq!(script_n, style_n, "script-src and style-src nonces must match");
    assert_eq!(script_n.len(), 22, "expected 128-bit base64url nonce: {script_n}");
    script_n.to_owned()
  }
  pub fn get_req(path: &str) -> cordis_server::Request {
    cordis_server::Request::new("GET", path, cordis_server::Headers::new(), None, cordis_server::BodyLimit::default())
  }
  pub fn decode_body_str(content_type: Option<&str>, bytes: Vec<u8>) -> String {
    if content_type.is_some_and(|ct| ct.eq_ignore_ascii_case(cordis_server::POSTCARD_CONTENT_TYPE)) { String::from_utf8_lossy(&bytes).into_owned() } else { String::from_utf8(bytes).unwrap() }
  }
  pub async fn inject_raw(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, Vec<u8>) {
    let resp = server.inject(get_req(path)).await;
    let cordis_server::FinalizedBody::Bytes(bytes) = resp.body else { panic!("expected buffered bytes body for `{path}`") };
    (resp.status, resp.headers, bytes.to_vec())
  }
  pub async fn inject_bytes(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, String) {
    let (status, headers, bytes) = inject_raw(server, path).await;
    let body = decode_body_str(headers.get("content-type"), bytes);
    (status, headers, body)
  }
  pub async fn drain_finalized_body(body: cordis_server::FinalizedBody, label: &str) -> String {
    let stream = body.into_stream().unwrap_or_else(|| panic!("expected streaming body for `{label}`"));
    let chunks: Vec<_> = stream.map(|c| c.expect("stream chunk ok")).collect().await;
    String::from_utf8(chunks.concat()).unwrap()
  }
  pub async fn inject_stream(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, String) {
    let resp = server.inject(get_req(path)).await;
    (resp.status, resp.headers, drain_finalized_body(resp.body, path).await)
  }
  pub async fn tcp_open_raw(addr: &str, path: &str) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    s
  }
  pub fn install_custom_csp_middleware(ctx: &cordis_core::Context, path: &'static str, csp: &'static str) {
    ctx
      .on_cascade_async::<cordis_server::ServerRequestEvent, _>(
        move |p, next| {
          if p.req.path() == path {
            p.res.set_header("content-security-policy", csp);
          }
          Box::pin(next())
        },
        Default::default(),
      )
      .unwrap();
  }
  pub fn assert_html_security_headers(headers: &cordis_server::Headers) {
    assert_eq!((headers.get("content-type"), headers.get("x-content-type-options"), headers.get("cache-control")), (Some("text/html; charset=utf-8"), Some("nosniff"), Some("no-store")));
  }
  pub async fn assert_single_permit_route_contention(cfg: cordis_template::TemplateConfig, route: &str, host_fn_name: &str, expected_val: &str) {
    let (ctx, server, svc) = start_server_with_templates(Some(cfg)).await;
    assert_eq!(svc.max_concurrent_renders(), 1);
    let (entered, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(std::sync::Barrier::new(2)));
    let (e_cl, r_cl, val) = (Arc::clone(&entered), Arc::clone(&release), expected_val.to_owned());
    svc.register_host_fn(host_fn_name, move |_| {
      e_cl.notify_one();
      r_cl.wait();
      Ok(TemplateValue::String(val.clone()))
    });
    svc.register_template("hold.cordis", &format!("<p>{{{host_fn_name}()}}</p>")).unwrap();
    cordis_template::mount_template_route(&ctx, route, "hold.cordis", |_| HashMap::new()).unwrap();
    let (srv, r_owned) = (server.clone(), route.to_owned());
    let in_flight = tokio::spawn(async move { inject_bytes(&srv, &r_owned).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified()).await.expect("timed out waiting for in-flight render");
    let (st503, hdr503, _) = inject_bytes(&server, route).await;
    release.wait();
    let (st200, _, body200) = in_flight.await.unwrap();
    assert_eq!((st503, hdr503.get("retry-after"), st200, body200.as_str()), (503, Some("1"), 200, format!("<p>{expected_val}</p>").as_str()));
    ctx.fiber().dispose().await.unwrap();
  }
  pub async fn start_tcp_server_with_templates(cfg: cordis_template::TemplateConfig) -> (cordis_core::Context, cordis_server::Server, cordis_core::Scoped<TemplateService>, String) {
    let ctx = cordis_core::Context::new();
    let srv = cordis_server::Server::start(&ctx, cordis_server::ServerConfig { host: "127.0.0.1".into(), port: 0, max_port: None, ..Default::default() }).await.unwrap();
    ctx.use_component(cordis_template::template_component_with_config(cfg)).unwrap().await_active().await.unwrap();
    let (svc, addr) = (ctx.get_service::<TemplateService>().unwrap(), format!("127.0.0.1:{}", srv.port()));
    (ctx, srv, svc, addr)
  }
  pub async fn tcp_get(addr: &str, path: &str) -> (u16, String, String) {
    let (mut stream, mut raw) = (tcp_open_raw(addr, path).await, Vec::new());
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap().to_owned();
    let status = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked_strict(&raw[split + 4..]).unwrap() } else { raw[split + 4..].to_vec() };
    let ct = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.trim()));
    (status, head.clone(), decode_body_str(ct, body))
  }
  pub fn decode_chunked_strict(mut raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
      let pos = raw.windows(2).position(|w| w == b"\r\n").ok_or("missing chunk size CRLF")?;
      let size = usize::from_str_radix(std::str::from_utf8(&raw[..pos]).map_err(|_| "non-utf8 chunk size")?.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "invalid chunk size")?;
      raw = &raw[pos + 2..];
      if size == 0 {
        return (raw == b"\r\n").then_some(out).ok_or_else(|| "missing final CRLF after zero chunk".into());
      }
      if raw.len() < size + 2 || &raw[size..size + 2] != b"\r\n" {
        return Err("truncated chunk payload or missing trailing CRLF".into());
      }
      out.extend_from_slice(&raw[..size]);
      raw = &raw[size + 2..];
    }
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_helpers::*;
