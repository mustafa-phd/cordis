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
    .events()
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
  let n = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix('\'')).expect("valid CSP nonce header");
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
pub async fn inject_stream(server: &cordis_server::Server, path: &str) -> (u16, cordis_server::Headers, String) {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};

  let resp = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
  let FinalizedBody::Stream { stream, .. } = resp.body else {
    panic!("expected streaming body for `{path}`");
  };
  let mut s = stream.into_inner().unwrap();
  let mut body = Vec::new();
  while let Some(chunk) = s.next().await {
    body.extend_from_slice(&chunk.expect("stream chunk ok"));
  }
  (resp.status, resp.headers, String::from_utf8(body).unwrap())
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
