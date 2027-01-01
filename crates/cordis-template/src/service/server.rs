use super::{
  AsyncHooks, BufferedTarget, RenderDeadline, TemplateService, collect_head_nodes, extract_page_title,
  render::{RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, TemplateSlotResolverService, TemplateStream, check_render_ready, map_ssr_err, render_to_ssr_html_inner},
  resolve_scoped_entry,
};
use crate::{
  cache::path_shard_idx,
  error::{TemplateError, VmErrorKind},
  ir::CompiledTemplate,
};
use arc_swap::ArcSwap;
use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, Response, RouteOptions, RoutePath, Server, ServerError};
use cordis_ssr::{AbortController, AbortSignal, ErrorMode, Html, NoncePolicy, RenderHead, RenderOptions, TemplateValue, fragment, is_valid_csp_nonce, prepare_stream_with_options};
use futures_util::{
  future::{BoxFuture, try_join},
  stream::Stream,
};
use std::{
  collections::HashMap,
  path::PathBuf,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll},
};
use tokio::{sync::OwnedSemaphorePermit, time::Instant};
fn map_tpl_err(e: TemplateError) -> ServerError {
  match e {
    TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
    other => ServerError::internal(other.redacted_message()),
  }
}
fn finish_html_response(res: &Response, html: String, nonce: Option<&str>, nonce_policy: NoncePolicy, link_headers: &[String]) {
  res.batch(|b| {
    if !b.headers().has("content-security-policy") {
      if let Some(n) = nonce.filter(|n| is_valid_csp_nonce(n)) {
        let mut csp = String::with_capacity(69 + n.len());
        csp.push_str("script-src 'nonce-");
        csp.push_str(n);
        csp.push_str("' 'strict-dynamic'; object-src 'none'; base-uri 'none'");
        b.set_header("content-security-policy", csp);
      } else if nonce_policy == NoncePolicy::PerRequest {
        b.set_header("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'");
      }
    }
    for hdr in link_headers {
      b.append_header("link", hdr);
    }
    for (k, v) in [("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
      if !b.headers().has(k) {
        b.set_header(k, v);
      }
    }
    b.html(html);
  });
}
async fn run_until_deadline<T>(deadline: Option<Instant>, abort: &AbortController, fut: impl Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  match deadline {
    Some(d) => tokio::time::timeout_at(d, fut).await.map_err(|_| (abort.abort(), ServerError::internal(VmErrorKind::Cancelled.redacted_label())).1)?.map_err(map_tpl_err),
    None => fut.await.map_err(map_tpl_err),
  }
}
async fn run_ssr_until<T>(deadline: Option<Instant>, error_mode: ErrorMode, abort: &AbortController, fut: impl Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  if error_mode == ErrorMode::Fallback { fut.await.map_err(map_tpl_err) } else { run_until_deadline(deadline, abort, fut).await }
}
async fn maybe_collect_head(
  req: &Request, head: Option<&Scoped<RenderHead>>, page_title: Option<String>, opts: &RenderOptions, deadline: Option<Instant>, abort: &AbortController,
) -> Result<Vec<Html>, ServerError> {
  run_ssr_until(deadline, opts.error_mode, abort, collect_head_nodes(req.path(), head, page_title, opts, None)).await
}
enum CancelAction {
  Abort(AbortController),
  Flag(Arc<AtomicBool>),
}
impl CancelAction {
  fn trigger(&self) {
    match self {
      Self::Abort(c) => c.abort(),
      Self::Flag(f) => f.store(true, Ordering::Release),
    }
  }
}
struct CancelOnDrop {
  action: CancelAction,
  armed: bool,
}
impl CancelOnDrop {
  fn new(action: CancelAction) -> Self {
    Self { action, armed: true }
  }
  fn trigger(&self) {
    self.action.trigger();
  }
  fn disarm(&mut self) {
    self.armed = false;
  }
}
impl Drop for CancelOnDrop {
  fn drop(&mut self) {
    if self.armed {
      self.action.trigger();
    }
  }
}
async fn poll_with_abort<T>(caller_abort: Option<&AbortSignal>, on_abort: impl FnOnce(), fut: impl Future<Output = T>) -> T {
  let Some(sig) = caller_abort else { return fut.await };
  let (mut fut, mut cancel, mut on_abort) = (std::pin::pin!(fut), std::pin::pin!(sig.cancelled()), Some(on_abort));
  std::future::poll_fn(|cx| {
    if on_abort.is_some()
      && cancel.as_mut().poll(cx).is_ready()
      && let Some(cb) = on_abort.take()
    {
      cb();
    }
    fut.as_mut().poll(cx)
  })
  .await
}
struct GuardedTemplateStream {
  stream: TemplateStream,
  guard: CancelOnDrop,
  caller_abort: Option<BoxFuture<'static, ()>>,
}
impl Stream for GuardedTemplateStream {
  type Item = Result<NativeBytes, ServerError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(cancel) = this.caller_abort.as_mut()
      && cancel.as_mut().poll(cx).is_ready()
    {
      this.caller_abort = None;
      this.guard.trigger();
    }
    Pin::new(&mut this.stream).poll_next(cx).map(|opt| match opt {
      Some(Ok(chunk)) => Some(Ok(NativeBytes::from(chunk.into_bytes()))),
      Some(Err(err)) => Some(Err(ServerError::internal(err.redacted_message()))),
      None => (this.guard.disarm(), None).1,
    })
  }
}
struct MountedHooks {
  head: Option<Scoped<RenderHead>>,
  slot_resolver: Option<TemplateSlotResolverService>,
}
fn snapshot_mounted_hooks(ctx: &CordisContext) -> MountedHooks {
  MountedHooks { head: ctx.get_named::<RenderHead>("std:ssr"), slot_resolver: ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER).map(|s| (*s).clone()) }
}
async fn render_mounted<T: Send + 'static>(
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, (deadline, abort): (Option<Instant>, &AbortController),
  slot_resolver: Option<TemplateSlotResolverService>, opts: RenderOptions, render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderContext, OwnedSemaphorePermit), ServerError> {
  let (out, rc) = run_until_deadline(deadline, abort, TemplateService::spawn_resolve_and_eval_with_scope(t, resolved, opts, slot_resolver, None, || (), render)).await?;
  Ok((out, rc, permit))
}
fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
) -> Result<Arc<HttpRoute>, TemplateError> {
  let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
  let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
  let (norm_path, ns) = resolve_scoped_entry(&templates, &template_id.into())?;
  let shard_idx = path_shard_idx(&norm_path);
  let hooks_cache = Arc::new(ArcSwap::from_pointee(snapshot_mounted_hooks(ctx)));
  let (resolved, pfn) = (Arc::new((norm_path, ns)), Arc::new(props_fn));
  let hooks_req = Arc::clone(&hooks_cache);
  let h: HttpMiddleware = Arc::new(move |req, res, _| {
    let (t, hooks_cache, resolved, f) = (templates.clone(), Arc::clone(&hooks_req), Arc::clone(&resolved), Arc::clone(&pfn));
    Box::pin(async move {
      let result: Result<(), ServerError> = async {
        let permit = t.acquire_render_permit().await.map_err(|err| HttpError::new(503, Some("Service Unavailable")).with_code(err.redacted_message()).with_header("retry-after", "1"))?;
        let props = f(&req);
        let hooks = {
          let cached = hooks_cache.load();
          t.resolve_mounted_hooks(cached.head.as_ref(), cached.slot_resolver.as_ref())
        };
        if !stream && !hooks.slots_active && !hooks.head_active {
          if let Some((html, nonce, link_headers)) = t.try_render_inline(&resolved.0, shard_idx, resolved.1.as_deref(), &props).map_err(map_tpl_err)? {
            drop(permit);
            finish_html_response(&res, html, nonce.as_deref(), t.cfg.render_options.nonce_policy, &link_headers);
            return Ok(());
          }
          if t.cfg.render_options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
            check_render_ready(None, Some(&t.cfg.render_options)).map_err(map_tpl_err)?;
          }
          let cancel = Arc::new(AtomicBool::new(false));
          let mut guard = CancelOnDrop::new(CancelAction::Flag(Arc::clone(&cancel)));
          let deadline = t.render_timeout().and_then(|d| Instant::now().checked_add(d));
          let (svc, res_bg, cancel_bg) = (t.clone(), Arc::clone(&resolved), Arc::clone(&cancel));
          let task = async move {
            tokio::task::spawn_blocking(move || svc.render_buffered(&res_bg.0, res_bg.1.as_deref(), &props, Some(&cancel_bg), false))
              .await
              .map_err(|_| TemplateError::Render("template render task failed".into()))?
          };
          let run_task = async {
            match deadline {
              Some(d) => {
                tokio::time::timeout_at(d, task).await.map_err(|_| (cancel.store(true, Ordering::Release), ServerError::internal(VmErrorKind::Cancelled.redacted_label())).1)?.map_err(map_tpl_err)
              }
              None => task.await.map_err(map_tpl_err),
            }
          };
          let resp = poll_with_abort(t.cfg.render_options.abort_signal.as_ref(), || cancel.store(true, Ordering::Release), run_task).await?;
          guard.disarm();
          drop(permit);
          finish_html_response(&res, resp.html, resp.nonce.as_deref(), t.cfg.render_options.nonce_policy, &resp.link_headers);
          return Ok(());
        }
        let (deadline, abort) = (t.render_timeout().and_then(|d| Instant::now().checked_add(d)), AbortController::new());
        let rem = || deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let mut opts = t.request_opts().map_err(map_tpl_err)?;
        let caller_abort = opts.abort_signal.take();
        if caller_abort.as_ref().is_some_and(AbortSignal::is_aborted) {
          abort.abort();
          opts.abort_signal = Some(abort.signal());
          check_render_ready(None, Some(&opts)).map_err(map_tpl_err)?;
        }
        let mut guard = CancelOnDrop::new(CancelAction::Abort(abort.clone()));
        (opts.abort_signal, opts.render_timeout) = (Some(abort.signal()), rem());
        if stream {
          let AsyncHooks { head, slot_resolver: resolver, slots_active, head_active } = hooks;
          let active_resolver = slots_active.then_some(resolver).flatten();
          let page_title = extract_page_title(&props, head_active);
          if t.auto_detect_bots() {
            opts = opts.with_user_agent(req.header_first("user-agent"));
          }
          let slot_cancelled = Arc::new(AtomicBool::new(false));
          let slot_cancelled_bg = Arc::clone(&slot_cancelled);
          let (prepared, permit) = poll_with_abort(caller_abort.as_ref(), || abort.abort(), async {
            let (render_opts, head_opts) = if head_active { (opts.clone(), Some(opts)) } else { (opts, None) };
            let render_fut =
              render_mounted(t, resolved, permit, (deadline, &abort), active_resolver, render_opts, move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_cancelled_bg)));
            let ((html, rc, permit), nodes) = match head_opts {
              Some(ref h_opts) => try_join(render_fut, maybe_collect_head(&req, head.as_ref(), page_title, h_opts, deadline, &abort)).await?,
              None => (render_fut.await?, Vec::new()),
            };
            let mut opts = rc.options;
            let html = if nodes.is_empty() { html } else { fragment([Html::Head(nodes), html]) };
            opts.render_timeout = rem();
            let error_mode = opts.error_mode;
            let prepared = run_ssr_until(deadline, error_mode, &abort, async { prepare_stream_with_options(html, opts).await.map_err(map_ssr_err) }).await?;
            Ok::<_, ServerError>((prepared, permit))
          })
          .await?;
          struct HeaderMapSink<'a> {
            status: Option<u16>,
            hdrs: &'a mut cordis_server::Headers,
          }
          impl cordis_ssr::SsrHeaderSink for HeaderMapSink<'_> {
            fn set_status(&mut self, status: u16) {
              self.status = Some(status);
            }
            fn has_header(&self, name: &str) -> bool {
              self.hdrs.has(name)
            }
            fn set_header(&mut self, name: &str, value: &str) {
              self.hdrs.set(name, value);
            }
            fn append_header(&mut self, name: &str, value: &str) {
              self.hdrs.append(name, value);
            }
          }
          let mut status = None;
          res.with_headers(|hdrs| {
            let mut sink = HeaderMapSink { status: None, hdrs };
            prepared.apply_response_headers_to(&mut sink);
            status = sink.status;
          });
          if let Some(s) = status {
            res.status(s);
          }
          let stream_abort = caller_abort.map(|sig| Box::pin(async move { sig.cancelled().await }) as BoxFuture<'static, ()>);
          res.native_stream(Box::pin(GuardedTemplateStream { stream: TemplateStream::new(prepared.into_stream(), None, Some(slot_cancelled)).with_permit(permit), guard, caller_abort: stream_abort }));
        } else {
          let (_digest, html, final_opts) = poll_with_abort(
            caller_abort.as_ref(),
            || abort.abort(),
            TemplateService::drive_async_buffered(
              &t,
              BufferedTarget { resolved, head_path: req.path(), props, opts },
              hooks,
              RenderDeadline { deadline, cancel: None, abort: Some(&abort), enforce_ssr_deadline: true },
              || (),
            ),
          )
          .await
          .map_err(map_tpl_err)?;
          drop(permit);
          guard.disarm();
          res.set_html_with_options(html, &final_opts);
        }
        Ok(())
      }
      .await;
      result.map(|()| None)
    })
  });
  let route = server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))?;
  let sub_ctx = ctx.clone();
  let _ = ctx
    .on_service(move |p| {
      if p.name == "std:ssr" || p.name == SERVICE_TEMPLATE_SLOT_RESOLVER {
        hooks_cache.store(Arc::new(snapshot_mounted_hooks(&sub_ctx)));
      }
      Ok(())
    })
    .map_err(|e| TemplateError::Render(e.to_string()))?;
  Ok(route)
}
pub fn mount_template_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError> {
  mount(ctx, path, template_id, props_fn, false)
}
pub fn mount_template_stream_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError> {
  mount(ctx, path, template_id, props_fn, true)
}
