use crate::{
  error::{TemplateError, VmErrorKind},
  eval::eval_root,
  ir::CompiledTemplate,
  render::{
    RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotErrorStore, TemplateSlotResolverService, TemplateStream, map_ssr_err_with_slot, render_to_ssr_html_inner, render_to_string,
    resolve_async_segments,
  },
  service::{TemplateService, resolve_scoped_entry},
};
use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, Response, RouteOptions, RoutePath, Server, ServerError, ServerErrorEvent, ServerErrorPayload};
use cordis_ssr::{AbortController, ErrorMode, Html, PageInfo, RenderHead, RenderOptions, TemplateValue, fragment, prepare_stream_with_options, raw, render_to_string_with_options};
use futures_util::{future::try_join, stream::Stream};
use std::{
  collections::HashMap,
  path::PathBuf,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll},
  time::Duration,
};
use tokio::{sync::OwnedSemaphorePermit, time::Instant};
const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);
fn map_tpl_err(e: TemplateError) -> ServerError {
  match e {
    TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
    other => ServerError::internal(other.redacted_message()),
  }
}
async fn run_until_deadline<T>(deadline: Instant, abort: &AbortController, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  tokio::time::timeout_at(deadline, fut).await.map_err(|_| (abort.abort(), ServerError::internal(VmErrorKind::Cancelled.redacted_label())).1)?.map_err(map_tpl_err)
}
async fn run_ssr_until<T>(deadline: Instant, error_mode: ErrorMode, abort: &AbortController, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  if error_mode == ErrorMode::Fallback { fut.await.map_err(map_tpl_err) } else { run_until_deadline(deadline, abort, fut).await }
}
async fn run_ssr_with_slot<T>(
  deadline: Instant, error_mode: ErrorMode, abort: &AbortController, slot_errors: &SlotErrorStore, fut: impl std::future::Future<Output = Result<T, cordis_ssr::SsrError>>,
) -> Result<T, ServerError> {
  run_ssr_until(deadline, error_mode, abort, async { fut.await.map_err(|e| map_ssr_err_with_slot(e, Some(slot_errors))) }).await
}
async fn maybe_collect_head(
  req: &Request, head: Option<&Scoped<RenderHead>>, page_title: Option<String>, opts: &RenderOptions, deadline: Instant, abort: &AbortController, slot_errors: &SlotErrorStore,
) -> Result<Vec<Html>, ServerError> {
  let Some((h_svc, title)) = head.zip(page_title) else { return Ok(Vec::new()) };
  let page = PageInfo::new(req.path().to_owned(), title).with_response_meta(opts.response.clone());
  run_ssr_with_slot(deadline, opts.error_mode, abort, slot_errors, h_svc.collect_async_with_options(&page, opts)).await
}
struct AbortOnDrop(AbortController, bool);
impl Drop for AbortOnDrop {
  fn drop(&mut self) {
    self.1.then(|| self.0.abort());
  }
}
struct GuardedTemplateStream(TemplateStream, AbortOnDrop);
impl Stream for GuardedTemplateStream {
  type Item = Result<NativeBytes, ServerError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    Pin::new(&mut this.0).poll_next(cx).map(|opt| match opt {
      Some(Ok(chunk)) => Some(Ok(NativeBytes::from(chunk.into_bytes()))),
      Some(Err(err)) => Some(Err(ServerError::internal(err.redacted_message()))),
      None => (this.1.1 = false, None).1,
    })
  }
}
async fn render_mounted<T: Send + 'static>(
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, (deadline, abort): (Instant, &AbortController),
  slot_resolver: Option<TemplateSlotResolverService>, opts: RenderOptions, render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderContext, OwnedSemaphorePermit), ServerError> {
  run_until_deadline(deadline, abort, async {
    tokio::task::spawn_blocking(move || {
      let (tpl, mut rc) = t.resolve_with_context(&resolved.0, resolved.1.as_deref(), opts)?;
      rc.set_slot_resolver(slot_resolver);
      Ok((render(&tpl, &rc)?, rc, permit))
    })
    .await
    .map_err(|_| TemplateError::Render("template render task failed".into()))?
  })
  .await
}
async fn write_error_response(ctx: &CordisContext, req: &Request, res: &Response, err: ServerError) {
  if ctx.has_hooks_of::<ServerErrorEvent>() {
    let payload = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
    let _ = ctx.cascade_async::<ServerErrorEvent, _>(payload, || Box::pin(async { Ok(Ok(())) })).await;
    if res.is_finalized() {
      return;
    }
  }
  let (status, msg, extra) = match err {
    ServerError::Http(e) => (e.status, e.message, e.headers),
    ServerError::Internal(_) | ServerError::Core(_) => (500, "Internal Server Error".to_owned(), Vec::new()),
  };
  res.status(status);
  extra.into_iter().for_each(|(k, v)| _ = res.append_header(k, v));
  res.set_header("content-type", "text/plain; charset=utf-8").set_header("x-content-type-options", "nosniff").text(msg);
}
fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
) -> Result<Arc<HttpRoute>, TemplateError> {
  let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
  let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
  let (req_ctx, resolved, pfn) = (ctx.clone(), Arc::new(resolve_scoped_entry(&templates, &template_id.into())?), Arc::new(props_fn));
  let h: HttpMiddleware = Arc::new(move |req, res, _| {
    let (t, req_ctx, resolved, f) = (templates.clone(), req_ctx.clone(), Arc::clone(&resolved), Arc::clone(&pfn));
    Box::pin(async move {
      let result: Result<(), ServerError> = async {
        let permit = t.acquire_render_permit().await.map_err(|err| HttpError::new(503, Some("Service Unavailable")).with_code(err.redacted_message()).with_header("retry-after", "1"))?;
        let (props, head) = (f(&req), req_ctx.get_named::<RenderHead>("std:ssr").or_else(|| t.bound_render_head()));
        let resolver = req_ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER).map(|s| (*s).clone()).or_else(|| t.bound_slot_resolver());
        let (slots_active, head_active) = (t.has_async_slots() || resolver.as_ref().is_some_and(TemplateSlotResolverService::has_providers), head.as_deref().is_some_and(RenderHead::has_active_hooks));
        if !stream
          && !slots_active
          && !head_active
          && let Some((html, opts)) = t.try_render_inline(&resolved.0, resolved.1.as_deref(), &props).map_err(map_tpl_err)?
        {
          drop(permit);
          res.set_html_with_options(html, &opts);
          return Ok(());
        }
        let (deadline, abort) = (Instant::now() + t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT), AbortController::new());
        let rem = || Some(deadline.saturating_duration_since(Instant::now()));
        let (mut guard, active_resolver, slot_errors) = (AbortOnDrop(abort.clone(), true), slots_active.then_some(resolver).flatten(), SlotErrorStore::default());
        let page_title = head_active.then(|| props.get("title").and_then(|v| if let TemplateValue::String(s) = v { Some(s.clone()) } else { None }).unwrap_or_default());
        let mut opts = t.request_opts().map_err(map_tpl_err)?;
        (opts.abort_signal, opts.render_timeout) = (Some(abort.signal()), rem());
        if stream {
          if t.auto_detect_bots() {
            opts = opts.with_user_agent(req.header_first("user-agent"));
          }
          let slot_errors_bg = slot_errors.clone();
          let ((html, _rc, permit), nodes) = try_join(
            render_mounted(t, resolved, permit, (deadline, &abort), active_resolver, opts.clone(), move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_errors_bg))),
            maybe_collect_head(&req, head.as_ref(), page_title, &opts, deadline, &abort, &slot_errors),
          )
          .await?;
          let html = if nodes.is_empty() { html } else { fragment([Html::Head(nodes), html]) };
          opts.render_timeout = rem();
          let error_mode = opts.error_mode;
          let prepared = run_ssr_with_slot(deadline, error_mode, &abort, &slot_errors, prepare_stream_with_options(html, opts)).await?;
          prepared.apply_response_headers(|s| _ = res.status(s), |k| res.has_header(k), |k, v| _ = res.set_header(k, v), |k, v| _ = res.append_header(k, v));
          res.native_stream(Box::pin(GuardedTemplateStream(TemplateStream::new(prepared.into_stream(), None, slot_errors).with_permit(permit), guard)));
        } else {
          let render_opts = opts.clone();
          let render_fut = async {
            if slots_active {
              let (seg_buf, mut rc, permit) =
                render_mounted(t, resolved, permit, (deadline, &abort), active_resolver, render_opts, move |tpl, rc| eval_root(tpl, &props, &rc.eval_ctx(), true)).await?;
              rc.options.render_timeout = rem();
              Ok::<_, ServerError>((run_ssr_until(deadline, rc.options.error_mode, &abort, resolve_async_segments(seg_buf, &rc)).await?, permit))
            } else {
              let (rendered, _rc, permit) = render_mounted(t, resolved, permit, (deadline, &abort), None, render_opts, move |tpl, rc| render_to_string(tpl, &props, rc)).await?;
              Ok((rendered, permit))
            }
          };
          let ((mut html, _permit), nodes) = try_join(render_fut, maybe_collect_head(&req, head.as_ref(), page_title, &opts, deadline, &abort, &slot_errors)).await?;
          if !nodes.is_empty() {
            opts.render_timeout = rem();
            let (scripts, modules, content) = (std::mem::take(&mut opts.bootstrap_scripts), std::mem::take(&mut opts.bootstrap_modules), std::mem::take(&mut opts.bootstrap_script_content));
            let res = run_ssr_with_slot(deadline, opts.error_mode, &abort, &slot_errors, render_to_string_with_options(fragment([Html::Head(nodes), raw(html)]), &opts)).await;
            (opts.bootstrap_scripts, opts.bootstrap_modules, opts.bootstrap_script_content) = (scripts, modules, content);
            html = res?;
          }
          guard.1 = false;
          res.set_html_with_options(html, &opts);
        }
        Ok(())
      }
      .await;
      if let Err(err) = result {
        write_error_response(&req_ctx, &req, &res, err).await;
      }
      Ok(None)
    })
  });
  server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))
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
