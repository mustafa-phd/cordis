use std::{
  collections::HashMap,
  path::PathBuf,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering as AtomicOrdering},
  },
  task::{Context, Poll},
  time::Duration,
};

use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, Response, RouteOptions, RoutePath, Server, ServerError, ServerErrorEvent, ServerErrorPayload};
use cordis_ssr::{ErrorMode, Html, PageInfo, RenderHead, RenderOptions, TemplateValue, fragment, prepare_stream_with_options, raw, render_to_string_with_options};
use futures_util::stream::Stream;
use tokio::{sync::OwnedSemaphorePermit, time::Instant};

use crate::{
  error::{TemplateError, VmErrorKind},
  ir::CompiledTemplate,
  render::{
    EvalCtx, RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotErrorStore, TemplateSlotResolverService, TemplateStream, await_cancellable, eval_root, map_ssr_err_with_slot, render_to_ssr_html_inner,
    render_to_string, resolve_async_segments,
  },
  service::{TemplateService, resolve_scoped_entry},
};

const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);

fn map_tpl_err(e: TemplateError) -> ServerError {
  match e {
    TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
    other => ServerError::internal(other.redacted_message()),
  }
}

async fn run_until_deadline<T>(deadline: Instant, cancel: &Arc<AtomicBool>, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  tokio::time::timeout_at(deadline, fut)
    .await
    .map_err(|_| {
      cancel.store(true, AtomicOrdering::Release);
      ServerError::internal(VmErrorKind::Cancelled.redacted_label())
    })?
    .map_err(map_tpl_err)
}

async fn run_ssr_until<T>(deadline: Instant, error_mode: ErrorMode, cancel: &Arc<AtomicBool>, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  if error_mode == ErrorMode::Fallback { fut.await.map_err(map_tpl_err) } else { run_until_deadline(deadline, cancel, fut).await }
}

fn remaining(deadline: Instant) -> Option<Duration> {
  Some(deadline.saturating_duration_since(Instant::now()))
}

async fn maybe_collect_head(
  req: &Request, head: Option<&Scoped<RenderHead>>, page_title: Option<String>, opts: &mut RenderOptions, deadline: Instant, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<Vec<Html>, ServerError> {
  let Some((h_svc, title)) = head.zip(page_title) else { return Ok(Vec::new()) };
  let page = PageInfo::new(req.path().to_owned(), title).with_response_meta(opts.response.clone());
  opts.render_timeout = remaining(deadline);
  run_ssr_until(deadline, opts.error_mode, cancel, await_cancellable(h_svc.collect_async_with_options(&page, opts), Some(cancel), slot_errors)).await
}

struct CancelOnDrop(Arc<AtomicBool>, bool);
impl Drop for CancelOnDrop {
  fn drop(&mut self) {
    if self.1 {
      self.0.store(true, AtomicOrdering::Release);
    }
  }
}

struct GuardedTemplateStream(TemplateStream, CancelOnDrop);
impl Stream for GuardedTemplateStream {
  type Item = Result<NativeBytes, ServerError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    Pin::new(&mut this.0).poll_next(cx).map(|opt| match opt {
      Some(Ok(chunk)) => Some(Ok(NativeBytes::from(chunk.into_bytes()))),
      Some(Err(err)) => Some(Err(ServerError::internal(err.redacted_message()))),
      None => {
        this.1.1 = false;
        None
      }
    })
  }
}

async fn render_mounted<T: Send + 'static>(
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, deadline: Instant, cancel: &Arc<AtomicBool>, slot_resolver: Option<TemplateSlotResolverService>,
  render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderContext, OwnedSemaphorePermit), ServerError> {
  let cancel_bg = Arc::clone(cancel);
  run_until_deadline(deadline, cancel, async {
    tokio::task::spawn_blocking(move || {
      let (tpl, mut rc) = t.resolve_with_context(&resolved.0, resolved.1.as_deref(), cancel_bg)?;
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
        let props = f(&req);
        let head = req_ctx.get_named::<RenderHead>("std:ssr").or_else(|| t.bound_render_head());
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
        let (deadline, cancel) = (Instant::now() + t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT), Arc::new(AtomicBool::new(false)));
        let (mut guard, active_resolver, slot_errors) = (CancelOnDrop(Arc::clone(&cancel), true), slots_active.then_some(resolver).flatten(), SlotErrorStore::default());
        let page_title = head_active.then(|| props.get("title").and_then(|v| if let TemplateValue::String(s) = v { Some(s.clone()) } else { None }).unwrap_or_default());
        if stream {
          let (auto_detect_bots, slot_errors_bg) = (t.auto_detect_bots(), slot_errors.clone());
          let (mut html, rc, permit) =
            render_mounted(t, resolved, permit, deadline, &cancel, active_resolver, move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_errors_bg))).await?;
          let mut opts = if auto_detect_bots { rc.options.with_user_agent(req.header_first("user-agent")) } else { rc.options };
          let nodes = maybe_collect_head(&req, head.as_ref(), page_title, &mut opts, deadline, &cancel, &slot_errors).await?;
          if !nodes.is_empty() {
            html = fragment([Html::Head(nodes), html]);
          }
          opts.render_timeout = remaining(deadline);
          let error_mode = opts.error_mode;
          let prepared = run_ssr_until(deadline, error_mode, &cancel, async { prepare_stream_with_options(html, opts).await.map_err(|err| map_ssr_err_with_slot(err, Some(&slot_errors))) }).await?;
          prepared.apply_response_headers(|s| _ = res.status(s), |k| res.has_header(k), |k, v| _ = res.set_header(k, v), |k, v| _ = res.append_header(k, v));
          res.native_stream(Box::pin(GuardedTemplateStream(TemplateStream::new(prepared.into_stream(), Some(cancel), slot_errors).with_permit(permit), guard)));
        } else {
          let (mut html, mut opts, _permit) = if slots_active {
            let (seg_buf, mut rc, permit) =
              render_mounted(t, resolved, permit, deadline, &cancel, active_resolver, move |tpl, rc| eval_root(tpl, &props, &EvalCtx::from_render_context(rc), true)).await?;
            rc.options.render_timeout = remaining(deadline);
            (run_ssr_until(deadline, rc.options.error_mode, &cancel, resolve_async_segments(seg_buf, &rc)).await?, rc.options, permit)
          } else {
            let (rendered, rc, permit) = render_mounted(t, resolved, permit, deadline, &cancel, None, move |tpl, rc| render_to_string(tpl, &props, rc)).await?;
            (rendered, rc.options, permit)
          };
          let nodes = maybe_collect_head(&req, head.as_ref(), page_title, &mut opts, deadline, &cancel, &slot_errors).await?;
          if !nodes.is_empty() {
            opts.render_timeout = remaining(deadline);
            let (scripts, modules) = (std::mem::take(&mut opts.bootstrap_scripts), std::mem::take(&mut opts.bootstrap_modules));
            let res =
              run_ssr_until(deadline, opts.error_mode, &cancel, await_cancellable(render_to_string_with_options(fragment([Html::Head(nodes), raw(html)]), &opts), Some(&cancel), &slot_errors)).await;
            (opts.bootstrap_scripts, opts.bootstrap_modules) = (scripts, modules);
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
