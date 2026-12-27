use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, RouteOptions, RoutePath, Server, ServerError};
use cordis_ssr::{ErrorMode, Html, PageInfo, RenderHead, RenderOptions, TemplateValue, fragment, prepare_stream_with_options, raw, render_to_string_with_options};
use futures_util::stream::Stream;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;

use crate::error::{TemplateError, VmErrorKind};
use crate::ir::CompiledTemplate;
use crate::render::{
  RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotErrorStore, TemplateSlotResolverService, TemplateStream, await_cancellable, eval_async_segments, render_to_ssr_html_inner, render_to_string,
  resolve_async_segments,
};
use crate::service::{TemplateService, resolve_scoped_entry};

const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);

fn extract_page_title(props: &HashMap<String, TemplateValue>) -> String {
  props
    .get("title")
    .and_then(|v| match v {
      TemplateValue::String(s) => Some(s.clone()),
      _ => None,
    })
    .unwrap_or_default()
}

fn page_info_for_request(req: &Request, title: String, opts: &RenderOptions) -> PageInfo {
  PageInfo::new(req.path().to_owned(), title).with_response_meta(opts.response.clone())
}

fn remaining_budget(deadline: Instant) -> Duration {
  deadline.saturating_duration_since(Instant::now())
}

fn map_tpl_err(e: TemplateError) -> ServerError {
  match e {
    TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
    other => ServerError::internal(other.redacted_message()),
  }
}

fn timeout_cancel(cancel: &Arc<AtomicBool>) -> ServerError {
  cancel.store(true, AtomicOrdering::Release);
  ServerError::internal(VmErrorKind::Cancelled.redacted_label())
}

async fn run_until_deadline<T>(deadline: Instant, cancel: &Arc<AtomicBool>, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  tokio::time::timeout_at(deadline, fut).await.map_err(|_| timeout_cancel(cancel))?.map_err(map_tpl_err)
}

async fn run_ssr_until<T>(deadline: Instant, error_mode: ErrorMode, cancel: &Arc<AtomicBool>, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  if error_mode == ErrorMode::Fallback { fut.await.map_err(map_tpl_err) } else { run_until_deadline(deadline, cancel, fut).await }
}

async fn run_blocking_until<T: Send + 'static>(deadline: Instant, cancel: &Arc<AtomicBool>, f: impl FnOnce() -> Result<T, TemplateError> + Send + 'static) -> Result<T, ServerError> {
  run_until_deadline(deadline, cancel, async { tokio::task::spawn_blocking(f).await.map_err(|_| TemplateError::Render("template render task failed".into()))? }).await
}

async fn collect_head_nodes(
  head: &RenderHead, page: &PageInfo, opts: &mut RenderOptions, deadline: Instant, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<Vec<Html>, ServerError> {
  opts.render_timeout = Some(remaining_budget(deadline));
  run_ssr_until(deadline, opts.error_mode, cancel, await_cancellable(head.collect_async_with_options(page, opts), Some(cancel), slot_errors)).await
}

async fn apply_head_to_buffered(
  html: String, head: &RenderHead, page: &PageInfo, opts: &mut RenderOptions, deadline: Instant, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<String, ServerError> {
  let head_nodes = collect_head_nodes(head, page, opts, deadline, cancel, slot_errors).await?;
  if head_nodes.is_empty() {
    return Ok(html);
  }
  opts.render_timeout = Some(remaining_budget(deadline));
  let (saved_scripts, saved_modules) = (std::mem::take(&mut opts.bootstrap_scripts), std::mem::take(&mut opts.bootstrap_modules));
  let res = run_ssr_until(deadline, opts.error_mode, cancel, await_cancellable(render_to_string_with_options(fragment([Html::Head(head_nodes), raw(html)]), opts), Some(cancel), slot_errors)).await;
  (opts.bootstrap_scripts, opts.bootstrap_modules) = (saved_scripts, saved_modules);
  res
}

async fn apply_head_to_stream_html(
  html: Html, head: &RenderHead, page: &PageInfo, opts: &mut RenderOptions, deadline: Instant, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<Html, ServerError> {
  let head_nodes = collect_head_nodes(head, page, opts, deadline, cancel, slot_errors).await?;
  Ok(if head_nodes.is_empty() { html } else { fragment([Html::Head(head_nodes), html]) })
}

struct CancelOnDrop {
  flag: Arc<AtomicBool>,
  armed: bool,
}
impl Drop for CancelOnDrop {
  fn drop(&mut self) {
    if self.armed {
      self.flag.store(true, AtomicOrdering::Release);
    }
  }
}

struct GuardedTemplateStream {
  stream: TemplateStream,
  guard: CancelOnDrop,
}
impl Stream for GuardedTemplateStream {
  type Item = Result<NativeBytes, ServerError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    match Pin::new(&mut this.stream).poll_next(cx) {
      Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(NativeBytes::from(chunk.into_bytes())))),
      Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(ServerError::internal(err.redacted_message())))),
      Poll::Ready(None) => {
        this.guard.armed = false;
        Poll::Ready(None)
      }
      Poll::Pending => Poll::Pending,
    }
  }
}

async fn render_mounted<T: Send + 'static>(
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, deadline: Instant, cancel: &Arc<AtomicBool>, slot_resolver: Option<TemplateSlotResolverService>,
  render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderContext, OwnedSemaphorePermit), ServerError> {
  let cancel_bg = Arc::clone(cancel);
  run_blocking_until(deadline, cancel, move || {
    let (tpl, mut rc) = t.resolve_with_context(&resolved.0, resolved.1.as_deref(), cancel_bg)?;
    rc.set_slot_resolver(slot_resolver);
    let out = render(&tpl, &rc)?;
    Ok((out, rc, permit))
  })
  .await
}

fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
) -> Result<Arc<HttpRoute>, TemplateError> {
  let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
  let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
  let req_ctx = ctx.clone();
  let resolved = Arc::new(resolve_scoped_entry(&templates, &template_id.into())?);
  let pfn = Arc::new(props_fn);
  let h: HttpMiddleware = Arc::new(move |req, res, _| {
    let (t, req_ctx, resolved, f) = (templates.clone(), req_ctx.clone(), Arc::clone(&resolved), Arc::clone(&pfn));
    Box::pin(async move {
      let permit = t.acquire_render_permit().await.map_err(|err| HttpError::new(503, Some("Service Unavailable")).with_code(err.redacted_message()).with_header("retry-after", "1"))?;
      let props = f(&req);
      let head = req_ctx.get_named::<RenderHead>("std:ssr").or_else(|| t.bound_render_head());
      let resolver = req_ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER).map(|s| (*s).clone()).or_else(|| t.bound_slot_resolver());
      let slots_active = t.has_async_slots() || resolver.as_ref().is_some_and(TemplateSlotResolverService::has_providers);
      let head_active = head.as_deref().is_some_and(RenderHead::has_active_hooks);
      if !stream
        && !slots_active
        && !head_active
        && let Some((html, opts)) = t.try_render_inline(&resolved.0, resolved.1.as_deref(), &props).map_err(|e| ServerError::internal(e.redacted_message()))?
      {
        drop(permit);
        res.set_html_with_options(html, &opts);
        return Ok(None);
      }
      let deadline = Instant::now() + t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT);
      let cancel = Arc::new(AtomicBool::new(false));
      let mut guard = CancelOnDrop { flag: Arc::clone(&cancel), armed: true };
      let active_resolver = slots_active.then_some(resolver).flatten();
      let page_title = head_active.then(|| extract_page_title(&props));
      if stream {
        let auto_detect_bots = t.auto_detect_bots();
        let slot_errors = SlotErrorStore::default();
        let slot_errors_bg = slot_errors.clone();
        let (mut html, rc, permit) =
          render_mounted(t, resolved, permit, deadline, &cancel, active_resolver, move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_errors_bg))).await?;
        let mut opts = rc.options;
        if auto_detect_bots {
          opts = opts.with_user_agent(req.header_first("user-agent"));
        }
        if let (Some(h_svc), Some(title)) = (head.as_ref(), page_title) {
          let page = page_info_for_request(&req, title, &opts);
          html = apply_head_to_stream_html(html, h_svc, &page, &mut opts, deadline, &cancel, &slot_errors).await?;
        }
        opts.render_timeout = Some(remaining_budget(deadline));
        let error_mode = opts.error_mode;
        let prepared =
          run_ssr_until(deadline, error_mode, &cancel, async { prepare_stream_with_options(html, opts).await.map_err(|err| TemplateStream::map_ssr_err(err, Some(&slot_errors))) }).await?;
        prepared.apply_response_headers(
          |s| {
            res.status(s);
          },
          |k| res.has_header(k),
          |k, v| {
            res.set_header(k, v);
          },
          |k, v| {
            res.append_header(k, v);
          },
        );
        let tpl_stream = TemplateStream::new(prepared.into_stream(), Some(cancel), slot_errors).with_permit(permit);
        res.native_stream(Box::pin(GuardedTemplateStream { stream: tpl_stream, guard }));
      } else {
        let (mut html, mut opts, _permit) = if slots_active {
          let (seg_buf, mut rc, permit) = render_mounted(t, resolved, permit, deadline, &cancel, active_resolver, move |tpl, rc| eval_async_segments(tpl, &props, rc)).await?;
          rc.options.render_timeout = Some(remaining_budget(deadline));
          let rendered = run_ssr_until(deadline, rc.options.error_mode, &cancel, resolve_async_segments(seg_buf, &rc)).await?;
          (rendered, rc.options, permit)
        } else {
          let (rendered, rc, permit) = render_mounted(t, resolved, permit, deadline, &cancel, None, move |tpl, rc| render_to_string(tpl, &props, rc)).await?;
          (rendered, rc.options, permit)
        };
        if let (Some(h_svc), Some(title)) = (head.as_ref(), page_title) {
          let page = page_info_for_request(&req, title, &opts);
          let slot_errors = SlotErrorStore::default();
          html = apply_head_to_buffered(html, h_svc, &page, &mut opts, deadline, &cancel, &slot_errors).await?;
        }
        guard.armed = false;
        res.set_html_with_options(html, &opts);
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
