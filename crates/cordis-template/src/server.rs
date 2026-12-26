use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, RouteOptions, RoutePath, Server, ServerError};
use cordis_ssr::{RenderOptions, TemplateValue, prepare_stream_with_options};
use futures_util::stream::Stream;
use tokio::sync::OwnedSemaphorePermit;

use crate::error::{TemplateError, VmErrorKind};
use crate::ir::CompiledTemplate;
use crate::render::{RenderContext, SlotErrorStore, TemplateStream, render_to_ssr_html_inner, render_to_string};
use crate::service::{TemplateService, resolve_scoped_entry};

const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);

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
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, cancel: &Arc<AtomicBool>,
  render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderOptions, OwnedSemaphorePermit), ServerError> {
  let render_timeout = t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT);
  let cancel_bg = Arc::clone(cancel);
  let task = tokio::task::spawn_blocking(move || {
    let entry = t.resolve_for_render(&resolved.0, resolved.1.as_deref())?;
    let rc = t.build_render_context_for_entry(&entry)?.with_cancel_flag(cancel_bg);
    Ok((render(&entry.tpl, &rc)?, rc.options, permit))
  });
  match tokio::time::timeout(render_timeout, task).await {
    Ok(Ok(Ok(v))) => Ok(v),
    Ok(Ok(Err(TemplateError::Cache(_)))) => Err(HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into()),
    Ok(Ok(Err(e))) => Err(ServerError::internal(e.redacted_message())),
    Ok(Err(_)) => Err(ServerError::internal("template render task failed")),
    Err(_) => {
      cancel.store(true, AtomicOrdering::Release);
      Err(ServerError::internal(VmErrorKind::Cancelled.redacted_label()))
    }
  }
}

fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
  ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
) -> Result<Arc<HttpRoute>, TemplateError> {
  let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
  let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
  let resolved = Arc::new(resolve_scoped_entry(&templates, &template_id.into())?);
  let pfn = Arc::new(props_fn);
  let h: HttpMiddleware = Arc::new(move |req, res, _| {
    let (t, resolved, f) = (templates.clone(), Arc::clone(&resolved), Arc::clone(&pfn));
    Box::pin(async move {
      let permit = t.acquire_render_permit().await.map_err(|err| HttpError::new(503, Some("Service Unavailable")).with_code(err.redacted_message()).with_header("retry-after", "1"))?;
      let props = f(&req);
      let internal = |e: TemplateError| ServerError::internal(e.redacted_message());
      if !stream
        && let Some(entry) = t.get_cached_for_render(&resolved.0, resolved.1.as_deref())
        && entry.is_inline_safe()
        && let Some(html) = t.render_entry_inline(&entry, &props).map_err(internal)?
      {
        let opts = t.request_render_options().map_err(internal)?;
        drop(permit);
        res.set_html_with_options(html, &opts);
        return Ok(None);
      }
      let cancel = Arc::new(AtomicBool::new(false));
      let mut guard = CancelOnDrop { flag: Arc::clone(&cancel), armed: true };
      if stream {
        let auto_detect_bots = t.auto_detect_bots();
        let slot_errors = SlotErrorStore::default();
        let slot_errors_bg = slot_errors.clone();
        let (html, mut opts, permit) = render_mounted(t, resolved, permit, &cancel, move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_errors_bg))).await?;
        if auto_detect_bots {
          opts = opts.with_user_agent(req.header_first("user-agent"));
        }
        let prepare_timeout = opts.render_timeout.unwrap_or(TEMPLATE_RENDER_TIMEOUT);
        if opts.render_timeout.is_none() {
          opts.render_timeout = Some(TEMPLATE_RENDER_TIMEOUT);
        }
        let prepared = tokio::time::timeout(prepare_timeout, prepare_stream_with_options(html, opts))
          .await
          .map_err(|_| {
            cancel.store(true, AtomicOrdering::Release);
            ServerError::internal(VmErrorKind::Cancelled.redacted_label())
          })?
          .map_err(|err| internal(TemplateStream::map_ssr_err(err, Some(&slot_errors))))?;
        drop(permit);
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
        let tpl_stream = TemplateStream::new(prepared.into_stream(), Some(cancel), slot_errors);
        res.native_stream(Box::pin(GuardedTemplateStream { stream: tpl_stream, guard }));
      } else {
        let (html, opts, _permit) = render_mounted(t, resolved, permit, &cancel, move |tpl, rc| render_to_string(tpl, &props, rc)).await?;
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
