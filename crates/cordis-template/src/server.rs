use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_core::{Context as CordisContext, Scoped};
use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, RouteOptions, RoutePath, Server, ServerError};
use cordis_ssr::{Html, PageInfo, RenderHead, RenderOptions, TemplateValue, fragment, h, prepare_stream_with_options, raw, render_to_string_with_options};
use futures_util::stream::Stream;
use tokio::sync::OwnedSemaphorePermit;

use crate::error::{TemplateError, VmErrorKind};
use crate::ir::CompiledTemplate;
use crate::render::{
  RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotErrorStore, TemplateSlotResolverService, TemplateStream, await_cancellable, check_max_output_with_opts, render_to_ssr_html_inner,
  render_to_string, render_to_string_async,
};
use crate::service::{TemplateService, resolve_scoped_entry};

const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);

fn find_closing_head(s: &str) -> Option<usize> {
  let b = s.as_bytes();
  if b.len() < 7 {
    return None;
  }
  for i in 0..=b.len() - 7 {
    if b[i] == b'<' && b[i + 1] == b'/' && b[i + 2..i + 7].eq_ignore_ascii_case(b"head>") {
      return Some(i);
    }
  }
  None
}

fn has_closing_head_html(html: &Html) -> bool {
  match html {
    Html::Raw(s) => find_closing_head(s).is_some(),
    Html::Fragment(children) => children.iter().any(has_closing_head_html),
    _ => false,
  }
}

fn splice_head_into_html(mut html: Html, head_nodes: Vec<Html>) -> Html {
  if head_nodes.is_empty() {
    return html;
  }
  match html {
    Html::Raw(ref s) => {
      if let Some(idx) = find_closing_head(s) {
        let (before, after) = s.split_at(idx);
        fragment([raw(before.to_owned()), fragment(head_nodes), raw(after.to_owned())])
      } else {
        html
      }
    }
    Html::Fragment(ref mut children) => {
      let mut pending = Some(head_nodes);
      for child in children.iter_mut() {
        if pending.is_none() {
          break;
        }
        if has_closing_head_html(child)
          && let Some(nodes) = pending.take()
        {
          let taken = std::mem::replace(child, Html::Empty);
          *child = splice_head_into_html(taken, nodes);
        }
      }
      html
    }
    other => other,
  }
}

fn page_info_for_request(req: &Request, props: &HashMap<String, TemplateValue>) -> PageInfo {
  let title = props
    .get("title")
    .and_then(|v| match v {
      TemplateValue::String(s) => Some(s.as_str()),
      _ => None,
    })
    .unwrap_or("");
  PageInfo::new(req.path().to_owned(), title)
}

async fn run_with_timeout<T>(timeout: Duration, cancel: &Arc<AtomicBool>, fut: impl std::future::Future<Output = Result<T, TemplateError>>) -> Result<T, ServerError> {
  match tokio::time::timeout(timeout, fut).await {
    Ok(Ok(v)) => Ok(v),
    Ok(Err(TemplateError::Cache(_))) => Err(HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into()),
    Ok(Err(e)) => Err(ServerError::internal(e.redacted_message())),
    Err(_) => {
      cancel.store(true, AtomicOrdering::Release);
      Err(ServerError::internal(VmErrorKind::Cancelled.redacted_label()))
    }
  }
}

async fn apply_head_to_buffered(
  html: String, head: &RenderHead, page: &PageInfo, opts: &RenderOptions, timeout: Duration, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<String, ServerError> {
  if let Some(idx) = find_closing_head(&html) {
    let head_nodes = run_with_timeout(timeout, cancel, await_cancellable(head.collect_async_with_options(page, opts), Some(cancel), slot_errors)).await?;
    if head_nodes.is_empty() {
      return Ok(html);
    }
    let head_html = run_with_timeout(timeout, cancel, await_cancellable(render_to_string_with_options(fragment(head_nodes), opts), Some(cancel), slot_errors)).await?;
    let total = html.len().saturating_add(head_html.len());
    check_max_output_with_opts(total, opts).map_err(|e| ServerError::internal(e.redacted_message()))?;
    let mut out = String::with_capacity(total);
    out.push_str(&html[..idx]);
    out.push_str(&head_html);
    out.push_str(&html[idx..]);
    Ok(out)
  } else {
    let doc = run_with_timeout(timeout, cancel, await_cancellable(head.document_async_with_options("en", page, h("body").child(raw(html)), opts), Some(cancel), slot_errors)).await?;
    run_with_timeout(timeout, cancel, await_cancellable(render_to_string_with_options(doc, opts), Some(cancel), slot_errors)).await
  }
}

async fn apply_head_to_stream_html(
  html: Html, head: &RenderHead, page: &PageInfo, opts: &RenderOptions, timeout: Duration, cancel: &Arc<AtomicBool>, slot_errors: &SlotErrorStore,
) -> Result<Html, ServerError> {
  if has_closing_head_html(&html) {
    let head_nodes = run_with_timeout(timeout, cancel, await_cancellable(head.collect_async_with_options(page, opts), Some(cancel), slot_errors)).await?;
    Ok(splice_head_into_html(html, head_nodes))
  } else {
    run_with_timeout(timeout, cancel, await_cancellable(head.document_async_with_options("en", page, h("body").child(html), opts), Some(cancel), slot_errors)).await
  }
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
  t: Scoped<TemplateService>, resolved: Arc<(PathBuf, Option<PathBuf>)>, permit: OwnedSemaphorePermit, cancel: &Arc<AtomicBool>, slot_resolver: Option<TemplateSlotResolverService>,
  render: impl FnOnce(&CompiledTemplate, &RenderContext) -> Result<T, TemplateError> + Send + 'static,
) -> Result<(T, RenderOptions, OwnedSemaphorePermit), ServerError> {
  let render_timeout = t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT);
  let cancel_bg = Arc::clone(cancel);
  let task = tokio::task::spawn_blocking(move || {
    let (tpl, mut rc) = t.resolve_with_context(&resolved.0, resolved.1.as_deref(), cancel_bg)?;
    if let Some(resolver) = slot_resolver {
      rc.set_slot_resolver(Some(resolver));
    }
    Ok((render(&tpl, &rc)?, rc.options, permit))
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
  let render_head = ctx.get_named::<RenderHead>("std:ssr").or_else(|| templates.bound_render_head());
  let slot_resolver = ctx.get_named::<TemplateSlotResolverService>(SERVICE_TEMPLATE_SLOT_RESOLVER).map(|s| (*s).clone()).or_else(|| templates.bound_slot_resolver());
  let resolved = Arc::new(resolve_scoped_entry(&templates, &template_id.into())?);
  let pfn = Arc::new(props_fn);
  let h: HttpMiddleware = Arc::new(move |req, res, _| {
    let (t, resolved, f, head, resolver) = (templates.clone(), Arc::clone(&resolved), Arc::clone(&pfn), render_head.clone(), slot_resolver.clone());
    Box::pin(async move {
      let permit = t.acquire_render_permit().await.map_err(|err| HttpError::new(503, Some("Service Unavailable")).with_code(err.redacted_message()).with_header("retry-after", "1"))?;
      let props = f(&req);
      let internal = |e: TemplateError| ServerError::internal(e.redacted_message());
      let slots_active = t.has_async_slots() || resolver.as_ref().is_some_and(TemplateSlotResolverService::has_providers);
      let head_active = match (&head, &resolver) {
        (Some(_), Some(r)) => r.has_head_hooks().unwrap_or(true),
        (Some(_), None) => true,
        (None, _) => false,
      };
      if !stream
        && !slots_active
        && !head_active
        && let Some((html, opts)) = t.try_render_inline(&resolved.0, resolved.1.as_deref(), &props).map_err(internal)?
      {
        drop(permit);
        res.set_html_with_options(html, &opts);
        return Ok(None);
      }
      let cancel = Arc::new(AtomicBool::new(false));
      let mut guard = CancelOnDrop { flag: Arc::clone(&cancel), armed: true };
      let active_resolver = slots_active.then_some(resolver).flatten();
      if stream {
        let auto_detect_bots = t.auto_detect_bots();
        let slot_errors = SlotErrorStore::default();
        let slot_errors_bg = slot_errors.clone();
        let page = head_active.then(|| page_info_for_request(&req, &props));
        let (mut html, mut opts, permit) = render_mounted(t, resolved, permit, &cancel, active_resolver, move |tpl, rc| render_to_ssr_html_inner(tpl, &props, rc, true, Some(&slot_errors_bg))).await?;
        if auto_detect_bots {
          opts = opts.with_user_agent(req.header_first("user-agent"));
        }
        let prepare_timeout = opts.render_timeout.unwrap_or(TEMPLATE_RENDER_TIMEOUT);
        if opts.render_timeout.is_none() {
          opts.render_timeout = Some(TEMPLATE_RENDER_TIMEOUT);
        }
        if let (Some(h_svc), Some(ref p)) = (head.as_ref().filter(|_| head_active), page) {
          html = apply_head_to_stream_html(html, h_svc, p, &opts, prepare_timeout, &cancel, &slot_errors).await?;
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
        let render_timeout = t.render_timeout().unwrap_or(TEMPLATE_RENDER_TIMEOUT);
        let page = head_active.then(|| page_info_for_request(&req, &props));
        let (mut html, mut opts, _permit) = if slots_active {
          let cancel_bg = Arc::clone(&cancel);
          let resolved_bg = Arc::clone(&resolved);
          let t_bg = t.clone();
          let (tpl, mut rc) = tokio::time::timeout(render_timeout, tokio::task::spawn_blocking(move || t_bg.resolve_with_context(&resolved_bg.0, resolved_bg.1.as_deref(), cancel_bg)))
            .await
            .map_err(|_| {
              cancel.store(true, AtomicOrdering::Release);
              ServerError::internal(VmErrorKind::Cancelled.redacted_label())
            })?
            .map_err(|_| ServerError::internal("template render task failed"))?
            .map_err(|e| match e {
              TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
              other => ServerError::internal(other.redacted_message()),
            })?;
          if let Some(r) = active_resolver {
            rc.set_slot_resolver(Some(r));
          }
          if rc.options.render_timeout.is_none() {
            rc.options.render_timeout = Some(TEMPLATE_RENDER_TIMEOUT);
          }
          let rendered = run_with_timeout(render_timeout, &cancel, render_to_string_async(&tpl, &props, &rc)).await?;
          (rendered, rc.options, permit)
        } else {
          render_mounted(t, resolved, permit, &cancel, None, move |tpl, rc| render_to_string(tpl, &props, rc)).await?
        };
        if let (Some(h_svc), Some(ref p)) = (head.as_ref().filter(|_| head_active), page) {
          if opts.render_timeout.is_none() {
            opts.render_timeout = Some(TEMPLATE_RENDER_TIMEOUT);
          }
          let slot_errors = SlotErrorStore::default();
          html = apply_head_to_buffered(html, h_svc, p, &opts, render_timeout, &cancel, &slot_errors).await?;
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
