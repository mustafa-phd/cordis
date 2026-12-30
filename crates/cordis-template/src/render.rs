use crate::{
  cache::{ResolvedPlan, ScopedComponents},
  error::{TemplateError, VmErrorKind},
  eval::{EvalCtx, PendingSource, Seg, SegBuf, check_max_output_with_opts, check_not_cancelled, check_ready, eval_root, eval_to_chunk, notify_ssr_err, resolve_eval_nonce},
  ir::{AsyncSlotProducer, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, HostRegistry, VmLimits},
};
use cordis_ssr::{
  AbortSignal, ErrorMode, FALLBACK, Html, HtmlStream, NoncePolicy, PageInfo, RenderHead, RenderOptions, SsrError, TemplateChunkFlags, TemplateValue, fragment, h, raw, render_stream_with_options,
  render_to_string_with_options, try_suspense_with_fallback, typed_chunk,
};
use futures_util::{future::BoxFuture, stream::Stream};
use std::{
  collections::HashMap,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll},
};
pub const SERVICE_TEMPLATE_SLOT_RESOLVER: &str = "std:template:slot-resolver";
pub type SlotFuture = BoxFuture<'static, Result<Option<String>, TemplateError>>;
pub trait TemplateSlotResolver: Send + Sync + 'static {
  fn has_providers(&self) -> bool;
  fn has_provider_for(&self, _slot_name: &str) -> bool {
    self.has_providers()
  }
  fn has_head_hooks(&self) -> Option<bool> {
    None
  }
  fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> SlotFuture;
}
#[derive(Clone)]
pub struct TemplateSlotResolverService(Arc<dyn TemplateSlotResolver>);
impl TemplateSlotResolverService {
  pub fn new(resolver: Arc<dyn TemplateSlotResolver>) -> Self {
    Self(resolver)
  }
  pub fn has_providers(&self) -> bool {
    self.0.has_providers()
  }
  pub fn has_provider_for(&self, slot_name: &str) -> bool {
    self.0.has_provider_for(slot_name)
  }
  pub fn has_head_hooks(&self) -> Option<bool> {
    self.0.has_head_hooks()
  }
  pub fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> SlotFuture {
    self.0.resolve_slot(slot_name, props)
  }
}
#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  slot_resolver: Option<TemplateSlotResolverService>,
  scoped_components: Option<Arc<ScopedComponents>>,
  scoped_hosts: Option<Arc<HostRegistry>>,
  resolved_plan: Option<Arc<ResolvedPlan>>,
  base_components: Option<Arc<ComponentLibrary>>,
  cancel: Option<Arc<AtomicBool>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self::from_resolved(Arc::new(ComponentLibrary::new()), Arc::new(HostRegistry::new()), None, VmLimits::default(), RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled), None, None)
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    (self.options = o, self).1
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    (self.cancel = cancel.into(), self).1
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    (self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer()))), self).1
  }
  pub fn with_slot_resolver(mut self, resolver: TemplateSlotResolverService) -> Self {
    (self.slot_resolver = Some(resolver), self).1
  }
  pub fn set_slot_resolver(&mut self, resolver: Option<TemplateSlotResolverService>) {
    self.slot_resolver = resolver;
  }
  pub(crate) fn from_resolved(
    components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, scoped_hosts: Option<Arc<HostRegistry>>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>,
    resolved_plan: Option<Arc<ResolvedPlan>>,
  ) -> Self {
    let (base_components, max_component_depth, async_slots, slot_resolver, cancel) =
      ((scoped_components.is_some() || resolved_plan.is_some()).then(|| Arc::clone(&components)), DEFAULT_MAX_COMPONENT_DEPTH, HashMap::new(), None, None);
    Self { components, hosts, limits, options, max_component_depth, async_slots, slot_resolver, scoped_components, scoped_hosts, resolved_plan, base_components, cancel }
  }
  #[inline(always)]
  pub(crate) fn eval_ctx(&self) -> Result<EvalCtx<'_>, TemplateError> {
    let over = self.base_components.as_ref().is_some_and(|b| !Arc::ptr_eq(b, &self.components));
    let (components, hosts, scoped_hosts, limits, max_component_depth, max_output_bytes) =
      (&*self.components, &*self.hosts, self.scoped_hosts.as_deref(), self.limits, self.max_component_depth, self.options.max_output_bytes);
    let (async_slots, slot_resolver, scoped_components) = (Some(&self.async_slots), self.slot_resolver.as_ref().filter(|r| r.has_providers()), self.scoped_components.as_deref());
    let (nonce, require_nonce) = resolve_eval_nonce(&self.options)?;
    let (resolved_plan, components_overridden, cancel, abort) = ((!over).then_some(self.resolved_plan.as_deref()).flatten(), over, self.cancel.as_ref(), self.options.abort_signal.as_ref());
    Ok(EvalCtx {
      components,
      hosts,
      scoped_hosts,
      limits,
      max_component_depth,
      max_output_bytes,
      async_slots,
      slot_resolver,
      scoped_components,
      resolved_plan,
      components_overridden,
      cancel,
      abort,
      nonce,
      require_nonce,
    })
  }
}
fn poll_cancellable<T>(cancel: Option<&Arc<AtomicBool>>, slot_cancelled: Option<&Arc<AtomicBool>>, poll_inner: impl FnOnce() -> Poll<T>) -> Result<Poll<T>, TemplateError> {
  check_not_cancelled(slot_cancelled)?;
  check_not_cancelled(cancel)?;
  let poll = poll_inner();
  check_not_cancelled(slot_cancelled)?;
  check_not_cancelled(cancel)?;
  Ok(poll)
}
enum StreamInner {
  Ready(Option<String>),
  Ssr(HtmlStream),
}
#[cfg(not(target_arch = "wasm32"))]
type StreamPermit = Option<tokio::sync::OwnedSemaphorePermit>;
#[cfg(target_arch = "wasm32")]
type StreamPermit = ();
pub struct TemplateStream {
  inner: Option<StreamInner>,
  cancel: Option<Arc<AtomicBool>>,
  slot_cancelled: Option<Arc<AtomicBool>>,
  permit: StreamPermit,
}
impl TemplateStream {
  fn from_inner(inner: Option<StreamInner>, cancel: Option<Arc<AtomicBool>>, slot_cancelled: Option<Arc<AtomicBool>>) -> Self {
    Self { inner, cancel, slot_cancelled, permit: StreamPermit::default() }
  }
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_cancelled: Option<Arc<AtomicBool>>) -> Self {
    Self::from_inner(Some(StreamInner::Ssr(inner)), cancel, slot_cancelled)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
    (self.permit = Some(permit), self).1
  }
  fn finish(&mut self, item: Option<Result<String, TemplateError>>) -> Poll<Option<Result<String, TemplateError>>> {
    ((self.inner, self.permit) = (None, StreamPermit::default()), Poll::Ready(item)).1
  }
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else { return this.finish(None) };
    match inner {
      StreamInner::Ready(slot) => match check_not_cancelled(this.cancel.as_ref()) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(()) => slot.take().map_or_else(|| this.finish(None), |s| Poll::Ready(Some(Ok(s)))),
      },
      StreamInner::Ssr(ssr) => match poll_cancellable(this.cancel.as_ref(), this.slot_cancelled.as_ref(), || Pin::new(ssr).poll_next(cx)) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(Poll::Ready(Some(Ok(chunk)))) => Poll::Ready(Some(Ok(chunk))),
        Ok(Poll::Ready(Some(Err(e)))) => this.finish(Some(Err(map_ssr_err(e)))),
        Ok(Poll::Ready(None)) => this.finish(None),
        Ok(Poll::Pending) => Poll::Pending,
      },
    }
  }
}
pub(crate) fn map_ssr_err(e: SsrError) -> TemplateError {
  if let Some(err) = e.downcast_source::<TemplateError>() {
    return err.clone();
  }
  match e {
    SsrError::Deferred(d) => TemplateError::Render(d.into_message()),
    SsrError::Timeout(m) => TemplateError::Render(if m.contains("timed out") { m } else { format!("suspense boundary timed out ({m})") }),
    o => TemplateError::Render(o.to_string()),
  }
}
pub(crate) fn render_raw_via_ssr_sync(html: String, flags: TemplateChunkFlags, opts: &RenderOptions) -> Result<String, TemplateError> {
  let node = if html.is_empty() { Html::Empty } else { typed_chunk(html, flags) };
  futures_util::FutureExt::now_or_never(render_to_string_with_options(node, opts))
    .ok_or_else(|| TemplateError::Render("synchronous SSR render unexpectedly yielded pending".into()))?
    .map_err(map_ssr_err)
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let (html, flags) = eval_to_chunk(tpl, props, &ctx.eval_ctx()?, &ctx.options)?;
  if !ctx.options.has_bootstrap() { Ok(html) } else { render_raw_via_ssr_sync(html, flags, &ctx.options) }
}
pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  if ctx.options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::new(render_stream_with_options(Html::Empty, ctx.options.clone()), ctx.cancel.clone(), None));
  }
  let (seg_buf, o) = (eval_root(tpl, props, &ctx.eval_ctx()?, true)?, &ctx.options);
  if seg_buf.segs.is_empty() && !o.has_bootstrap() && o.abort_signal.is_none() && o.on_shell_ready.is_none() && o.on_all_ready.is_none() && o.max_output_bytes.is_none_or(|m| seg_buf.buf.len() <= m) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::from_inner((!seg_buf.buf.is_empty()).then_some(StreamInner::Ready(Some(seg_buf.buf))), ctx.cancel.clone(), None));
  }
  let slot_cancelled = Arc::new(AtomicBool::new(false));
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), true, Some(&slot_cancelled));
  Ok(TemplateStream::new(render_stream_with_options(html, ctx.options.clone()), ctx.cancel.clone(), Some(slot_cancelled)))
}
pub(crate) async fn await_cancellable<T>(fut: impl Future<Output = Result<T, SsrError>>, cancel: Option<&Arc<AtomicBool>>, slot_cancelled: Option<&Arc<AtomicBool>>) -> Result<T, TemplateError> {
  let mut fut = std::pin::pin!(fut);
  std::future::poll_fn(|cx| match poll_cancellable(cancel, slot_cancelled, || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res.map_err(map_ssr_err)),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}
async fn resolve_pending_opt(src: PendingSource) -> Result<Option<String>, TemplateError> {
  match src {
    PendingSource::AsyncSlot(p) => p().await.map(Some),
    PendingSource::Resolver(r, n, p) => r.resolve_slot(&n, &p).await,
  }
}
fn resolve_pending_source<'a>(src: PendingSource, fb_str: &'a str) -> BoxFuture<'a, Result<String, TemplateError>> {
  Box::pin(async move { resolve_pending_opt(src).await.map(|o| o.unwrap_or_else(|| fb_str.to_owned())) })
}
#[cold]
async fn resolve_pending_cancellable(src: PendingSource, fb_str: &str, cancel: &Arc<AtomicBool>) -> Result<String, TemplateError> {
  let mut fut = resolve_pending_source(src, fb_str);
  std::future::poll_fn(|cx| poll_cancellable(Some(cancel), None, || fut.as_mut().poll(cx)).unwrap_or_else(|e| Poll::Ready(Err(e)))).await
}
async fn resolve_one_flat_pending(src: PendingSource, fb_str: &str, cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<String, TemplateError> {
  let slot_fut = async {
    let res = if let Some(c) = cancel { resolve_pending_cancellable(src, fb_str, c).await } else { resolve_pending_source(src, fb_str).await };
    res.map_err(SsrError::deferred_source)
  };
  match opts.await_boundary(slot_fut).await {
    Ok(html) => Ok(html),
    Err(SsrError::Aborted) => Err(notify_ssr_err(opts, SsrError::Aborted)),
    Err(err) => {
      if let Some(e @ TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) = err.downcast_source::<TemplateError>() {
        return Err(e.clone());
      }
      let ssr_err = match &err {
        SsrError::Timeout(_) => SsrError::Timeout("suspense boundary timed out".into()),
        SsrError::Deferred(_) => err.clone(),
        other => SsrError::from(other.to_string()),
      };
      opts.notify_error(&ssr_err);
      if opts.error_mode == ErrorMode::Strict {
        return Err(map_ssr_err(err));
      }
      Ok(if !fb_str.is_empty() { fb_str.to_owned() } else { opts.error_fallback.as_ref().map_or_else(|| FALLBACK.to_owned(), |f| f(&ssr_err)) })
    }
  }
}
async fn resolve_async_segments(seg_buf: SegBuf, ctx: &RenderContext) -> Result<String, TemplateError> {
  resolve_async_segments_inner(seg_buf, ctx, true).await.map(|(html, _)| html)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn resolve_async_segments_body(seg_buf: SegBuf, ctx: &RenderContext) -> Result<(String, TemplateChunkFlags), TemplateError> {
  resolve_async_segments_inner(seg_buf, ctx, false).await
}
fn assemble_flat_segs(mut seg_buf: SegBuf, total: usize) -> String {
  let mut out = if seg_buf.segs.len() == 1
    && let Seg::Ready(s, _) = std::mem::replace(&mut seg_buf.segs[0], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY))
  {
    s
  } else if seg_buf.segs.len() == 2
    && let Seg::Ready(mut first, _) = std::mem::replace(&mut seg_buf.segs[0], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY))
  {
    first.reserve(total.saturating_sub(first.len()));
    first.push_str(seg_buf.segs[1].as_str().unwrap_or(""));
    first
  } else {
    let mut s = String::with_capacity(total);
    for seg in seg_buf.segs {
      s.push_str(seg.as_str().unwrap_or(""));
    }
    s
  };
  out.push_str(&seg_buf.buf);
  out
}
async fn resolve_async_segments_inner(mut seg_buf: SegBuf, ctx: &RenderContext, emit_bootstrap: bool) -> Result<(String, TemplateChunkFlags), TemplateError> {
  let (opts, bootstrap) = (&ctx.options, emit_bootstrap && ctx.options.has_bootstrap());
  if !bootstrap && seg_buf.segs.is_empty() && opts.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_ready(ctx.cancel.as_ref(), opts)?;
    return Ok((seg_buf.buf, seg_buf.buf_flags));
  }
  let mut pending_indices = Vec::new();
  let mut total_static = seg_buf.buf.len();
  let mut can_fast = !bootstrap;
  if can_fast {
    for (i, seg) in seg_buf.segs.iter().enumerate() {
      match seg {
        Seg::Pending(fb, _) if fb.as_deref().is_none_or(|f| f.segs.is_empty()) => pending_indices.push(i),
        Seg::Pending(_, _) => {
          can_fast = false;
          break;
        }
        other => total_static = total_static.saturating_add(other.as_str().map_or(0, str::len)),
      }
    }
    if can_fast && opts.max_suspense_boundaries.is_some_and(|m| pending_indices.len() > m) {
      can_fast = false;
    }
  }
  if can_fast && !pending_indices.is_empty() {
    check_ready(ctx.cancel.as_ref(), opts)?;
    check_max_output_with_opts(total_static, opts)?;
    let total = if pending_indices.len() == 1 {
      let pi = pending_indices[0];
      let Seg::Pending(fb, src) = std::mem::replace(&mut seg_buf.segs[pi], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY)) else {
        return Ok((String::new(), TemplateChunkFlags::CLEAN));
      };
      let slot_html = resolve_one_flat_pending(src, fb.as_deref().map_or("", |f| f.buf.as_str()), ctx.cancel.as_ref(), opts).await?;
      let total = total_static.saturating_add(slot_html.len());
      check_max_output_with_opts(total, opts)?;
      seg_buf.segs[pi] = Seg::Ready(slot_html, TemplateChunkFlags::EMPTY);
      total
    } else {
      let futs: Vec<_> = pending_indices
        .iter()
        .map(|&pi| {
          let Seg::Pending(fb, src) = std::mem::replace(&mut seg_buf.segs[pi], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY)) else {
            return Box::pin(async { Ok(String::new()) }) as BoxFuture<'_, Result<String, TemplateError>>;
          };
          let cancel = ctx.cancel.as_ref();
          Box::pin(async move { resolve_one_flat_pending(src, fb.as_deref().map_or("", |f| f.buf.as_str()), cancel, opts).await })
        })
        .collect();
      let resolved = futures_util::future::try_join_all(futs).await?;
      let total = resolved.iter().fold(total_static, |acc, s| acc.saturating_add(s.len()));
      check_max_output_with_opts(total, opts)?;
      for (pi, html) in pending_indices.into_iter().zip(resolved) {
        seg_buf.segs[pi] = Seg::Ready(html, TemplateChunkFlags::EMPTY);
      }
      total
    };
    return Ok((assemble_flat_segs(seg_buf, total), TemplateChunkFlags::EMPTY));
  }
  let slot_cancelled = Arc::new(AtomicBool::new(false));
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), false, Some(&slot_cancelled));
  let rendered = if emit_bootstrap || !opts.has_bootstrap() {
    await_cancellable(render_to_string_with_options(html, opts), ctx.cancel.as_ref(), Some(&slot_cancelled)).await?
  } else {
    let mut body_opts = opts.clone();
    (body_opts.bootstrap_scripts, body_opts.bootstrap_modules, body_opts.bootstrap_script_content) = (Vec::new(), Vec::new(), None);
    await_cancellable(render_to_string_with_options(html, &body_opts), ctx.cancel.as_ref(), Some(&slot_cancelled)).await?
  };
  Ok((rendered, TemplateChunkFlags::EMPTY))
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn finish_html_with_head(html: String, flags: TemplateChunkFlags, nodes: Vec<Html>, opts: &RenderOptions, cancel: Option<&Arc<AtomicBool>>) -> Result<String, TemplateError> {
  check_not_cancelled(cancel)?;
  if nodes.is_empty() && !opts.has_bootstrap() {
    return Ok(html);
  }
  let body = if html.is_empty() { Html::Empty } else { typed_chunk(html, flags) };
  let node = if nodes.is_empty() { body } else { fragment([Html::Head(nodes), body]) };
  await_cancellable(render_to_string_with_options(node, opts), cancel, None).await
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  check_ready(ctx.cancel.as_ref(), &ctx.options)?;
  resolve_async_segments(eval_root(tpl, props, &ctx.eval_ctx()?, true)?, ctx).await
}
pub(crate) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_cancelled: Option<&Arc<AtomicBool>>,
) -> Result<Html, TemplateError> {
  Ok(seg_buf_to_ssr_html(eval_root(tpl, props, &ctx.eval_ctx()?, true)?, ctx.cancel.as_ref(), include_loading, slot_cancelled))
}
fn pending_to_ssr_html(fb: Option<Arc<SegBuf>>, src: PendingSource, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_cancelled: Option<&Arc<AtomicBool>>) -> Html {
  let (non_empty_fb, mut loading_s) = (fb.filter(|f| !f.is_empty()), String::new());
  let loading_flags = if include_loading { non_empty_fb.as_ref().map_or(TemplateChunkFlags::CLEAN, |f| f.push_loading_text(&mut loading_s)) } else { TemplateChunkFlags::CLEAN };
  let loading = if loading_s.is_empty() { Html::Empty } else { typed_chunk(loading_s, loading_flags) };
  let fb_html = || non_empty_fb.as_ref().map(|f| seg_buf_to_ssr_html((**f).clone(), cancel, include_loading, slot_cancelled));
  let (err_fb, none_fb, cancel_cl, slot_cancelled_cl) = (fb_html(), matches!(src, PendingSource::Resolver(..)).then(fb_html).flatten(), cancel.cloned(), slot_cancelled.cloned());
  try_suspense_with_fallback(
    loading,
    err_fb,
    Box::pin(async move {
      let record_err = |err: TemplateError| {
        if matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })
          && let Some(sc) = slot_cancelled_cl.as_ref()
        {
          sc.store(true, Ordering::Release);
        }
        SsrError::deferred_source(err)
      };
      check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
      let resolved = resolve_pending_opt(src).await.map(|opt| opt.map_or_else(|| none_fb.unwrap_or(Html::Empty), raw));
      check_not_cancelled(cancel_cl.as_ref()).map_err(record_err)?;
      resolved.map_err(record_err)
    }),
  )
}
fn seg_buf_to_ssr_html(seg_buf: SegBuf, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_cancelled: Option<&Arc<AtomicBool>>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { typed_chunk(seg_buf.buf, seg_buf.buf_flags) };
  }
  let (mut nodes, mut pending_raw) = (Vec::with_capacity(seg_buf.segs.len() + 1), None::<(String, TemplateChunkFlags)>);
  seg_buf.segs.into_iter().chain((!seg_buf.buf.is_empty()).then_some(Seg::Ready(seg_buf.buf, seg_buf.buf_flags))).for_each(|seg| match seg {
    Seg::Ready(s, flags) if !s.is_empty() => match &mut pending_raw {
      Some((buf, cur)) => {
        *cur = cur.intersect(flags);
        buf.push_str(&s);
      }
      None => pending_raw = Some((s, flags)),
    },
    Seg::Pending(fb, src) => {
      if let Some((s, flags)) = pending_raw.take() {
        nodes.push(typed_chunk(s, flags));
      }
      nodes.push(pending_to_ssr_html(fb, src, cancel, include_loading, slot_cancelled));
    }
    Seg::Ready(_, _) => {}
  });
  if let Some((s, flags)) = pending_raw {
    nodes.push(typed_chunk(s, flags));
  }
  if nodes.len() <= 1 { nodes.pop().unwrap_or(Html::Empty) } else { fragment(nodes) }
}
pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  check_ready(c.cancel.as_ref(), &c.options)?;
  let slot_cancelled = Arc::new(AtomicBool::new(false));
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_cancelled))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), Some(&slot_cancelled)).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), Some(slot_cancelled)))
}
