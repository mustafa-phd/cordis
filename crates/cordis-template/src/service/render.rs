mod eval;

pub use self::eval::VmBudget;
use self::eval::{EvalCtx, PendingSource, Seg, SegBuf, check_max_output_with_opts, check_not_cancelled, check_ready, eval_root, eval_to_chunk, map_eval_err, notify_ssr_err, resolve_eval_nonce};
use super::AsyncSlotProducer;
use crate::{
  cache::{ResolvedEntry, ResolvedPlan, ScopedComponents},
  error::{TemplateError, VmErrorKind},
  ir::{CompiledTemplate, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, HostRegistry, VmLimits},
};
use cordis_ssr::{
  __internal::CleanHtmlValidator, AbortSignal, ErrorMode, Html, HtmlStream, NoncePolicy, PageInfo, RenderHead, RenderOptions, SsrError, TemplateChunkFlags, TemplateValue, fragment, h, raw,
  render_stream_with_options, render_to_string_with_options, try_suspense_with_fallback, verified_chunk,
};
use futures_util::{
  StreamExt,
  future::BoxFuture,
  stream::{FuturesUnordered, Stream},
};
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
  pub(super) fn from_resolved(
    components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, scoped_hosts: Option<Arc<HostRegistry>>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>,
    resolved_plan: Option<Arc<ResolvedPlan>>,
  ) -> Self {
    let (base_components, max_component_depth, async_slots, slot_resolver, cancel) =
      ((scoped_components.is_some() || resolved_plan.is_some()).then(|| Arc::clone(&components)), DEFAULT_MAX_COMPONENT_DEPTH, HashMap::new(), None, None);
    Self { components, hosts, limits, options, max_component_depth, async_slots, slot_resolver, scoped_components, scoped_hosts, resolved_plan, base_components, cancel }
  }
  #[inline(always)]
  fn eval_ctx(&self) -> Result<EvalCtx<'_>, TemplateError> {
    let over = self.base_components.as_ref().is_some_and(|b| !Arc::ptr_eq(b, &self.components));
    let (components, hosts, scoped_hosts, limits, max_component_depth, max_output_bytes) =
      (&*self.components, (!self.hosts.is_empty()).then_some(&*self.hosts), self.scoped_hosts.as_deref(), self.limits, self.max_component_depth, self.options.max_output_bytes);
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
  Error(Option<Box<(SsrError, RenderOptions)>>),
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
  pub(super) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_cancelled: Option<Arc<AtomicBool>>) -> Self {
    Self::from_inner(Some(StreamInner::Ssr(inner)), cancel, slot_cancelled)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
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
      StreamInner::Error(slot) => match check_not_cancelled(this.cancel.as_ref()) {
        Err(err) => this.finish(Some(Err(err))),
        Ok(()) => {
          let item = slot.take().map(|b| Err(notify_ssr_err(&b.1, &b.0)));
          this.finish(item)
        }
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
#[cfg(not(target_arch = "wasm32"))]
pub(super) struct EvalSegments(SegBuf);
#[inline]
pub(super) fn eval_entry_to_chunk(
  entry: &ResolvedEntry, (hosts, scoped_hosts): (Option<&HostRegistry>, Option<&HostRegistry>), props: &HashMap<String, TemplateValue>, limits: VmLimits, cancel: Option<&Arc<AtomicBool>>,
  opts: &RenderOptions, nonce: Option<&str>,
) -> Result<(String, TemplateChunkFlags), TemplateError> {
  let resolved_plan = entry.resolved_plan().map(Arc::as_ref);
  if cancel.is_none()
    && opts.abort_signal.is_none()
    && let Some(flat) = resolved_plan.and_then(ResolvedPlan::flat)
  {
    match flat.try_render(props, limits.max_fuel, limits.max_depth, DEFAULT_MAX_COMPONENT_DEPTH, limits.max_allocations, opts.max_output_bytes) {
      Ok(Some((buf, flags))) => {
        check_max_output_with_opts(buf.len(), opts)?;
        return Ok((buf, flags));
      }
      Ok(None) => {}
      Err(max) => {
        check_max_output_with_opts(max.saturating_add(1), opts)?;
      }
    }
  }
  let ctx = EvalCtx {
    components: &entry.graph.components,
    hosts,
    scoped_hosts,
    limits,
    max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
    max_output_bytes: opts.max_output_bytes,
    async_slots: None,
    slot_resolver: None,
    scoped_components: Some(&entry.graph.scoped),
    resolved_plan,
    components_overridden: false,
    cancel,
    abort: opts.abort_signal.as_ref(),
    nonce,
    require_nonce: false,
  };
  eval_to_chunk(&entry.tpl, props, &ctx, opts)
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn eval_ctx_segments(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, rc: &RenderContext, allow_async: bool) -> Result<EvalSegments, TemplateError> {
  eval_root(tpl, props, &rc.eval_ctx()?, allow_async).map(EvalSegments).map_err(|e| map_eval_err(e, &rc.options))
}
pub(super) fn check_render_ready(cancel: Option<&Arc<AtomicBool>>, opts: Option<&RenderOptions>) -> Result<(), TemplateError> {
  match opts {
    Some(o) => check_ready(cancel, o),
    None => check_not_cancelled(cancel),
  }
}
pub(super) use self::eval::notify_ssr_err as notify_render_err;
pub(super) fn map_ssr_err(e: SsrError) -> TemplateError {
  if let Some(err) = e.downcast_source::<TemplateError>() {
    return err.clone();
  }
  match e {
    SsrError::Deferred(d) => TemplateError::Render(d.into_message()),
    SsrError::Timeout(m) => TemplateError::Render(if m.contains("timed out") { m } else { format!("suspense boundary timed out ({m})") }),
    o => TemplateError::Render(o.to_string()),
  }
}
#[inline]
fn chunk_to_html(html: String, flags: TemplateChunkFlags) -> Html {
  if html.is_empty() {
    Html::Empty
  } else if flags.is_clean() {
    verified_chunk(html)
  } else {
    raw(html)
  }
}
pub(super) fn render_raw_via_ssr_sync(html: String, flags: TemplateChunkFlags, opts: &RenderOptions) -> Result<String, TemplateError> {
  let node = chunk_to_html(html, flags);
  futures_util::FutureExt::now_or_never(render_to_string_with_options(node, opts))
    .ok_or_else(|| TemplateError::Render("synchronous SSR render unexpectedly yielded pending".into()))?
    .map_err(map_ssr_err)
}
#[inline(always)]
pub(super) fn can_bypass_ssr(opts: &RenderOptions, emit_bootstrap: bool) -> bool {
  !(emit_bootstrap && opts.has_bootstrap()) && opts.abort_signal.is_none() && opts.on_shell_ready.is_none() && opts.on_all_ready.is_none() && opts.identifier_prefix.is_none()
}
#[inline(always)]
fn can_bypass_ssr_for_chunk(opts: &RenderOptions, emit_bootstrap: bool, flags: TemplateChunkFlags) -> bool {
  can_bypass_ssr(opts, emit_bootstrap) && (flags.is_clean() || (opts.nonce_policy == NoncePolicy::Disabled && opts.nonce.is_none()))
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let (html, flags) = eval_to_chunk(tpl, props, &ctx.eval_ctx()?, &ctx.options)?;
  if can_bypass_ssr_for_chunk(&ctx.options, true, flags) { Ok(html) } else { render_raw_via_ssr_sync(html, flags, &ctx.options) }
}
pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  if ctx.options.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::new(render_stream_with_options(Html::Empty, ctx.options.clone()), ctx.cancel.clone(), None));
  }
  let o = &ctx.options;
  let seg_buf = match eval_root(tpl, props, &ctx.eval_ctx()?, true) {
    Ok(sb) => sb,
    Err(TemplateError::Vm { kind: VmErrorKind::OutputLimitExceeded { limit }, .. }) => {
      let err = SsrError::Limit(format!("output exceeded max output bytes ({limit})"));
      o.notify_shell_error(&err);
      return Ok(TemplateStream::from_inner(Some(StreamInner::Error(Some(Box::new((err, o.clone()))))), ctx.cancel.clone(), None));
    }
    Err(e) => return Err(map_eval_err(e, o)),
  };
  if seg_buf.segs.is_empty() && can_bypass_ssr_for_chunk(o, true, seg_buf.buf_flags) && o.max_output_bytes.is_none_or(|m| seg_buf.buf.len() <= m) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(TemplateStream::from_inner((!seg_buf.buf.is_empty()).then_some(StreamInner::Ready(Some(seg_buf.buf))), ctx.cancel.clone(), None));
  }
  let slot_cancelled = Arc::new(AtomicBool::new(false));
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), true, Some(&slot_cancelled));
  Ok(TemplateStream::new(render_stream_with_options(html, ctx.options.clone()), ctx.cancel.clone(), Some(slot_cancelled)))
}
pub(super) async fn await_cancellable<T>(fut: impl Future<Output = Result<T, SsrError>>, cancel: Option<&Arc<AtomicBool>>, slot_cancelled: Option<&Arc<AtomicBool>>) -> Result<T, TemplateError> {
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
async fn resolve_pending_source(src: PendingSource, fb_str: &str) -> Result<String, TemplateError> {
  resolve_pending_opt(src).await.map(|o| o.unwrap_or_else(|| fb_str.to_owned()))
}
#[cold]
async fn resolve_pending_cancellable(src: PendingSource, fb_str: &str, cancel: &Arc<AtomicBool>) -> Result<String, TemplateError> {
  let mut fut = std::pin::pin!(resolve_pending_source(src, fb_str));
  std::future::poll_fn(|cx| poll_cancellable(Some(cancel), None, || fut.as_mut().poll(cx)).unwrap_or_else(|e| Poll::Ready(Err(e)))).await
}
async fn resolve_one_flat_pending(src: PendingSource, fb_str: &str, cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<String, TemplateError> {
  let slot_fut = async {
    let res = if let Some(c) = cancel { resolve_pending_cancellable(src, fb_str, c).await } else { resolve_pending_source(src, fb_str).await };
    res.map_err(SsrError::deferred_source)
  };
  match opts.await_boundary(slot_fut).await {
    Ok(html) => Ok(html),
    Err(SsrError::Aborted) => Err(notify_ssr_err(opts, &SsrError::Aborted)),
    Err(err) => {
      if let Some(e @ TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) = err.downcast_source::<TemplateError>() {
        return Err(e.clone());
      }
      let ssr_err = match &err {
        SsrError::Timeout(_) | SsrError::Deferred(_) => err.clone(),
        other => SsrError::from(other.to_string()),
      };
      let digest = opts.notify_error_with_digest(&ssr_err);
      if opts.error_mode == ErrorMode::Strict {
        return Err(map_ssr_err(err));
      }
      Ok(if !fb_str.is_empty() { fb_str.to_owned() } else { opts.fallback_html_for_error(&ssr_err, digest.as_deref()).into_owned() })
    }
  }
}
async fn resolve_async_segments(seg_buf: SegBuf, ctx: &RenderContext) -> Result<String, TemplateError> {
  resolve_async_segments_inner(seg_buf, ctx, true).await.map(|(html, _, _)| html)
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) async fn resolve_async_segments_body(seg_buf: EvalSegments, ctx: &RenderContext) -> Result<(String, TemplateChunkFlags, bool), TemplateError> {
  resolve_async_segments_inner(seg_buf.0, ctx, false).await
}
#[inline]
fn write_flat_pending(segs: &mut [Seg], pi: usize, html: String, total: &mut usize, opts: &RenderOptions) -> Result<(), TemplateError> {
  *total = total.saturating_add(html.len());
  check_max_output_with_opts(*total, opts)?;
  segs[pi] = Seg::Ready(html, TemplateChunkFlags::EMPTY);
  Ok(())
}
fn assemble_flat_segs(seg_buf: SegBuf, total: usize) -> String {
  let mut out = String::with_capacity(total);
  for seg in seg_buf.segs {
    out.push_str(seg.as_str().unwrap_or(""));
  }
  out.push_str(&seg_buf.buf);
  out
}
async fn resolve_async_segments_inner(mut seg_buf: SegBuf, ctx: &RenderContext, emit_bootstrap: bool) -> Result<(String, TemplateChunkFlags, bool), TemplateError> {
  let opts = &ctx.options;
  if seg_buf.segs.is_empty() && (!emit_bootstrap || can_bypass_ssr_for_chunk(opts, true, seg_buf.buf_flags)) && opts.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_ready(ctx.cancel.as_ref(), opts)?;
    return Ok((seg_buf.buf, seg_buf.buf_flags, false));
  }
  let mut pending_indices = Vec::new();
  let mut total_static = seg_buf.buf.len();
  let mut can_fast = !emit_bootstrap || (!opts.has_bootstrap() && opts.on_shell_ready.is_none() && opts.on_all_ready.is_none());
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
    let mut total = total_static;
    if pending_indices.len() == 1 {
      let pi = pending_indices[0];
      let Seg::Pending(fb, src) = std::mem::replace(&mut seg_buf.segs[pi], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY)) else {
        return Ok((String::new(), CleanHtmlValidator::default().finish(), false));
      };
      let slot_html = resolve_one_flat_pending(src, fb.as_deref().map_or("", |f| f.buf.as_str()), ctx.cancel.as_ref(), opts).await?;
      write_flat_pending(&mut seg_buf.segs, pi, slot_html, &mut total, opts)?;
    } else {
      let mut futs = FuturesUnordered::new();
      for pi in pending_indices {
        let Seg::Pending(fb, src) = std::mem::replace(&mut seg_buf.segs[pi], Seg::Ready(String::new(), TemplateChunkFlags::EMPTY)) else {
          continue;
        };
        let cancel = ctx.cancel.as_ref();
        futs.push(async move {
          let html = resolve_one_flat_pending(src, fb.as_deref().map_or("", |f| f.buf.as_str()), cancel, opts).await?;
          Ok::<(usize, String), TemplateError>((pi, html))
        });
      }
      while let Some(res) = futs.next().await {
        let (pi, html) = res?;
        write_flat_pending(&mut seg_buf.segs, pi, html, &mut total, opts)?;
      }
    }
    let assembled = assemble_flat_segs(seg_buf, total);
    if !emit_bootstrap || can_bypass_ssr_for_chunk(opts, true, TemplateChunkFlags::EMPTY) {
      check_ready(ctx.cancel.as_ref(), opts)?;
      return Ok((assembled, TemplateChunkFlags::EMPTY, false));
    }
    let html = if assembled.is_empty() { Html::Empty } else { raw(assembled) };
    let rendered = await_cancellable(render_to_string_with_options(html, opts), ctx.cancel.as_ref(), None).await?;
    return Ok((rendered, TemplateChunkFlags::EMPTY, true));
  }
  let slot_cancelled = Arc::new(AtomicBool::new(false));
  let html = seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), false, Some(&slot_cancelled));
  let stripped_opts = (!emit_bootstrap && (opts.has_bootstrap() || opts.on_shell_ready.is_some() || opts.on_all_ready.is_some())).then(|| {
    let mut body_opts = opts.clone();
    body_opts.clear_bootstrap();
    (body_opts.on_shell_ready, body_opts.on_all_ready) = (None, None);
    body_opts
  });
  let rendered = await_cancellable(render_to_string_with_options(html, stripped_opts.as_ref().unwrap_or(opts)), ctx.cancel.as_ref(), Some(&slot_cancelled)).await?;
  Ok((rendered, TemplateChunkFlags::EMPTY, true))
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) async fn finish_html_with_head(
  html: String, flags: TemplateChunkFlags, ssr_done: bool, nodes: Vec<Html>, opts: &RenderOptions, cancel: Option<&Arc<AtomicBool>>,
) -> Result<String, TemplateError> {
  check_not_cancelled(cancel)?;
  if nodes.is_empty() {
    if ssr_done && !opts.has_bootstrap() && opts.on_shell_ready.is_none() && opts.on_all_ready.is_none() {
      check_ready(cancel, opts)?;
      return Ok(html);
    }
    if can_bypass_ssr_for_chunk(opts, true, flags) {
      let _ = resolve_eval_nonce(opts)?;
      check_max_output_with_opts(html.len(), opts)?;
      return Ok(html);
    }
  }
  let body = chunk_to_html(html, flags);
  let node = if nodes.is_empty() { body } else { fragment([Html::Head(nodes), body]) };
  await_cancellable(render_to_string_with_options(node, opts), cancel, None).await
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  check_ready(ctx.cancel.as_ref(), &ctx.options)?;
  let seg_buf = eval_root(tpl, props, &ctx.eval_ctx()?, true).map_err(|e| map_eval_err(e, &ctx.options))?;
  resolve_async_segments(seg_buf, ctx).await
}
pub(super) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_cancelled: Option<&Arc<AtomicBool>>,
) -> Result<Html, TemplateError> {
  let seg_buf = eval_root(tpl, props, &ctx.eval_ctx()?, true).map_err(|e| map_eval_err(e, &ctx.options))?;
  Ok(seg_buf_to_ssr_html(seg_buf, ctx.cancel.as_ref(), include_loading, slot_cancelled))
}
fn pending_to_ssr_html(fb: Option<Arc<SegBuf>>, src: PendingSource, cancel: Option<&Arc<AtomicBool>>, include_loading: bool, slot_cancelled: Option<&Arc<AtomicBool>>) -> Html {
  let (non_empty_fb, mut loading_s) = (fb.filter(|f| !f.is_empty()), String::new());
  let loading_flags =
    if include_loading { non_empty_fb.as_ref().map_or_else(|| CleanHtmlValidator::default().finish(), |f| f.push_loading_text(&mut loading_s)) } else { CleanHtmlValidator::default().finish() };
  let loading = chunk_to_html(loading_s, loading_flags);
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
    return chunk_to_html(seg_buf.buf, seg_buf.buf_flags);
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
        nodes.push(chunk_to_html(s, flags));
      }
      nodes.push(pending_to_ssr_html(fb, src, cancel, include_loading, slot_cancelled));
    }
    Seg::Ready(_, _) => {}
  });
  if let Some((s, flags)) = pending_raw {
    nodes.push(chunk_to_html(s, flags));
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
