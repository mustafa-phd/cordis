//! Buffered and in-order `FuturesOrdered` streaming renderer for compiled flat IR templates.
//!
//! Automatically applies context-aware escaping via `cordis-ssr` (`escape_text`,
//! `escape_attr`, `escape_style`, `escape_template`, `escape_script_json`), resolves
//! props and `<slot>` outlets in O(1) time via dense integer indices, and integrates
//! with [`cordis_ssr::RenderOptions`], [`cordis_ssr::HtmlStream`], and
//! [`cordis_ssr::render_stream_with_options`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_core::integrity::Blake3Hash;
use cordis_ssr::{
    ClientDirective, ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, RenderOptions,
    SsrError, encode_island_props, escape_attr, escape_script_json, escape_style, escape_template,
    escape_text, fragment, h, raw, render_stream_with_options,
    render_to_string_with_options as ssr_render_to_string_with_options, sanitize_url_attr,
    try_suspense, write_island_open_with_encoded_props,
};
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesOrdered, Stream, StreamExt};

use crate::error::{TemplateError, VmErrorKind};
use crate::ir::{CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, IrOp, PropArg};
use crate::value::TemplateValue;
use crate::vm::{
    HostRegistry, VmBudget, VmLimits, VmStack, eval_expression_with_stack_and_budget,
    execute_chunk_with_budget,
};

/// Default maximum nested component rendering depth to prevent infinite recursion.
pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;

/// Async slot producer callback returning rendered HTML for a named or default slot.
pub type AsyncSlotProducer =
    Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

/// Runtime rendering context shared across buffered and streaming template renders.
#[derive(Clone)]
pub struct RenderContext {
    /// O(1) registry of compiled child components.
    pub components: Arc<ComponentLibrary>,
    /// Allowlisted host function registry for frontmatter and template expressions.
    pub hosts: Arc<HostRegistry>,
    /// Deterministic VM resource limits.
    pub limits: VmLimits,
    /// `cordis-ssr` streaming and error-handling options.
    pub options: RenderOptions,
    /// Maximum nested component invocation depth.
    pub max_component_depth: usize,
    /// Optional O(1) map of async slot producers keyed by slot name (`""` for default slot).
    pub async_slots: HashMap<String, AsyncSlotProducer>,
}

impl Default for RenderContext {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderContext {
    /// Creates a [`RenderContext`] with empty component/host registries and default options.
    pub fn new() -> Self {
        Self {
            components: Arc::new(ComponentLibrary::new()),
            hosts: Arc::new(HostRegistry::new()),
            limits: VmLimits::default(),
            options: RenderOptions::default(),
            max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
            async_slots: HashMap::new(),
        }
    }

    /// Sets the [`ComponentLibrary`].
    pub fn with_components(mut self, components: Arc<ComponentLibrary>) -> Self {
        self.components = components;
        self
    }

    /// Sets the [`HostRegistry`].
    pub fn with_hosts(mut self, hosts: Arc<HostRegistry>) -> Self {
        self.hosts = hosts;
        self
    }

    /// Sets deterministic [`VmLimits`].
    pub fn with_limits(mut self, limits: VmLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets [`cordis_ssr::RenderOptions`].
    pub fn with_options(mut self, options: RenderOptions) -> Self {
        self.options = options;
        self
    }

    /// Registers an async slot producer under `slot_name` (`""` for default slot).
    pub fn with_async_slot<F, Fut>(mut self, slot_name: impl Into<String>, producer: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
    {
        self.async_slots
            .insert(slot_name.into(), Arc::new(move || Box::pin(producer())));
        self
    }
}

/// Ordered output segment produced while evaluating flat template IR.
enum OutputSegment {
    Ready(String),
    Pending {
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    },
}

/// Output sink for IR evaluation: writes directly into a pre-sized `String` for synchronous
/// renders, or collects ready/pending segments for streaming renders.
enum RenderSink<'a> {
    Direct(&'a mut String),
    Segments(&'a mut Vec<OutputSegment>),
}

impl RenderSink<'_> {
    #[inline]
    fn push_str(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        match self {
            Self::Direct(out) => out.push_str(text),
            Self::Segments(segments) => push_ready(segments, text),
        }
    }

    fn push_pending(
        &mut self,
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    ) -> Result<(), TemplateError> {
        match self {
            Self::Direct(_) => Err(TemplateError::Render(
                "template contains async slots; use render_to_string_async or render_stream"
                    .to_owned(),
            )),
            Self::Segments(segments) => {
                segments.push(OutputSegment::Pending { fallback, fut });
                Ok(())
            }
        }
    }
}

/// Evaluates a [`CompiledTemplate`] into a pre-sized buffered `String` synchronously.
///
/// Use [`render_to_string_async`] or [`render_stream`] when [`RenderContext::async_slots`]
/// contains asynchronous slot producers.
pub fn render_to_string(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    let mut out = String::with_capacity(template.estimated_size);
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut stack = VmStack::with_capacity(16);
    let mut sink = RenderSink::Direct(&mut out);
    eval_template_into(
        template,
        props,
        &HashMap::new(),
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
        &mut stack,
        &mut sink,
    )?;
    Ok(out)
}

/// Evaluates a [`CompiledTemplate`] (including any async slots) into a single buffered `String`.
pub async fn render_to_string_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    let mut stream = render_stream(template, props, ctx)?;
    let mut out = String::with_capacity(template.estimated_size);
    while let Some(chunk) = stream.next().await {
        out.push_str(&chunk?);
    }
    Ok(out)
}

/// In-order HTML stream backed by [`FuturesOrdered`], compatible with [`cordis_ssr::RenderOptions`].
pub struct TemplateStream {
    queue: VecDeque<StreamEntry>,
    error_mode: ErrorMode,
    failed: bool,
}

enum StreamEntry {
    Ready(String),
    Batch(FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>>),
}

impl Stream for TemplateStream {
    type Item = Result<String, TemplateError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.failed {
            return Poll::Ready(None);
        }
        loop {
            let Some(front) = self.queue.front_mut() else {
                return Poll::Ready(None);
            };
            match front {
                StreamEntry::Ready(_) => {
                    if let Some(StreamEntry::Ready(chunk)) = self.queue.pop_front() {
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                }
                StreamEntry::Batch(ordered) => match ordered.poll_next_unpin(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        self.queue.pop_front();
                    }
                    Poll::Ready(Some(Ok(chunk))) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                    Poll::Ready(Some(Err(err))) => match self.error_mode {
                        ErrorMode::Fallback => {
                            return Poll::Ready(Some(Ok(FALLBACK.to_owned())));
                        }
                        ErrorMode::Strict => {
                            self.failed = true;
                            return Poll::Ready(Some(Err(err)));
                        }
                    },
                },
            }
        }
    }
}

/// Compiles runtime segments of a [`CompiledTemplate`] into an in-order [`TemplateStream`]
/// backed by [`FuturesOrdered`].
pub fn render_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<TemplateStream, TemplateError> {
    let mut segments = Vec::new();
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut stack = VmStack::with_capacity(16);
    let mut sink = RenderSink::Segments(&mut segments);
    eval_template_into(
        template,
        props,
        &HashMap::new(),
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
        &mut stack,
        &mut sink,
    )?;

    let mut queue = VecDeque::new();
    let mut current_ready = String::new();
    let mut current_batch: Option<
        FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>>,
    > = None;

    for seg in segments {
        match seg {
            OutputSegment::Ready(s) => {
                if let Some(batch) = current_batch.take() {
                    queue.push_back(StreamEntry::Batch(batch));
                }
                current_ready.push_str(&s);
            }
            OutputSegment::Pending { fut, .. } => {
                if !current_ready.is_empty() {
                    queue.push_back(StreamEntry::Ready(std::mem::take(&mut current_ready)));
                }
                current_batch
                    .get_or_insert_with(FuturesOrdered::new)
                    .push_back(fut);
            }
        }
    }
    if let Some(batch) = current_batch {
        queue.push_back(StreamEntry::Batch(batch));
    }
    if !current_ready.is_empty() {
        queue.push_back(StreamEntry::Ready(current_ready));
    }

    Ok(TemplateStream {
        queue,
        error_mode: ctx.options.error_mode,
        failed: false,
    })
}

/// Converts a [`CompiledTemplate`] into a streaming-capable [`cordis_ssr::Html`] tree,
/// mapping ready chunks to [`cordis_ssr::raw`] and async slots to [`cordis_ssr::try_suspense`]
/// boundaries so ready HTML flushes immediately via [`cordis_ssr::render_stream_with_options`].
pub fn render_to_ssr_html(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<Html, TemplateError> {
    let mut segments = Vec::new();
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut stack = VmStack::with_capacity(16);
    let mut sink = RenderSink::Segments(&mut segments);
    eval_template_into(
        template,
        props,
        &HashMap::new(),
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
        &mut stack,
        &mut sink,
    )?;

    if segments.is_empty() {
        return Ok(raw(String::new()));
    }
    if segments.len() == 1
        && matches!(segments[0], OutputSegment::Ready(_))
        && let Some(OutputSegment::Ready(s)) = segments.pop()
    {
        return Ok(raw(s));
    }

    let mut nodes = Vec::with_capacity(segments.len());
    for seg in segments {
        match seg {
            OutputSegment::Ready(s) => {
                if !s.is_empty() {
                    nodes.push(raw(s));
                }
            }
            OutputSegment::Pending { fallback, fut } => {
                let fallback_html = match fallback {
                    Some(fb) if !fb.is_empty() => raw(fb),
                    _ => Html::Empty,
                };
                nodes.push(try_suspense(fallback_html, async move {
                    fut.await
                        .map(raw)
                        .map_err(|e| SsrError::Deferred(e.to_string()))
                }));
            }
        }
    }
    Ok(fragment(nodes))
}

/// Converts a [`CompiledTemplate`] into a [`cordis_ssr::Html`] fragment that also
/// carries deduplicated `<head>` contributions from [`RenderHead`] hooks for `page`.
///
/// When composed inside a [`cordis_ssr::document`], `cordis-ssr` automatically hoists
/// the collected `Html::Head` nodes into the document `<head>` while preserving
/// out-of-order `Suspense` streaming for any async slots.
pub fn render_to_ssr_html_with_head(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    let head_nodes = head.collect(page);
    if head_nodes.is_empty() {
        Ok(body)
    } else {
        Ok(fragment([Html::Head(head_nodes), body]))
    }
}

/// Converts a [`CompiledTemplate`] into a complete HTML5 [`cordis_ssr::Html`] document
/// with standard UTF-8/viewport metadata, escaped `<title>`, deduplicated [`RenderHead`]
/// hook contributions for `page`, and out-of-order `Suspense` streaming for async slots.
pub fn render_to_ssr_document(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body_content = render_to_ssr_html(template, props, ctx)?;
    Ok(head.document(lang, page, h("body").child(body_content)))
}

/// Renders a [`CompiledTemplate`] as a full HTML5 [`HtmlStream`] through [`RenderHead`]
/// hooks and [`cordis_ssr::render_stream_with_options`], preserving out-of-order
/// `Suspense` fallbacks and swaps.
pub fn render_via_ssr_document_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
    let doc = render_to_ssr_document(template, props, ctx, lang, page, head)?;
    Ok(render_stream_with_options(doc, ctx.options.clone()))
}

/// Renders a template through [`cordis_ssr::render_stream_with_options`] returning a native [`HtmlStream`].
pub fn render_via_ssr_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<HtmlStream, TemplateError> {
    let html = render_to_ssr_html(template, props, ctx)?;
    Ok(render_stream_with_options(html, ctx.options.clone()))
}

/// Renders a template through [`cordis_ssr::render_to_string_with_options`].
pub async fn render_via_ssr_string(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    let html = render_to_ssr_html(template, props, ctx)?;
    ssr_render_to_string_with_options(html, &ctx.options)
        .await
        .map_err(|e| TemplateError::Render(e.to_string()))
}

// ---------------------------------------------------------------------------
// Internal IR Evaluator
// ---------------------------------------------------------------------------

fn push_ready(segments: &mut Vec<OutputSegment>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(OutputSegment::Ready(prev)) = segments.last_mut() {
        prev.push_str(text);
    } else {
        segments.push(OutputSegment::Ready(text.to_owned()));
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_template_into(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    caller_slots: &HashMap<String, Vec<OutputSegment>>,
    emitted_styles: &mut HashSet<Blake3Hash>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
    depth: usize,
    stack: &mut VmStack,
    sink: &mut RenderSink<'_>,
) -> Result<(), TemplateError> {
    if depth > ctx.max_component_depth {
        return Err(TemplateError::Render(format!(
            "maximum component nesting depth ({}) exceeded",
            ctx.max_component_depth
        )));
    }

    // Build dense O(1) initial local slots: slot 0 = props map, slots 1..=N = declared props
    let dense_props = template.prop_schema.bind_map(props);
    let mut initial_locals =
        Vec::with_capacity(usize::from(template.local_count).max(1 + dense_props.len()));
    initial_locals.push(TemplateValue::Map(props.clone()));
    initial_locals.extend(dense_props);

    let mut locals = if let Some(fm) = &template.frontmatter {
        let frame = execute_chunk_with_budget(fm, initial_locals, &ctx.hosts, budget)?;
        frame.locals
    } else {
        initial_locals
    };
    let needed_locals = usize::from(template.local_count);
    if locals.len() < needed_locals {
        locals.resize(needed_locals, TemplateValue::Null);
    }

    // Map caller slots into a dense O(1) integer-indexed table aligned with template.slot_schema
    let mut dense_slots: Vec<Option<Vec<OutputSegment>>> = (0..template.slot_schema.names.len())
        .map(|_| None)
        .collect();

    // Note: we clone Ready segments when binding; caller_slots is owned per call site in ComponentCall,
    // while top-level calls pass an empty map.
    for (name, segs) in caller_slots {
        if let Some(idx) = template.slot_schema.index_of(name) {
            let cloned: Vec<OutputSegment> = segs
                .iter()
                .filter_map(|seg| match seg {
                    OutputSegment::Ready(s) => Some(OutputSegment::Ready(s.clone())),
                    OutputSegment::Pending { .. } => None,
                })
                .collect();
            if !cloned.is_empty() {
                dense_slots[usize::from(idx)] = Some(cloned);
            }
        }
    }

    eval_ops_into(
        &template.ops,
        &mut locals,
        &mut dense_slots,
        emitted_styles,
        budget,
        ctx,
        depth,
        stack,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_ops_into(
    ops: &[IrOp],
    locals: &mut Vec<TemplateValue>,
    dense_slots: &mut [Option<Vec<OutputSegment>>],
    emitted_styles: &mut HashSet<Blake3Hash>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
    depth: usize,
    stack: &mut VmStack,
    sink: &mut RenderSink<'_>,
) -> Result<(), TemplateError> {
    for op in ops {
        match op {
            IrOp::StaticHtml(html) => {
                sink.push_str(html);
            }
            IrOp::TextExpr { expr, in_template } => {
                let val =
                    eval_expression_with_stack_and_budget(expr, locals, &ctx.hosts, stack, budget)?;
                let text = val.to_display_string();
                let escaped = escape_text(&text);
                if *in_template {
                    let safe = escape_template(escaped.as_ref());
                    sink.push_str(safe.as_ref());
                } else {
                    sink.push_str(escaped.as_ref());
                }
            }
            IrOp::AttrExpr {
                name,
                expr,
                standalone,
                is_url,
            } => {
                let val =
                    eval_expression_with_stack_and_budget(expr, locals, &ctx.hosts, stack, budget)?;
                if *standalone {
                    match val {
                        TemplateValue::Null | TemplateValue::Bool(false) => {}
                        TemplateValue::Bool(true) => {
                            sink.push_str(" ");
                            sink.push_str(name);
                        }
                        other => {
                            let s = other.to_display_string();
                            let sanitized = if *is_url {
                                sanitize_url_attr(&s)
                            } else {
                                Cow::Borrowed(s.as_str())
                            };
                            let escaped = escape_attr(sanitized.as_ref());
                            sink.push_str(" ");
                            sink.push_str(name);
                            sink.push_str("=\"");
                            sink.push_str(escaped.as_ref());
                            sink.push_str("\"");
                        }
                    }
                } else {
                    let s = val.to_display_string();
                    let sanitized = if *is_url {
                        sanitize_url_attr(&s)
                    } else {
                        Cow::Borrowed(s.as_str())
                    };
                    let escaped = escape_attr(sanitized.as_ref());
                    sink.push_str(escaped.as_ref());
                }
            }
            IrOp::StyleExpr(expr) => {
                let val =
                    eval_expression_with_stack_and_budget(expr, locals, &ctx.hosts, stack, budget)?;
                let css = val.to_display_string();
                let escaped = escape_style(&css);
                sink.push_str(escaped.as_ref());
            }
            IrOp::StyleBlock { id, ops } => {
                if emitted_styles.insert(*id) {
                    eval_ops_into(
                        ops,
                        locals,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth,
                        stack,
                        sink,
                    )?;
                }
            }
            IrOp::ScriptJsonExpr(expr) => {
                let val =
                    eval_expression_with_stack_and_budget(expr, locals, &ctx.hosts, stack, budget)?;
                let json = val.to_json_string();
                let escaped = escape_script_json(&json);
                sink.push_str(escaped.as_ref());
            }
            IrOp::RawExpr { expr, in_template } => {
                let val =
                    eval_expression_with_stack_and_budget(expr, locals, &ctx.hosts, stack, budget)?;
                let raw_html = val.to_display_string();
                if *in_template {
                    let safe = escape_template(&raw_html);
                    sink.push_str(safe.as_ref());
                } else {
                    sink.push_str(&raw_html);
                }
            }
            IrOp::Conditional { branches, else_ops } => {
                let mut matched = false;
                for branch in branches {
                    let cond = eval_expression_with_stack_and_budget(
                        &branch.condition,
                        locals,
                        &ctx.hosts,
                        stack,
                        budget,
                    )?;
                    if cond.is_truthy() {
                        eval_ops_into(
                            &branch.ops,
                            locals,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth,
                            stack,
                            sink,
                        )?;
                        matched = true;
                        break;
                    }
                }
                if !matched && !else_ops.is_empty() {
                    eval_ops_into(
                        else_ops,
                        locals,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth,
                        stack,
                        sink,
                    )?;
                }
            }
            IrOp::Loop {
                iterable,
                item_slot,
                index_slot,
                span,
                body,
                else_ops,
            } => {
                let iter_val = eval_expression_with_stack_and_budget(
                    iterable, locals, &ctx.hosts, stack, budget,
                )?;
                let items: Vec<TemplateValue> = match iter_val {
                    TemplateValue::List(items) => items,
                    TemplateValue::Map(map) => {
                        let mut keys: Vec<String> = map.into_keys().collect();
                        keys.sort();
                        keys.into_iter().map(TemplateValue::String).collect()
                    }
                    other => {
                        return Err(TemplateError::vm(
                            VmErrorKind::TypeMismatch(format!(
                                "cannot iterate over {}",
                                other.type_name()
                            )),
                            *span,
                        ));
                    }
                };

                if items.is_empty() {
                    if !else_ops.is_empty() {
                        eval_ops_into(
                            else_ops,
                            locals,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth,
                            stack,
                            sink,
                        )?;
                    }
                } else {
                    let max_slot = index_slot.map_or(*item_slot, |idx| (*item_slot).max(idx));
                    let needed = usize::from(max_slot) + 1;
                    if locals.len() < needed {
                        locals.resize(needed, TemplateValue::Null);
                    }
                    for (i, item) in items.into_iter().enumerate() {
                        budget.charge_loop_iteration(*span)?;
                        locals[usize::from(*item_slot)] = item;
                        if let Some(idx_slot) = *index_slot {
                            locals[usize::from(idx_slot)] = TemplateValue::Int(i as i64);
                        }
                        eval_ops_into(
                            body,
                            locals,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth,
                            stack,
                            sink,
                        )?;
                    }
                }
            }
            IrOp::SlotOutlet {
                name,
                slot_index,
                fallback,
            } => {
                let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
                if let Some(slot_segs) = dense_slots
                    .get_mut(usize::from(*slot_index))
                    .and_then(Option::take)
                {
                    for seg in slot_segs {
                        match seg {
                            OutputSegment::Ready(s) => sink.push_str(&s),
                            OutputSegment::Pending { fallback, fut } => {
                                sink.push_pending(fallback, fut)?;
                            }
                        }
                    }
                } else if let Some(producer) = ctx.async_slots.get(key) {
                    let fallback_html = if !fallback.is_empty()
                        && matches!(sink, RenderSink::Segments(_))
                        && depth < ctx.max_component_depth
                    {
                        let mut fb_buf = String::new();
                        let mut fb_sink = RenderSink::Direct(&mut fb_buf);
                        match eval_ops_into(
                            fallback,
                            locals,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth + 1,
                            stack,
                            &mut fb_sink,
                        ) {
                            Ok(()) if !fb_buf.is_empty() => Some(fb_buf),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    sink.push_pending(fallback_html, producer())?;
                } else if !fallback.is_empty() {
                    if depth + 1 > ctx.max_component_depth {
                        return Err(TemplateError::Render(format!(
                            "maximum component nesting depth ({}) exceeded",
                            ctx.max_component_depth
                        )));
                    }
                    eval_ops_into(
                        fallback,
                        locals,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth + 1,
                        stack,
                        sink,
                    )?;
                }
            }
            IrOp::ComponentCall {
                name,
                props,
                slots,
                client,
            } => {
                let mut child_props = HashMap::with_capacity(props.len());
                for binding in props {
                    let val = match &binding.arg {
                        PropArg::Static(v) => v.clone(),
                        PropArg::Expr(chunk) => eval_expression_with_stack_and_budget(
                            chunk, locals, &ctx.hosts, stack, budget,
                        )?,
                    };
                    child_props.insert(binding.name.clone(), val);
                }

                if let Some(directive) = client {
                    let encoded_props = encode_island_props(&child_props)
                        .map_err(|e| TemplateError::Codec(e.to_string()))?;
                    let mut open_tag = String::with_capacity(name.len() + encoded_props.len() + 64);
                    write_island_open_with_encoded_props(
                        name,
                        &encoded_props,
                        Some(directive),
                        &mut open_tag,
                    );
                    sink.push_str(&open_tag);

                    if matches!(directive, ClientDirective::Only(_)) {
                        sink.push_str("</cordis-island>");
                        continue;
                    }
                }

                let Some(child_template) = ctx.components.get(name) else {
                    return Err(TemplateError::Render(format!(
                        "component `<{name}>` is not registered"
                    )));
                };

                if depth + 1 > ctx.max_component_depth {
                    return Err(TemplateError::Render(format!(
                        "maximum component nesting depth ({}) exceeded",
                        ctx.max_component_depth
                    )));
                }

                // Evaluate caller slot IR into dense O(1) slot table for child component
                let mut child_dense_slots: Vec<Option<Vec<OutputSegment>>> =
                    (0..child_template.slot_schema.names.len())
                        .map(|_| None)
                        .collect();
                for (slot_name, slot_ops) in slots {
                    if let Some(idx) = child_template.slot_schema.index_of(slot_name) {
                        let mut segs = Vec::new();
                        let mut slot_sink = RenderSink::Segments(&mut segs);
                        eval_ops_into(
                            slot_ops,
                            locals,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth + 1,
                            stack,
                            &mut slot_sink,
                        )?;
                        if !segs.is_empty() {
                            child_dense_slots[usize::from(idx)] = Some(segs);
                        }
                    }
                }

                // Execute child component frontmatter + IR with its dense slots
                let dense_props = child_template.prop_schema.bind_map(&child_props);
                let mut initial_locals = Vec::with_capacity(
                    usize::from(child_template.local_count).max(1 + dense_props.len()),
                );
                initial_locals.push(TemplateValue::Map(child_props));
                initial_locals.extend(dense_props);

                let mut child_locals = if let Some(fm) = &child_template.frontmatter {
                    let frame = execute_chunk_with_budget(fm, initial_locals, &ctx.hosts, budget)?;
                    frame.locals
                } else {
                    initial_locals
                };
                let needed_child_locals = usize::from(child_template.local_count);
                if child_locals.len() < needed_child_locals {
                    child_locals.resize(needed_child_locals, TemplateValue::Null);
                }

                eval_ops_into(
                    &child_template.ops,
                    &mut child_locals,
                    &mut child_dense_slots,
                    emitted_styles,
                    budget,
                    ctx,
                    depth + 1,
                    stack,
                    sink,
                )?;

                if client.is_some() {
                    sink.push_str("</cordis-island>");
                }
            }
        }
    }
    Ok(())
}
