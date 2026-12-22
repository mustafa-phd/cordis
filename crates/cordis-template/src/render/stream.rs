use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_ssr::{
    ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, SsrError, fragment, h, raw,
    render_stream_with_options, render_to_string_with_options as ssr_render_to_string_with_options,
    try_suspense,
};
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesOrdered, Stream, StreamExt};

use crate::error::TemplateError;
use crate::ir::CompiledTemplate;
use crate::value::TemplateValue;
use crate::vm::VmBudget;

use super::context::{OutputSegment, RenderContext, RenderSink};
use super::eval::eval_template_into;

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
    let mut sink = RenderSink::Direct(&mut out);
    eval_template_into(
        template,
        props,
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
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
    if ctx.async_slots.is_empty() {
        return render_to_string(template, props, ctx);
    }

    let mut stream = render_stream(template, props, ctx)?;
    if stream.pending.is_empty() {
        return match stream.queue.len() {
            0 => Ok(String::new()),
            1 => match stream.queue.pop_front() {
                Some(StreamItem::Ready(html)) => Ok(html),
                _ => Ok(String::new()),
            },
            _ => {
                let mut out = String::with_capacity(template.estimated_size);
                while let Some(chunk) = stream.next().await {
                    out.push_str(&chunk?);
                }
                Ok(out)
            }
        };
    }

    let mut out = if matches!(stream.queue.front(), Some(StreamItem::Ready(_))) {
        match stream.queue.pop_front() {
            Some(StreamItem::Ready(mut first)) => {
                if first.capacity() < template.estimated_size {
                    first.reserve(template.estimated_size - first.len());
                }
                first
            }
            _ => unreachable!(),
        }
    } else {
        String::with_capacity(template.estimated_size)
    };
    while let Some(chunk) = stream.next().await {
        out.push_str(&chunk?);
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum TimeoutReason {
    Boundary,
    Overall,
}

#[cfg(not(target_arch = "wasm32"))]
struct RenderDeadline {
    deadline: Option<tokio::time::Instant>,
    total: Option<Duration>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RenderDeadline {
    fn new(render_timeout: Option<Duration>) -> Self {
        let deadline = render_timeout.and_then(|dur| {
            if tokio::runtime::Handle::try_current().is_ok() {
                Some(tokio::time::Instant::now() + dur)
            } else {
                None
            }
        });
        Self {
            deadline,
            total: render_timeout,
        }
    }

    fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(tokio::time::Instant::now()))
    }

    fn sleep(&self) -> Option<Pin<Box<tokio::time::Sleep>>> {
        self.deadline.map(|d| Box::pin(tokio::time::sleep_until(d)))
    }

    fn overall_timeout_error(&self) -> TemplateError {
        let ms = self.total.map_or(0, |d| d.as_millis());
        TemplateError::Render(format!("overall render timeout exceeded after {ms}ms"))
    }
}

#[cfg(target_arch = "wasm32")]
struct RenderDeadline;

#[cfg(target_arch = "wasm32")]
impl RenderDeadline {
    fn new(_render_timeout: Option<Duration>) -> Self {
        Self
    }

    fn remaining(&self) -> Option<Duration> {
        None
    }
}

fn effective_timeout(
    boundary: Option<Duration>,
    remaining_overall: Option<Duration>,
) -> Option<(Duration, TimeoutReason)> {
    match (boundary, remaining_overall) {
        (Some(b), Some(o)) => {
            if o <= b {
                Some((o, TimeoutReason::Overall))
            } else {
                Some((b, TimeoutReason::Boundary))
            }
        }
        (Some(b), None) => Some((b, TimeoutReason::Boundary)),
        (None, Some(o)) => Some((o, TimeoutReason::Overall)),
        (None, None) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn await_with_timeout(
    fut: BoxFuture<'static, Result<String, TemplateError>>,
    limit: Option<(Duration, TimeoutReason)>,
    slot_idx: usize,
) -> Result<String, TemplateError> {
    let Some((dur, reason)) = limit else {
        return fut.await;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return fut.await;
    }
    match tokio::time::timeout(dur, fut).await {
        Ok(res) => res,
        Err(_) => match reason {
            TimeoutReason::Boundary => Err(TemplateError::Render(format!(
                "async slot {slot_idx} timed out after {}ms",
                dur.as_millis()
            ))),
            TimeoutReason::Overall => Err(TemplateError::Render(format!(
                "overall render timeout exceeded while awaiting async slot {slot_idx}"
            ))),
        },
    }
}

#[cfg(target_arch = "wasm32")]
async fn await_with_timeout(
    fut: BoxFuture<'static, Result<String, TemplateError>>,
    _limit: Option<(Duration, TimeoutReason)>,
    _slot_idx: usize,
) -> Result<String, TemplateError> {
    fut.await
}

/// In-order HTML stream backed by a single shared [`FuturesOrdered`] queue, compatible with
/// [`cordis_ssr::RenderOptions`].
pub struct TemplateStream {
    queue: VecDeque<StreamItem>,
    pending: FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>>,
    error_mode: ErrorMode,
    #[cfg(not(target_arch = "wasm32"))]
    deadline: RenderDeadline,
    #[cfg(not(target_arch = "wasm32"))]
    overall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    #[cfg(not(target_arch = "wasm32"))]
    timed_out: bool,
    failed: bool,
}

enum StreamItem {
    Ready(String),
    Pending { fallback: Option<String> },
}

impl Stream for TemplateStream {
    type Item = Result<String, TemplateError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.failed {
            return Poll::Ready(None);
        }
        loop {
            match self.queue.front() {
                None => return Poll::Ready(None),
                Some(StreamItem::Ready(_)) => {
                    if let Some(StreamItem::Ready(chunk)) = self.queue.pop_front() {
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                }
                Some(StreamItem::Pending { .. }) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    if self.timed_out {
                        if let Some(StreamItem::Pending { fallback }) = self.queue.pop_front() {
                            let html = fallback.unwrap_or_else(|| FALLBACK.to_owned());
                            if html.is_empty() {
                                continue;
                            }
                            return Poll::Ready(Some(Ok(html)));
                        }
                        continue;
                    }

                    match self.pending.poll_next_unpin(cx) {
                        Poll::Pending => {
                            #[cfg(not(target_arch = "wasm32"))]
                            if let Some(sleep) = self.overall_sleep.as_mut()
                                && sleep.as_mut().poll(cx).is_ready()
                            {
                                self.overall_sleep = None;
                                self.pending = FuturesOrdered::new();
                                match self.error_mode {
                                    ErrorMode::Fallback => {
                                        self.timed_out = true;
                                        continue;
                                    }
                                    ErrorMode::Strict => {
                                        self.failed = true;
                                        self.queue.clear();
                                        return Poll::Ready(Some(Err(self
                                            .deadline
                                            .overall_timeout_error())));
                                    }
                                }
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(None) => {
                            self.queue.pop_front();
                        }
                        Poll::Ready(Some(Ok(chunk))) => {
                            self.queue.pop_front();
                            if chunk.is_empty() {
                                continue;
                            }
                            return Poll::Ready(Some(Ok(chunk)));
                        }
                        Poll::Ready(Some(Err(err))) => {
                            let fallback = match self.queue.pop_front() {
                                Some(StreamItem::Pending { fallback }) => fallback,
                                _ => None,
                            };
                            match self.error_mode {
                                ErrorMode::Fallback => {
                                    let html = fallback.unwrap_or_else(|| FALLBACK.to_owned());
                                    if html.is_empty() {
                                        continue;
                                    }
                                    return Poll::Ready(Some(Ok(html)));
                                }
                                ErrorMode::Strict => {
                                    self.failed = true;
                                    self.queue.clear();
                                    self.pending = FuturesOrdered::new();
                                    #[cfg(not(target_arch = "wasm32"))]
                                    {
                                        self.overall_sleep = None;
                                    }
                                    return Poll::Ready(Some(Err(err)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Compiles runtime segments of a [`CompiledTemplate`] into an in-order [`TemplateStream`]
/// backed by a single shared [`FuturesOrdered`] queue.
pub fn render_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<TemplateStream, TemplateError> {
    if ctx.async_slots.is_empty() {
        let html = render_to_string(template, props, ctx)?;
        let mut queue = VecDeque::with_capacity(usize::from(!html.is_empty()));
        if !html.is_empty() {
            queue.push_back(StreamItem::Ready(html));
        }
        return Ok(TemplateStream {
            queue,
            pending: FuturesOrdered::new(),
            error_mode: ctx.options.error_mode,
            #[cfg(not(target_arch = "wasm32"))]
            deadline: RenderDeadline::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            overall_sleep: None,
            #[cfg(not(target_arch = "wasm32"))]
            timed_out: false,
            failed: false,
        });
    }

    let mut segments = Vec::new();
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut sink = RenderSink::segments(&mut segments, template.estimated_size);
    eval_template_into(
        template,
        props,
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
        &mut sink,
    )?;

    let mut queue = VecDeque::with_capacity(segments.len());
    let mut pending: FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>> =
        FuturesOrdered::new();
    let deadline = RenderDeadline::new(ctx.options.render_timeout);
    let mut slot_idx = 0usize;

    for seg in segments {
        match seg {
            OutputSegment::Ready(s) => {
                if s.is_empty() {
                    continue;
                }
                if let Some(StreamItem::Ready(prev)) = queue.back_mut() {
                    prev.push_str(&s);
                } else {
                    queue.push_back(StreamItem::Ready(s));
                }
            }
            OutputSegment::Pending { fallback, fut } => {
                let limit = effective_timeout(ctx.options.boundary_timeout, deadline.remaining());
                let idx = slot_idx;
                slot_idx += 1;
                pending.push_back(Box::pin(await_with_timeout(fut, limit, idx)));
                queue.push_back(StreamItem::Pending { fallback });
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    let overall_sleep = if pending.is_empty() {
        None
    } else {
        deadline.sleep()
    };

    Ok(TemplateStream {
        queue,
        pending,
        error_mode: ctx.options.error_mode,
        #[cfg(not(target_arch = "wasm32"))]
        deadline,
        #[cfg(not(target_arch = "wasm32"))]
        overall_sleep,
        #[cfg(not(target_arch = "wasm32"))]
        timed_out: false,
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
    let mut sink = RenderSink::segments(&mut segments, template.estimated_size);
    eval_template_into(
        template,
        props,
        &mut emitted_styles,
        &mut budget,
        ctx,
        0,
        &mut sink,
    )?;

    if segments.is_empty() {
        return Ok(Html::Empty);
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

    match nodes.len() {
        0 => Ok(Html::Empty),
        1 => Ok(nodes.pop().unwrap_or(Html::Empty)),
        _ => Ok(fragment(nodes)),
    }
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

/// Converts a [`CompiledTemplate`] into a [`cordis_ssr::Html`] fragment carrying
/// deduplicated `<head>` contributions from both synchronous and asynchronous
/// [`RenderHead`] hooks for `page`.
pub async fn render_to_ssr_html_with_head_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    let head_nodes = head.collect_async(page).await;
    if head_nodes.is_empty() {
        Ok(body)
    } else {
        Ok(fragment([Html::Head(head_nodes), body]))
    }
}

/// Converts a [`CompiledTemplate`] into a complete HTML5 [`cordis_ssr::Html`] document,
/// awaiting both synchronous and asynchronous [`RenderHead`] hooks for `page` before
/// assembling the document with out-of-order `Suspense` streaming for async slots.
pub async fn render_to_ssr_document_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body_content = render_to_ssr_html(template, props, ctx)?;
    Ok(head
        .document_async(lang, page, h("body").child(body_content))
        .await)
}

/// Awaits synchronous and asynchronous [`RenderHead`] hooks for `page` and renders a
/// [`CompiledTemplate`] as a full HTML5 [`HtmlStream`] through
/// [`cordis_ssr::render_stream_with_options`], preserving out-of-order `Suspense`
/// fallbacks and swaps.
pub async fn render_via_ssr_document_stream_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
    let doc = render_to_ssr_document_async(template, props, ctx, lang, page, head).await?;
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
