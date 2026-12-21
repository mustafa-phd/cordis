//! Out-of-order `Suspense` streaming engine and buffered `render_to_string` helpers.
//!
//! Uses `FuturesUnordered` directly inside a runtime-agnostic [`Stream`] state
//! machine (no `tokio::spawn` or channels), so streaming works identically on
//! native runtimes and `wasm32-unknown-unknown`.

use std::borrow::Cow;
use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::{join_all, BoxFuture};
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};
use futures_util::FutureExt;

use crate::escape::{
    is_void_tag, valid_name, write_escaped_attr, write_escaped_template, write_escaped_text,
};
use crate::html::{Html, SsrError, FALLBACK};

/// Default per-boundary timeout for deferred `Suspense` futures (15 seconds).
pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);

/// Default overall render/stream timeout budget (30 seconds).
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls how failed or timed-out deferred `Suspense` futures are handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
    /// Replace failed boundaries with their error fallback (or [`FALLBACK`]) so
    /// the rest of the page streams intact.
    #[default]
    Fallback,
    /// Propagate the first deferred error and fail rendering/streaming.
    Strict,
}

/// Rendering configuration including optional CSP `nonce`, error-boundary mode,
/// and bounded per-boundary / overall render timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOptions {
    /// Optional Content-Security-Policy nonce added as `nonce="..."` to emitted
    /// swap `<script>` tags.
    pub nonce: Option<String>,
    /// Behavior when a deferred `Suspense` future returns `Err` or times out.
    pub error_mode: ErrorMode,
    /// Maximum time to wait for any single `Suspense` boundary. `None` disables
    /// the per-boundary timeout.
    pub boundary_timeout: Option<Duration>,
    /// Maximum total time budget for the entire render or stream. `None` disables
    /// the overall render timeout.
    pub render_timeout: Option<Duration>,
}

impl Default for RenderOptions {
    #[inline]
    fn default() -> Self {
        Self {
            nonce: None,
            error_mode: ErrorMode::Fallback,
            boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
            render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
        }
    }
}

impl RenderOptions {
    /// Creates default options (`nonce: None`, `error_mode: ErrorMode::Fallback`,
    /// `boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT)`,
    /// `render_timeout: Some(DEFAULT_RENDER_TIMEOUT)`).
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CSP `nonce` attribute for emitted swap `<script>` tags.
    #[inline]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Sets the error handling mode for failed deferred `Suspense` futures.
    #[inline]
    pub fn with_error_mode(mut self, error_mode: ErrorMode) -> Self {
        self.error_mode = error_mode;
        self
    }

    /// Sets the per-boundary timeout for deferred `Suspense` futures (`None` disables).
    #[inline]
    pub fn with_boundary_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.boundary_timeout = timeout;
        self
    }

    /// Sets the overall render/stream timeout budget (`None` disables).
    #[inline]
    pub fn with_render_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.render_timeout = timeout;
        self
    }
}

/// Inline O(1) swap runtime body that moves deferred `<template>` head and body
/// chunks into place using `document.getElementById`, in-place `replaceChildren`,
/// `aria-busy="false"` live-region completion, focus preservation, and
/// self-removing `<script>` tags.
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=function(i){var h=document.getElementById('cordis-head-'+i);if(h&&document.head){document.head.appendChild(h.content);h.remove();}var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var f=s.contains(document.activeElement);s.replaceChildren(t.content.cloneNode(true));t.remove();s.setAttribute('aria-busy','false');if(f){var e=s.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(e&&e.focus){e.focus({preventScroll:true});}else{s.setAttribute('tabindex','-1');s.focus({preventScroll:true});}}}if(document.currentScript)document.currentScript.remove();};if(document.currentScript)document.currentScript.remove();";

const CLOSING_DOCUMENT_TAIL: &str = "</body></html>";

fn build_script_open(nonce: Option<&str>) -> String {
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 24));
    open.push_str("<script");
    if let Some(n) = nonce {
        open.push_str(" nonce=\"");
        write_escaped_attr(n, &mut open);
        open.push('"');
    }
    open.push('>');
    open
}

/// Non-allocating single-pass size estimator used to pre-size output buffers.
fn estimate_html_size(html: &Html) -> usize {
    match html {
        Html::Empty => 0,
        Html::Text(t) => t.len(),
        Html::Raw(r) => r.len(),
        Html::Fragment(items) | Html::Head(items) => items.iter().map(estimate_html_size).sum(),
        Html::Element(e) => {
            let mut size = e.tag.len() + 2; // <tag>
            for (name, value) in &e.attrs {
                size += 1 + name.len();
                if let Some(v) = value {
                    size += 3 + v.len(); // ="..."
                }
            }
            if !is_void_tag(e.tag) {
                for child in &e.children {
                    size += estimate_html_size(child);
                }
                size += e.tag.len() + 3; // </tag>
            }
            size
        }
        Html::Suspense { fallback, .. } => estimate_html_size(fallback) + 96,
    }
}

fn inject_head_markup(html: String, head_markup: &str) -> String {
    if head_markup.is_empty() {
        return html;
    }
    let mut out = String::with_capacity(html.len() + head_markup.len());
    if let Some(pos) = html.find("</head>") {
        out.push_str(&html[..pos]);
        out.push_str(head_markup);
        out.push_str(&html[pos..]);
    } else {
        out.push_str(head_markup);
        out.push_str(&html);
    }
    out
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

    fn overall_timeout_error(&self) -> SsrError {
        let ms = self.total.map_or(0, |d| d.as_millis());
        SsrError::Timeout(format!("overall render timeout exceeded after {ms}ms"))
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
    fut: BoxFuture<'static, Result<Html, SsrError>>,
    limit: Option<(Duration, TimeoutReason)>,
    id: u64,
) -> Result<Html, SsrError> {
    let Some((dur, reason)) = limit else {
        return fut.await;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return fut.await;
    }
    match tokio::time::timeout(dur, fut).await {
        Ok(res) => res,
        Err(_) => match reason {
            TimeoutReason::Boundary => Err(SsrError::Timeout(format!(
                "suspense boundary {id} timed out after {}ms",
                dur.as_millis()
            ))),
            TimeoutReason::Overall => Err(SsrError::Timeout(format!(
                "overall render timeout exceeded while awaiting suspense boundary {id}"
            ))),
        },
    }
}

#[cfg(target_arch = "wasm32")]
async fn await_with_timeout(
    fut: BoxFuture<'static, Result<Html, SsrError>>,
    _limit: Option<(Duration, TimeoutReason)>,
    _id: u64,
) -> Result<Html, SsrError> {
    fut.await
}

struct Pending {
    id: u64,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

/// Writes an [`Html`] tree for streaming shells or deferred `<template>` chunks.
///
/// Each `Suspense` boundary is wrapped in a persistent polite live-region
/// `<div id="cordis-s-{id}" data-cordis-s="{id}" aria-busy="true" aria-live="polite">`
/// container so assistive technologies track pending async regions and announce
/// in-place swaps cleanly.
fn write_stream_node(
    html: Html,
    out: &mut String,
    mut head_out: Option<&mut String>,
    pending: &mut Vec<Pending>,
    next_id: &mut u64,
    inside_template: bool,
) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => {
            if inside_template {
                write_escaped_template(&r, out);
            } else {
                out.push_str(&r);
            }
        }
        Html::Fragment(items) => {
            for item in items {
                write_stream_node(
                    item,
                    out,
                    head_out.as_deref_mut(),
                    pending,
                    next_id,
                    inside_template,
                );
            }
        }
        Html::Head(items) => {
            let target = head_out.unwrap_or(out);
            for item in items {
                write_stream_node(item, target, None, pending, next_id, inside_template);
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_stream_node(
                        child,
                        out,
                        head_out.as_deref_mut(),
                        pending,
                        next_id,
                        inside_template,
                    );
                }
                return;
            }
            out.push('<');
            out.push_str(e.tag);
            for (name, value) in &e.attrs {
                if !valid_name(name) {
                    continue;
                }
                out.push(' ');
                out.push_str(name);
                if let Some(v) = value {
                    out.push_str("=\"");
                    write_escaped_attr(v, out);
                    out.push('"');
                }
            }
            out.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            for child in e.children {
                write_stream_node(
                    child,
                    out,
                    head_out.as_deref_mut(),
                    pending,
                    next_id,
                    inside_template,
                );
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Suspense {
            fallback,
            error_fallback,
            content,
        } => {
            let id = *next_id;
            *next_id += 1;
            let _ = write!(
                out,
                "<div id=\"cordis-s-{id}\" data-cordis-s=\"{id}\" aria-busy=\"true\" aria-live=\"polite\">"
            );
            write_stream_node(*fallback, out, head_out, pending, next_id, inside_template);
            out.push_str("</div>");
            pending.push(Pending {
                id,
                error_fallback,
                content,
            });
        }
    }
}

/// Writes an [`Html`] node synchronously without spawning any nested `Suspense` futures
/// (used for terminal fallback cleanup when a stream is shutting down or timed out).
fn write_static_fallback(html: Html, out: &mut String, mut head_out: Option<&mut String>) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => write_escaped_template(&r, out),
        Html::Fragment(items) => {
            for item in items {
                write_static_fallback(item, out, head_out.as_deref_mut());
            }
        }
        Html::Head(items) => {
            let target = head_out.unwrap_or(out);
            for item in items {
                write_static_fallback(item, target, None);
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_static_fallback(child, out, head_out.as_deref_mut());
                }
                return;
            }
            out.push('<');
            out.push_str(e.tag);
            for (name, value) in &e.attrs {
                if !valid_name(name) {
                    continue;
                }
                out.push(' ');
                out.push_str(name);
                if let Some(v) = value {
                    out.push_str("=\"");
                    write_escaped_attr(v, out);
                    out.push('"');
                }
            }
            out.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            for child in e.children {
                write_static_fallback(child, out, head_out.as_deref_mut());
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Suspense { fallback, .. } => {
            write_static_fallback(*fallback, out, head_out);
        }
    }
}

enum BufferedPiece {
    Static(String),
    Slot,
}

struct BufferedPending {
    id: u64,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

/// Synchronously walks an [`Html`] tree for buffered rendering, writing static
/// markup directly into `current` and collecting only `Suspense` futures into a
/// flat vector with zero per-node `BoxFuture` allocations.
fn write_buffered(
    html: Html,
    current: &mut String,
    mut head_out: Option<&mut String>,
    pieces: &mut Vec<BufferedPiece>,
    wave: &mut Vec<BufferedPending>,
    next_id: &mut u64,
) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, current),
        Html::Raw(r) => current.push_str(&r),
        Html::Fragment(items) => {
            for item in items {
                write_buffered(
                    item,
                    current,
                    head_out.as_deref_mut(),
                    pieces,
                    wave,
                    next_id,
                );
            }
        }
        Html::Head(items) => {
            let target = head_out.unwrap_or(current);
            for item in items {
                write_buffered(item, target, None, pieces, wave, next_id);
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_buffered(
                        child,
                        current,
                        head_out.as_deref_mut(),
                        pieces,
                        wave,
                        next_id,
                    );
                }
                return;
            }
            current.push('<');
            current.push_str(e.tag);
            for (name, value) in &e.attrs {
                if !valid_name(name) {
                    continue;
                }
                current.push(' ');
                current.push_str(name);
                if let Some(v) = value {
                    current.push_str("=\"");
                    write_escaped_attr(v, current);
                    current.push('"');
                }
            }
            current.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            for child in e.children {
                write_buffered(
                    child,
                    current,
                    head_out.as_deref_mut(),
                    pieces,
                    wave,
                    next_id,
                );
            }
            current.push_str("</");
            current.push_str(e.tag);
            current.push('>');
        }
        Html::Suspense {
            error_fallback,
            content,
            ..
        } => {
            if !current.is_empty() {
                pieces.push(BufferedPiece::Static(std::mem::take(current)));
            }
            let id = *next_id;
            *next_id += 1;
            pieces.push(BufferedPiece::Slot);
            wave.push(BufferedPending {
                id,
                error_fallback,
                content,
            });
        }
    }
}

/// Renders complete HTML to a `String`, awaiting all nested `Suspense` boundaries.
///
/// Uses [`ErrorMode::Fallback`] so any failed or timed-out boundary renders its
/// fallback markup.
pub async fn render_to_string(html: Html) -> String {
    match render_to_string_with_options(html, &RenderOptions::default()).await {
        Ok(s) => s,
        Err(_) => unreachable!("ErrorMode::Fallback never returns Err"),
    }
}

/// Renders complete HTML to a `String` using the provided [`RenderOptions`].
///
/// Pure synchronous trees (without `Suspense`) complete on the first poll with
/// zero `BoxFuture` allocations and zero `join_all` calls.
///
/// Under [`ErrorMode::Strict`], returns the first deferred error in tree order.
pub async fn render_to_string_with_options(
    html: Html,
    options: &RenderOptions,
) -> Result<String, SsrError> {
    let mut current = String::with_capacity(estimate_html_size(&html));
    let mut head_buf = String::new();
    let mut pieces = Vec::new();
    let mut wave = Vec::new();
    let mut next_id = 0u64;

    write_buffered(
        html,
        &mut current,
        Some(&mut head_buf),
        &mut pieces,
        &mut wave,
        &mut next_id,
    );

    if wave.is_empty() {
        return Ok(inject_head_markup(current, &head_buf));
    }

    if !current.is_empty() {
        pieces.push(BufferedPiece::Static(current));
    }

    let deadline = RenderDeadline::new(options.render_timeout);

    while !wave.is_empty() {
        let remaining = deadline.remaining();
        let futs = wave.into_iter().map(|slot| {
            let limit = effective_timeout(options.boundary_timeout, remaining);
            let id = slot.id;
            let error_fallback = slot.error_fallback;
            let content = slot.content;
            async move {
                let res = await_with_timeout(content, limit, id).await;
                (error_fallback, res)
            }
        });
        let results = join_all(futs).await;

        let mut next_wave = Vec::new();
        let mut resolved_slots: Vec<Vec<BufferedPiece>> = Vec::with_capacity(results.len());

        for (error_fallback, result) in results {
            let resolved_html = match result {
                Ok(node) => node,
                Err(err) => match options.error_mode {
                    ErrorMode::Strict => return Err(err),
                    ErrorMode::Fallback => error_fallback
                        .map(|b| *b)
                        .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                },
            };

            let mut sub_buf = String::with_capacity(estimate_html_size(&resolved_html));
            let mut sub_pieces = Vec::new();
            write_buffered(
                resolved_html,
                &mut sub_buf,
                Some(&mut head_buf),
                &mut sub_pieces,
                &mut next_wave,
                &mut next_id,
            );
            if !sub_buf.is_empty() {
                sub_pieces.push(BufferedPiece::Static(sub_buf));
            }
            resolved_slots.push(sub_pieces);
        }

        let mut next_pieces = Vec::with_capacity(pieces.len() + resolved_slots.len());
        let mut slots_iter = resolved_slots.into_iter();
        for piece in pieces {
            match piece {
                BufferedPiece::Static(s) => next_pieces.push(BufferedPiece::Static(s)),
                BufferedPiece::Slot => {
                    if let Some(sub) = slots_iter.next() {
                        next_pieces.extend(sub);
                    }
                }
            }
        }
        pieces = next_pieces;
        wave = next_wave;
    }

    let total_len: usize = pieces
        .iter()
        .map(|p| match p {
            BufferedPiece::Static(s) => s.len(),
            BufferedPiece::Slot => 0,
        })
        .sum();
    let mut out = String::with_capacity(total_len);
    for piece in pieces {
        if let BufferedPiece::Static(s) = piece {
            out.push_str(&s);
        }
    }

    Ok(inject_head_markup(out, &head_buf))
}

type InFlightFuture = BoxFuture<'static, (u64, Option<Box<Html>>, Result<Html, SsrError>)>;

/// Out-of-order streaming HTML chunk iterator driven by `FuturesUnordered`.
///
/// Yields the initial shell immediately, followed by the inline O(1) swap runtime
/// `<script>` (only when at least one `Suspense` boundary exists), followed by
/// `<template>` + self-removing swap `<script>` chunks in completion order
/// (supporting nested `Suspense` boundaries and deferred `<head>` injection).
pub struct HtmlStream {
    shell: Option<String>,
    runtime: Option<String>,
    pending_error: Option<SsrError>,
    closing_tail: Option<String>,
    script_open: Option<String>,
    error_mode: ErrorMode,
    boundary_timeout: Option<Duration>,
    deadline: RenderDeadline,
    #[cfg(not(target_arch = "wasm32"))]
    overall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    next_id: u64,
    active: Vec<(u64, Option<Box<Html>>)>,
    inflight: FuturesUnordered<InFlightFuture>,
    done: bool,
}

impl HtmlStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let mut shell = String::with_capacity(estimate_html_size(&html));
        let mut head_buf = String::new();
        let mut pending = Vec::new();
        let mut next_id = 0u64;
        write_stream_node(
            html,
            &mut shell,
            Some(&mut head_buf),
            &mut pending,
            &mut next_id,
            false,
        );
        shell = inject_head_markup(shell, &head_buf);

        let inflight = FuturesUnordered::new();
        let mut active = Vec::new();
        let deadline = RenderDeadline::new(options.render_timeout);

        let (script_open, runtime, closing_tail) = if pending.is_empty() {
            (None, None, None)
        } else {
            let tail = if shell.ends_with(CLOSING_DOCUMENT_TAIL) {
                shell.truncate(shell.len() - CLOSING_DOCUMENT_TAIL.len());
                Some(CLOSING_DOCUMENT_TAIL.to_owned())
            } else {
                None
            };

            let remaining = deadline.remaining();
            let limit = effective_timeout(options.boundary_timeout, remaining);
            active.reserve(pending.len());
            for p in pending {
                let id = p.id;
                let fallback_for_active = p.error_fallback;
                active.push((id, fallback_for_active));
                inflight.push(
                    async move {
                        let res = await_with_timeout(p.content, limit, id).await;
                        (id, None, res)
                    }
                    .boxed(),
                );
            }

            let open = build_script_open(options.nonce.as_deref());
            let mut rt = String::with_capacity(open.len() + SWAP_RUNTIME_BODY.len() + 9);
            rt.push_str(&open);
            rt.push_str(SWAP_RUNTIME_BODY);
            rt.push_str("</script>");
            (Some(open), Some(rt), tail)
        };

        #[cfg(not(target_arch = "wasm32"))]
        let overall_sleep = if inflight.is_empty() {
            None
        } else {
            deadline.sleep()
        };

        Self {
            shell: Some(shell),
            runtime,
            pending_error: None,
            closing_tail,
            script_open,
            error_mode: options.error_mode,
            boundary_timeout: options.boundary_timeout,
            deadline,
            #[cfg(not(target_arch = "wasm32"))]
            overall_sleep,
            next_id,
            active,
            inflight,
            done: false,
        }
    }

    fn take_active_fallback(&mut self, id: u64) -> Option<Box<Html>> {
        if let Some(pos) = self
            .active
            .iter()
            .position(|(active_id, _)| *active_id == id)
        {
            self.active.swap_remove(pos).1
        } else {
            None
        }
    }

    fn push_pending(&mut self, p: Pending) {
        let id = p.id;
        let limit = effective_timeout(self.boundary_timeout, self.deadline.remaining());
        self.active.push((id, p.error_fallback));
        self.inflight.push(
            async move {
                let res = await_with_timeout(p.content, limit, id).await;
                (id, None, res)
            }
            .boxed(),
        );
    }

    fn build_deferred_chunk(&mut self, id: u64, island: Html) -> String {
        let est = estimate_html_size(&island);
        let mut body_buf = String::with_capacity(est);
        let mut head_buf = String::new();
        let mut nested = Vec::new();
        let mut next_id = self.next_id;
        write_stream_node(
            island,
            &mut body_buf,
            Some(&mut head_buf),
            &mut nested,
            &mut next_id,
            true,
        );
        self.next_id = next_id;

        for p in nested {
            self.push_pending(p);
        }

        let tail = if self.inflight.is_empty() {
            self.closing_tail.take()
        } else {
            None
        };
        let script_open = self.script_open.as_deref().unwrap_or("<script>");
        let head_overhead = if head_buf.is_empty() {
            0
        } else {
            head_buf.len() + 48
        };
        let tail_overhead = tail.as_ref().map_or(0, String::len);
        let mut chunk = String::with_capacity(
            body_buf.len() + head_overhead + script_open.len() + 96 + tail_overhead,
        );

        if !head_buf.is_empty() {
            let _ = write!(
                chunk,
                "<template id=\"cordis-head-{id}\">{head_buf}</template>"
            );
        }
        let _ = write!(
            chunk,
            "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">{body_buf}</template>{script_open}$cordisRC({id})</script>"
        );

        if let Some(tail) = tail {
            chunk.push_str(&tail);
        }
        chunk
    }

    fn build_terminal_cleanup_chunk(&mut self, failed: Option<(u64, Option<Box<Html>>)>) -> String {
        let remaining = std::mem::take(&mut self.active);
        let tail = self.closing_tail.take();
        let script_open = self.script_open.as_deref().unwrap_or("<script>");
        let total_slots = remaining.len() + usize::from(failed.is_some());
        let mut chunk = String::with_capacity(total_slots * 128 + 32);

        for (id, error_fallback) in failed.into_iter().chain(remaining) {
            let fb = error_fallback
                .map(|b| *b)
                .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK)));
            let mut body_buf = String::with_capacity(estimate_html_size(&fb));
            let mut head_buf = String::new();
            write_static_fallback(fb, &mut body_buf, Some(&mut head_buf));

            if !head_buf.is_empty() {
                let _ = write!(
                    chunk,
                    "<template id=\"cordis-head-{id}\">{head_buf}</template>"
                );
            }
            let _ = write!(
                chunk,
                "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">{body_buf}</template>{script_open}$cordisRC({id})</script>"
            );
        }

        if let Some(tail) = tail {
            chunk.push_str(&tail);
        }
        chunk
    }
}

impl Stream for HtmlStream {
    type Item = Result<String, SsrError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }

        if let Some(shell) = self.shell.take() {
            if self.runtime.is_none() && self.inflight.is_empty() {
                self.done = true;
            }
            return Poll::Ready(Some(Ok(shell)));
        }

        if let Some(runtime) = self.runtime.take() {
            return Poll::Ready(Some(Ok(runtime)));
        }

        if let Some(err) = self.pending_error.take() {
            self.done = true;
            return Poll::Ready(Some(Err(err)));
        }

        match self.inflight.poll_next_unpin(cx) {
            Poll::Pending => {
                #[cfg(not(target_arch = "wasm32"))]
                if let Some(sleep) = self.overall_sleep.as_mut() {
                    if sleep.as_mut().poll(cx).is_ready() {
                        self.overall_sleep = None;
                        self.inflight = FuturesUnordered::new();
                        let cleanup = self.build_terminal_cleanup_chunk(None);
                        match self.error_mode {
                            ErrorMode::Strict => {
                                self.pending_error = Some(self.deadline.overall_timeout_error());
                                if !cleanup.is_empty() {
                                    return Poll::Ready(Some(Ok(cleanup)));
                                }
                                let err = self.pending_error.take().expect("just set");
                                self.done = true;
                                return Poll::Ready(Some(Err(err)));
                            }
                            ErrorMode::Fallback => {
                                self.done = true;
                                if !cleanup.is_empty() {
                                    return Poll::Ready(Some(Ok(cleanup)));
                                }
                                return Poll::Ready(None);
                            }
                        }
                    }
                }
                Poll::Pending
            }
            Poll::Ready(None) => {
                self.done = true;
                if let Some(tail) = self.closing_tail.take() {
                    return Poll::Ready(Some(Ok(tail)));
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some((id, inline_fallback, result))) => {
                let error_fallback = self.take_active_fallback(id).or(inline_fallback);
                let island = match result {
                    Ok(node) => node,
                    Err(err) => match self.error_mode {
                        ErrorMode::Strict => {
                            self.inflight = FuturesUnordered::new();
                            #[cfg(not(target_arch = "wasm32"))]
                            {
                                self.overall_sleep = None;
                            }
                            let cleanup =
                                self.build_terminal_cleanup_chunk(Some((id, error_fallback)));
                            self.pending_error = Some(err);
                            return Poll::Ready(Some(Ok(cleanup)));
                        }
                        ErrorMode::Fallback => error_fallback
                            .map(|b| *b)
                            .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                    },
                };

                let chunk = self.build_deferred_chunk(id, island);
                Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

/// Streams UTF-8 HTML chunks using default [`RenderOptions`].
#[inline]
pub fn render_stream(html: Html) -> HtmlStream {
    HtmlStream::new(html, RenderOptions::default())
}

/// Streams UTF-8 HTML chunks using custom [`RenderOptions`].
#[inline]
pub fn render_stream_with_options(html: Html, options: RenderOptions) -> HtmlStream {
    HtmlStream::new(html, options)
}

/// Byte-chunk streaming adapter over [`HtmlStream`], yielding `Result<Bytes, SsrError>`.
pub struct ByteStream {
    inner: HtmlStream,
}

impl Stream for ByteStream {
    type Item = Result<Bytes, SsrError>;

    #[inline]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Bytes::from(chunk.into_bytes())))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
        }
    }
}

/// Boxed async byte stream type matching `crates/cordis-server/src/body.rs::BoxByteStream`.
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

/// Streams raw UTF-8 HTML bytes using default [`RenderOptions`].
#[inline]
pub fn render_byte_stream(html: Html) -> ByteStream {
    ByteStream {
        inner: HtmlStream::new(html, RenderOptions::default()),
    }
}

/// Streams raw UTF-8 HTML bytes using custom [`RenderOptions`].
#[inline]
pub fn render_byte_stream_with_options(html: Html, options: RenderOptions) -> ByteStream {
    ByteStream {
        inner: HtmlStream::new(html, options),
    }
}

/// Converts an [`Html`] tree into a boxed byte stream whose error type is mapped via `map_err`,
/// directly compatible with `crates/cordis-server/src/body.rs::BoxByteStream`.
pub fn into_box_byte_stream<E, F>(
    html: Html,
    options: RenderOptions,
    map_err: F,
) -> BoxByteStream<E>
where
    E: 'static,
    F: Fn(SsrError) -> E + Send + 'static,
{
    let stream =
        render_byte_stream_with_options(html, options).map(move |item| item.map_err(&map_err));
    Box::pin(stream)
}
