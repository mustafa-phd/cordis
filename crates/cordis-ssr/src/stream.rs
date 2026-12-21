//! Out-of-order `Suspense` streaming engine and buffered `render_to_string` helpers.
//!
//! Uses `FuturesUnordered` directly inside a runtime-agnostic [`Stream`] state
//! machine (no `tokio::spawn` or channels), so streaming works identically on
//! native runtimes and `wasm32-unknown-unknown`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, join_all};
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};

use crate::escape::{
    is_void_tag, valid_name, write_escaped_attr, write_escaped_template, write_escaped_text,
};
use crate::head::HeadCollector;
use crate::html::{ClientDirective, FALLBACK, Html, SsrError, write_base64};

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

/// Inline O(1) swap runtime body that merges deferred `<template>` head chunks
/// with O(1) canonical key replacement, locates `<template id="cordis-s-{id}">`
/// Suspense markers via `document.getElementById`, removes fallback siblings up
/// to `<!--/cordis-s-{id}-->`, swaps resolved fragments via `s.replaceWith(t.content)`
/// with zero permanent wrapper elements, preserves keyboard focus, announces
/// non-alert updates politely, and self-removes `<script>` tags.
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';if(r==='stylesheet'){var u=e.getAttribute('href');if(u!==null)return 'ls:'+u;}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,3)==='ls:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";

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
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            let directive_extra = match directive {
                None => 0,
                Some(ClientDirective::Load | ClientDirective::Idle | ClientDirective::Visible) => {
                    32
                }
                Some(ClientDirective::Media(q)) => 56 + q.len(),
                Some(ClientDirective::Only(hint)) => 48 + hint.as_ref().map_or(0, |h| h.len()),
            };
            name.len()
                + props.len().div_ceil(3) * 4
                + directive_extra
                + estimate_html_size(children)
                + 80
        }
    }
}

fn write_island_open_prefix(name: &str, directive: Option<&ClientDirective>, out: &mut String) {
    out.push_str("<cordis-island data-cordis-island=\"");
    write_escaped_attr(name, out);
    out.push('"');
    if let Some(dir) = directive {
        out.push_str(" data-cordis-client=\"");
        out.push_str(dir.as_str());
        out.push('"');
        match dir {
            ClientDirective::Media(query) => {
                out.push_str(" data-cordis-media=\"");
                write_escaped_attr(query, out);
                out.push('"');
            }
            ClientDirective::Only(Some(hint)) => {
                out.push_str(" data-cordis-only=\"");
                write_escaped_attr(hint, out);
                out.push('"');
            }
            ClientDirective::Load
            | ClientDirective::Idle
            | ClientDirective::Visible
            | ClientDirective::Only(None) => {}
        }
    }
    out.push_str(" data-cordis-props=\"");
}

/// Writes the canonical `<cordis-island ...>` opening tag using pre-encoded base64
/// `postcard` props and an optional [`ClientDirective`].
pub fn write_island_open_with_encoded_props(
    name: &str,
    encoded_props: &str,
    directive: Option<&ClientDirective>,
    out: &mut String,
) {
    write_island_open_prefix(name, directive, out);
    out.push_str(encoded_props);
    out.push_str("\">");
}

/// Writes the canonical `<cordis-island ...>` opening tag from raw binary `postcard`
/// `props` bytes and an optional [`ClientDirective`].
pub fn write_island_open(
    name: &str,
    props: &[u8],
    directive: Option<&ClientDirective>,
    out: &mut String,
) {
    write_island_open_prefix(name, directive, out);
    write_base64(props, out);
    out.push_str("\">");
}

fn splice_head_markup(
    mut html: String,
    head_markup: &str,
    head_close_offset: Option<usize>,
) -> String {
    if head_markup.is_empty() {
        return html;
    }
    let pos = head_close_offset.or_else(|| html.find("</head>"));
    match pos {
        Some(pos) => html.insert_str(pos, head_markup),
        None => html.insert_str(0, head_markup),
    }
    html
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

struct StreamWriteCtx<'a> {
    head_collector: Option<&'a mut HeadCollector>,
    head_close_offset: Option<&'a mut Option<usize>>,
    pending: &'a mut Vec<Pending>,
    next_id: &'a mut u64,
    inside_template: bool,
    collect_head_tag: bool,
}

/// Writes an [`Html`] tree for streaming shells or deferred `<template>` chunks.
///
/// Each `Suspense` boundary emits an HTML5-safe empty `<template id="cordis-s-{id}" data-cordis-s="{id}"></template>`
/// start marker, the un-wrapped fallback nodes directly, and a `<!--/cordis-s-{id}-->`
/// end comment so tables, lists, paragraphs, and Grid/Flexbox layouts stay valid.
fn write_stream_node(html: Html, out: &mut String, ctx: &mut StreamWriteCtx<'_>) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => {
            if ctx.inside_template {
                write_escaped_template(&r, out);
            } else {
                out.push_str(&r);
            }
        }
        Html::Fragment(items) => {
            for item in items {
                write_stream_node(item, out, ctx);
            }
        }
        Html::Head(items) => {
            if let Some(hc) = ctx.head_collector.as_deref_mut() {
                hc.extend(items);
            } else {
                let prev_collect = ctx.collect_head_tag;
                ctx.collect_head_tag = false;
                for item in items {
                    write_stream_node(item, out, ctx);
                }
                ctx.collect_head_tag = prev_collect;
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_stream_node(child, out, ctx);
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
            if ctx.collect_head_tag
                && !ctx.inside_template
                && e.tag.eq_ignore_ascii_case("head")
                && let Some(hc) = ctx.head_collector.as_deref_mut()
            {
                hc.extend(e.children);
                if let Some(offset) = ctx.head_close_offset.as_deref_mut()
                    && offset.is_none()
                {
                    *offset = Some(out.len());
                }
                out.push_str("</");
                out.push_str(e.tag);
                out.push('>');
                return;
            }
            for child in e.children {
                write_stream_node(child, out, ctx);
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), out);
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_stream_node(*children, out, ctx);
            ctx.collect_head_tag = prev_collect;
            out.push_str("</cordis-island>");
        }
        Html::Suspense {
            fallback,
            error_fallback,
            content,
        } => {
            let id = *ctx.next_id;
            *ctx.next_id += 1;
            let _ = write!(
                out,
                "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>"
            );
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_stream_node(*fallback, out, ctx);
            ctx.collect_head_tag = prev_collect;
            let _ = write!(out, "<!--/cordis-s-{id}-->");
            ctx.pending.push(Pending {
                id,
                error_fallback,
                content,
            });
        }
    }
}

/// Writes an [`Html`] node synchronously without spawning any nested `Suspense` futures
/// (used for terminal fallback cleanup when a stream is shutting down or timed out).
fn write_static_fallback(
    html: Html,
    out: &mut String,
    mut head_collector: Option<&mut HeadCollector>,
) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => write_escaped_template(&r, out),
        Html::Fragment(items) => {
            for item in items {
                write_static_fallback(item, out, head_collector.as_deref_mut());
            }
        }
        Html::Head(items) => {
            if let Some(hc) = head_collector {
                hc.extend(items);
            } else {
                for item in items {
                    write_static_fallback(item, out, None);
                }
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_static_fallback(child, out, head_collector.as_deref_mut());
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
                write_static_fallback(child, out, head_collector.as_deref_mut());
            }
            out.push_str("</");
            out.push_str(e.tag);
            out.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), out);
            write_static_fallback(*children, out, head_collector);
            out.push_str("</cordis-island>");
        }
        Html::Suspense { fallback, .. } => {
            write_static_fallback(*fallback, out, head_collector);
        }
    }
}

enum BufferedPiece {
    Static(String),
    Slot(usize),
    HeadSlot,
}

#[derive(Default)]
enum HeadInsertion {
    #[default]
    None,
    /// Byte offset into the initial `current` buffer (and thus into `root_pieces[0]` if flushed).
    OffsetInFirstStatic(usize),
    /// A `BufferedPiece::HeadSlot` was pushed into `pieces`.
    Slot,
}

struct BufferedPending {
    id: u64,
    slot_idx: usize,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

struct BufferedWriteCtx<'a> {
    head_collector: Option<&'a mut HeadCollector>,
    head_insertion: Option<&'a mut HeadInsertion>,
    pieces: &'a mut Vec<BufferedPiece>,
    slot_arena: &'a mut Vec<Vec<BufferedPiece>>,
    wave: &'a mut Vec<BufferedPending>,
    next_id: &'a mut u64,
    collect_head_tag: bool,
}

/// Synchronously walks an [`Html`] tree for buffered rendering, writing static
/// markup directly into `current` and collecting only `Suspense` futures into an
/// indexed slot arena with zero per-node `BoxFuture` allocations.
fn write_buffered(html: Html, current: &mut String, ctx: &mut BufferedWriteCtx<'_>) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, current),
        Html::Raw(r) => current.push_str(&r),
        Html::Fragment(items) => {
            for item in items {
                write_buffered(item, current, ctx);
            }
        }
        Html::Head(items) => {
            if let Some(hc) = ctx.head_collector.as_deref_mut() {
                hc.extend(items);
            } else {
                let prev_collect = ctx.collect_head_tag;
                ctx.collect_head_tag = false;
                for item in items {
                    write_buffered(item, current, ctx);
                }
                ctx.collect_head_tag = prev_collect;
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_buffered(child, current, ctx);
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
            if ctx.collect_head_tag
                && e.tag.eq_ignore_ascii_case("head")
                && let Some(hc) = ctx.head_collector.as_deref_mut()
            {
                hc.extend(e.children);
                if let Some(insertion) = ctx.head_insertion.as_deref_mut()
                    && matches!(insertion, HeadInsertion::None)
                {
                    if ctx.pieces.is_empty() {
                        *insertion = HeadInsertion::OffsetInFirstStatic(current.len());
                    } else {
                        if !current.is_empty() {
                            ctx.pieces
                                .push(BufferedPiece::Static(std::mem::take(current)));
                        }
                        ctx.pieces.push(BufferedPiece::HeadSlot);
                        *insertion = HeadInsertion::Slot;
                    }
                }
                current.push_str("</");
                current.push_str(e.tag);
                current.push('>');
                return;
            }
            for child in e.children {
                write_buffered(child, current, ctx);
            }
            current.push_str("</");
            current.push_str(e.tag);
            current.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), current);
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_buffered(*children, current, ctx);
            ctx.collect_head_tag = prev_collect;
            current.push_str("</cordis-island>");
        }
        Html::Suspense {
            error_fallback,
            content,
            ..
        } => {
            if !current.is_empty() {
                ctx.pieces
                    .push(BufferedPiece::Static(std::mem::take(current)));
            }
            let id = *ctx.next_id;
            *ctx.next_id += 1;
            let slot_idx = ctx.slot_arena.len();
            ctx.slot_arena.push(Vec::new());
            ctx.pieces.push(BufferedPiece::Slot(slot_idx));
            ctx.wave.push(BufferedPending {
                id,
                slot_idx,
                error_fallback,
                content,
            });
        }
    }
}

fn render_head_collector_buffered(head_collector: HeadCollector) -> String {
    if head_collector.is_empty() {
        return String::new();
    }
    let nodes = head_collector.into_vec();
    let est: usize = nodes.iter().map(estimate_html_size).sum();
    let mut head_buf = String::with_capacity(est);
    let mut dummy_pieces = Vec::new();
    let mut dummy_arena = Vec::new();
    let mut dummy_wave = Vec::new();
    let mut dummy_id = 0u64;
    let mut ctx = BufferedWriteCtx {
        head_collector: None,
        head_insertion: None,
        pieces: &mut dummy_pieces,
        slot_arena: &mut dummy_arena,
        wave: &mut dummy_wave,
        next_id: &mut dummy_id,
        collect_head_tag: false,
    };
    for node in nodes {
        write_buffered(node, &mut head_buf, &mut ctx);
    }
    head_buf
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
    let mut head_collector = HeadCollector::new();
    let mut head_insertion = HeadInsertion::None;
    let mut root_pieces = Vec::new();
    let mut slot_arena = Vec::new();
    let mut wave = Vec::new();
    let mut next_id = 0u64;

    {
        let mut ctx = BufferedWriteCtx {
            head_collector: Some(&mut head_collector),
            head_insertion: Some(&mut head_insertion),
            pieces: &mut root_pieces,
            slot_arena: &mut slot_arena,
            wave: &mut wave,
            next_id: &mut next_id,
            collect_head_tag: true,
        };
        write_buffered(html, &mut current, &mut ctx);
    }

    if wave.is_empty() {
        let head_buf = render_head_collector_buffered(head_collector);
        let head_close_offset = match head_insertion {
            HeadInsertion::OffsetInFirstStatic(offset) => Some(offset),
            HeadInsertion::None | HeadInsertion::Slot => None,
        };
        return Ok(splice_head_markup(current, &head_buf, head_close_offset));
    }

    if !current.is_empty() {
        root_pieces.push(BufferedPiece::Static(current));
    }

    let deadline = RenderDeadline::new(options.render_timeout);

    while !wave.is_empty() {
        let remaining = deadline.remaining();
        let futs = wave.into_iter().map(|slot| {
            let limit = effective_timeout(options.boundary_timeout, remaining);
            let id = slot.id;
            let slot_idx = slot.slot_idx;
            let error_fallback = slot.error_fallback;
            let content = slot.content;
            async move {
                let res = await_with_timeout(content, limit, id).await;
                (slot_idx, error_fallback, res)
            }
        });
        let results = join_all(futs).await;

        let mut next_wave = Vec::new();

        for (slot_idx, error_fallback, result) in results {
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
            {
                let mut ctx = BufferedWriteCtx {
                    head_collector: Some(&mut head_collector),
                    head_insertion: None,
                    pieces: &mut sub_pieces,
                    slot_arena: &mut slot_arena,
                    wave: &mut next_wave,
                    next_id: &mut next_id,
                    collect_head_tag: false,
                };
                write_buffered(resolved_html, &mut sub_buf, &mut ctx);
            }
            if !sub_buf.is_empty() {
                sub_pieces.push(BufferedPiece::Static(sub_buf));
            }
            slot_arena[slot_idx] = sub_pieces;
        }

        wave = next_wave;
    }

    let head_buf = render_head_collector_buffered(head_collector);
    let static_len: usize = root_pieces
        .iter()
        .chain(slot_arena.iter().flat_map(|slot| slot.iter()))
        .map(|p| match p {
            BufferedPiece::Static(s) => s.len(),
            BufferedPiece::Slot(_) | BufferedPiece::HeadSlot => 0,
        })
        .sum();
    let mut out = String::with_capacity(static_len + head_buf.len());

    let mut head_injected = false;
    let mut first_static_offset = match head_insertion {
        HeadInsertion::OffsetInFirstStatic(offset) => Some(offset),
        HeadInsertion::None | HeadInsertion::Slot => None,
    };
    let mut stack: Vec<std::vec::IntoIter<BufferedPiece>> = Vec::new();
    stack.push(root_pieces.into_iter());

    while let Some(iter) = stack.last_mut() {
        match iter.next() {
            Some(BufferedPiece::Static(s)) => {
                if let Some(offset) = first_static_offset.take() {
                    out.push_str(&s[..offset]);
                    out.push_str(&head_buf);
                    out.push_str(&s[offset..]);
                    head_injected = true;
                } else {
                    out.push_str(&s);
                }
            }
            Some(BufferedPiece::HeadSlot) => {
                out.push_str(&head_buf);
                head_injected = true;
            }
            Some(BufferedPiece::Slot(slot_idx)) => {
                let slot_pieces = std::mem::take(&mut slot_arena[slot_idx]);
                stack.push(slot_pieces.into_iter());
            }
            None => {
                stack.pop();
            }
        }
    }

    if !head_injected && !head_buf.is_empty() {
        out = splice_head_markup(out, &head_buf, None);
    }
    Ok(out)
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
    /// Direct-indexed active Suspense slot table keyed by `id as usize`.
    /// `Some(error_fallback)` = pending boundary; `None` = resolved.
    active: Vec<Option<Option<Box<Html>>>>,
    emitted_stylesheets: HashSet<String>,
    inflight: FuturesUnordered<InFlightFuture>,
    done: bool,
}

impl HtmlStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let mut shell = String::with_capacity(estimate_html_size(&html));
        let mut head_collector = HeadCollector::new();
        let mut head_close_offset = None;
        let mut pending = Vec::new();
        let mut next_id = 0u64;
        {
            let mut ctx = StreamWriteCtx {
                head_collector: Some(&mut head_collector),
                head_close_offset: Some(&mut head_close_offset),
                pending: &mut pending,
                next_id: &mut next_id,
                inside_template: false,
                collect_head_tag: true,
            };
            write_stream_node(html, &mut shell, &mut ctx);
        }
        let mut emitted_stylesheets = HashSet::new();
        head_collector.record_stylesheets(&mut emitted_stylesheets);
        let head_nodes = head_collector.into_vec();
        let head_est: usize = head_nodes.iter().map(estimate_html_size).sum();
        let mut head_buf = String::with_capacity(head_est);
        {
            let mut ctx = StreamWriteCtx {
                head_collector: None,
                head_close_offset: None,
                pending: &mut pending,
                next_id: &mut next_id,
                inside_template: false,
                collect_head_tag: false,
            };
            for node in head_nodes {
                write_stream_node(node, &mut head_buf, &mut ctx);
            }
        }
        shell = splice_head_markup(shell, &head_buf, head_close_offset);

        let inflight = FuturesUnordered::new();
        let mut active: Vec<Option<Option<Box<Html>>>> = Vec::new();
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
            active.resize_with(next_id as usize, || None);
            for p in pending {
                let id = p.id;
                let idx = id as usize;
                if idx >= active.len() {
                    active.resize_with(idx + 1, || None);
                }
                active[idx] = Some(p.error_fallback);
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
            emitted_stylesheets,
            inflight,
            done: false,
        }
    }

    #[inline]
    fn take_active_fallback(&mut self, id: u64) -> Option<Box<Html>> {
        self.active
            .get_mut(id as usize)
            .and_then(Option::take)
            .flatten()
    }

    fn push_pending(&mut self, p: Pending) {
        let id = p.id;
        let idx = id as usize;
        let limit = effective_timeout(self.boundary_timeout, self.deadline.remaining());
        if idx >= self.active.len() {
            self.active.resize_with(idx + 1, || None);
        }
        self.active[idx] = Some(p.error_fallback);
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
        let script_open_len = self.script_open.as_deref().map_or(8, str::len);
        let tail_est = self.closing_tail.as_ref().map_or(0, String::len);
        let mut chunk = String::with_capacity(est + script_open_len + 128 + tail_est);

        let _ = write!(
            chunk,
            "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">"
        );
        let mut head_collector = HeadCollector::new();
        let mut nested = Vec::new();
        let mut next_id = self.next_id;
        {
            let mut ctx = StreamWriteCtx {
                head_collector: Some(&mut head_collector),
                head_close_offset: None,
                pending: &mut nested,
                next_id: &mut next_id,
                inside_template: true,
                collect_head_tag: false,
            };
            write_stream_node(island, &mut chunk, &mut ctx);
        }
        chunk.push_str("</template>");

        let head_nodes =
            head_collector.into_vec_filtering_stylesheets(&mut self.emitted_stylesheets);
        if !head_nodes.is_empty() {
            let head_start = chunk.len();
            let _ = write!(chunk, "<template id=\"cordis-head-{id}\">");
            let content_start = chunk.len();
            let mut ctx = StreamWriteCtx {
                head_collector: None,
                head_close_offset: None,
                pending: &mut nested,
                next_id: &mut next_id,
                inside_template: true,
                collect_head_tag: false,
            };
            for node in head_nodes {
                write_stream_node(node, &mut chunk, &mut ctx);
            }
            if chunk.len() == content_start {
                chunk.truncate(head_start);
            } else {
                chunk.push_str("</template>");
            }
        }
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
        let _ = write!(chunk, "{script_open}$cordisRC({id})</script>");
        if let Some(tail) = tail {
            chunk.push_str(&tail);
        }
        chunk
    }

    fn build_terminal_cleanup_chunk(&mut self, failed: Option<(u64, Option<Box<Html>>)>) -> String {
        let remaining = std::mem::take(&mut self.active);
        let tail = self.closing_tail.take();
        let script_open_len = self.script_open.as_deref().map_or(8, str::len);
        let active_count =
            usize::from(failed.is_some()) + remaining.iter().filter(|slot| slot.is_some()).count();
        let tail_len = tail.as_ref().map_or(0, String::len);
        let mut chunk = String::with_capacity(
            active_count * (FALLBACK.len() + script_open_len + 128) + tail_len,
        );

        let remaining_slots = remaining
            .into_iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.map(|fb| (idx as u64, fb)));

        for (id, error_fallback) in failed.into_iter().chain(remaining_slots) {
            let fb = error_fallback
                .map(|b| *b)
                .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK)));
            let _ = write!(
                chunk,
                "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">"
            );
            let mut head_collector = HeadCollector::new();
            write_static_fallback(fb, &mut chunk, Some(&mut head_collector));
            chunk.push_str("</template>");

            let head_nodes =
                head_collector.into_vec_filtering_stylesheets(&mut self.emitted_stylesheets);
            if !head_nodes.is_empty() {
                let head_start = chunk.len();
                let _ = write!(chunk, "<template id=\"cordis-head-{id}\">");
                let content_start = chunk.len();
                for node in head_nodes {
                    write_static_fallback(node, &mut chunk, None);
                }
                if chunk.len() == content_start {
                    chunk.truncate(head_start);
                } else {
                    chunk.push_str("</template>");
                }
            }

            let script_open = self.script_open.as_deref().unwrap_or("<script>");
            let _ = write!(chunk, "{script_open}$cordisRC({id})</script>");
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
                if let Some(sleep) = self.overall_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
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
