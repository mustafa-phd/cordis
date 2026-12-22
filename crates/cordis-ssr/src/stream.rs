//! Streaming `Suspense` engine (`OutOfOrder` and JS-free `InOrder`), buffered `render_to_string`, and HTML writer.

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
    is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
    sanitize_srcset_attr, sanitize_url_attr, valid_name, write_escaped_attr,
    write_escaped_template, write_escaped_text,
};
use crate::html::{
    ClientDirective, FALLBACK, HeadCollector, HeadKey, Html, SsrError, write_base64,
};

/// Default per-boundary timeout for deferred `Suspense` futures (15 seconds).
pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default overall render/stream timeout budget (30 seconds).
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);

const CLOSING_DOCUMENT_TAIL: &str = "</body></html>";

/// Inline O(1) swap runtime body that merges deferred `<template>` head chunks with
/// O(1) canonical key replacement (tracking `stylesheet`, `modulepreload`, and `preload`
/// links as emit-once alongside `canonical` and singleton metadata), swaps resolved
/// `Suspense` fragments via `s.replaceWith(t.content)` with zero permanent wrappers,
/// preserves keyboard focus, announces non-alert updates politely, and self-removes scripts.
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";

/// Controls how failed or timed-out deferred `Suspense` futures are handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
    #[default]
    Fallback,
    Strict,
}

/// Controls how [`HtmlStream`] streams deferred `Suspense` boundaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamingMode {
    /// Streams the shell immediately with inline swap scripts and flushes resolved
    /// `Suspense` boundaries as soon as each finishes.
    #[default]
    OutOfOrder,
    /// Streams static prefixes immediately and awaits each `Suspense` boundary
    /// sequentially in strict document order with zero JavaScript or `<template>` chunks.
    InOrder,
}

/// Rendering configuration including CSP `nonce`, error mode, streaming mode, and bounded timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOptions {
    pub nonce: Option<String>,
    pub error_mode: ErrorMode,
    pub streaming_mode: StreamingMode,
    pub boundary_timeout: Option<Duration>,
    pub render_timeout: Option<Duration>,
}

impl Default for RenderOptions {
    #[inline]
    fn default() -> Self {
        Self {
            nonce: None,
            error_mode: ErrorMode::Fallback,
            streaming_mode: StreamingMode::OutOfOrder,
            boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
            render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
        }
    }
}

impl RenderOptions {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
    #[inline]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }
    #[inline]
    pub fn with_error_mode(mut self, error_mode: ErrorMode) -> Self {
        self.error_mode = error_mode;
        self
    }
    #[inline]
    pub fn with_streaming_mode(mut self, mode: StreamingMode) -> Self {
        self.streaming_mode = mode;
        self
    }
    #[inline]
    pub fn with_boundary_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.boundary_timeout = timeout;
        self
    }
    #[inline]
    pub fn with_render_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.render_timeout = timeout;
        self
    }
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
            tokio::runtime::Handle::try_current()
                .ok()
                .map(|_| tokio::time::Instant::now() + dur)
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
    fn new(_: Option<Duration>) -> Self {
        Self
    }
    fn remaining(&self) -> Option<Duration> {
        None
    }
}

fn effective_timeout(
    boundary: Option<Duration>,
    overall: Option<Duration>,
) -> Option<(Duration, TimeoutReason)> {
    match (boundary, overall) {
        (Some(b), Some(o)) if o <= b => Some((o, TimeoutReason::Overall)),
        (Some(b), _) => Some((b, TimeoutReason::Boundary)),
        (None, Some(o)) => Some((o, TimeoutReason::Overall)),
        (None, None) => None,
    }
}

async fn await_with_timeout(
    fut: BoxFuture<'static, Result<Html, SsrError>>,
    limit: Option<(Duration, TimeoutReason)>,
    id: u64,
) -> Result<Html, SsrError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some((dur, reason)) = limit
            && tokio::runtime::Handle::try_current().is_ok()
        {
            return match tokio::time::timeout(dur, fut).await {
                Ok(res) => res,
                Err(_) => Err(SsrError::Timeout(match reason {
                    TimeoutReason::Boundary => {
                        format!(
                            "suspense boundary {id} timed out after {}ms",
                            dur.as_millis()
                        )
                    }
                    TimeoutReason::Overall => {
                        format!(
                            "overall render timeout exceeded while awaiting suspense boundary {id}"
                        )
                    }
                })),
            };
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = (limit, id);
    fut.await
}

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

fn estimate_html_size(html: &Html) -> usize {
    match html {
        Html::Empty => 0,
        Html::Text(s) | Html::Raw(s) => s.len(),
        Html::Fragment(items) | Html::Head(items) => items.iter().map(estimate_html_size).sum(),
        Html::Element(e) => {
            let mut sz = e.tag.len() + 2;
            for (k, v) in &e.attrs {
                sz += 1 + k.len() + v.as_ref().map_or(0, |v| 3 + v.len());
            }
            if !is_void_tag(e.tag) {
                sz += e.children.iter().map(estimate_html_size).sum::<usize>() + e.tag.len() + 3;
            }
            sz
        }
        Html::Suspense { fallback, .. } => estimate_html_size(fallback) + 96,
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            let dir_extra = match directive {
                None => 0,
                Some(ClientDirective::Load | ClientDirective::Idle | ClientDirective::Visible) => {
                    32
                }
                Some(ClientDirective::Media(q)) => 56 + q.len(),
                Some(ClientDirective::Only(h)) => 48 + h.as_ref().map_or(0, |s| s.len()),
            };
            name.len() + props.len().div_ceil(3) * 4 + dir_extra + estimate_html_size(children) + 80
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
            ClientDirective::Media(q) => {
                out.push_str(" data-cordis-media=\"");
                write_escaped_attr(q, out);
                out.push('"');
            }
            ClientDirective::Only(Some(h)) => {
                out.push_str(" data-cordis-only=\"");
                write_escaped_attr(h, out);
                out.push('"');
            }
            _ => {}
        }
    }
    out.push_str(" data-cordis-props=\"");
}

/// Writes the canonical `<cordis-island ...>` opening tag using pre-encoded base64 props.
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

/// Writes the canonical `<cordis-island ...>` opening tag from raw binary `postcard` props.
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

fn write_sanitized_attrs(attrs: &[(&'static str, Option<Cow<'static, str>>)], out: &mut String) {
    for (name, value) in attrs {
        if !valid_name(name) || is_event_handler_attr(name) || is_srcdoc_attr(name) {
            continue;
        }
        out.push(' ');
        out.push_str(name);
        if let Some(v) = value {
            out.push_str("=\"");
            if is_url_attr(name) {
                write_escaped_attr(&sanitize_url_attr(v), out);
            } else if is_srcset_attr(name) {
                write_escaped_attr(&sanitize_srcset_attr(v), out);
            } else {
                write_escaped_attr(v, out);
            }
            out.push('"');
        }
    }
}

struct Pending {
    id: u64,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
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
    OffsetInFirstStatic(usize),
    Slot,
}

struct BufferedPending {
    id: u64,
    slot_idx: usize,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

enum WriteMode<'a> {
    Stream {
        head_close_offset: Option<&'a mut Option<usize>>,
        pending: &'a mut Vec<Pending>,
        next_id: &'a mut u64,
        inside_template: bool,
        collect_head_tag: bool,
    },
    Buffered {
        head_insertion: Option<&'a mut HeadInsertion>,
        pieces: &'a mut Vec<BufferedPiece>,
        slot_arena: &'a mut Vec<Vec<BufferedPiece>>,
        wave: &'a mut Vec<BufferedPending>,
        next_id: &'a mut u64,
        collect_head_tag: bool,
    },
    StaticFallback,
}

impl WriteMode<'_> {
    #[inline]
    fn inside_template(&self) -> bool {
        match self {
            Self::Stream {
                inside_template, ..
            } => *inside_template,
            Self::Buffered { .. } => false,
            Self::StaticFallback => true,
        }
    }

    #[inline]
    fn swap_collect_head(&mut self, val: bool) -> bool {
        match self {
            Self::Stream {
                collect_head_tag, ..
            }
            | Self::Buffered {
                collect_head_tag, ..
            } => std::mem::replace(collect_head_tag, val),
            Self::StaticFallback => false,
        }
    }
}

fn write_html(
    html: Html,
    out: &mut String,
    mut head: Option<&mut HeadCollector>,
    mode: &mut WriteMode<'_>,
) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => {
            if mode.inside_template() {
                write_escaped_template(&r, out);
            } else {
                out.push_str(&r);
            }
        }
        Html::Fragment(items) => {
            for item in items {
                write_html(item, out, head.as_deref_mut(), mode);
            }
        }
        Html::Head(items) => {
            if let Some(hc) = head {
                hc.extend(items);
            } else {
                let prev = mode.swap_collect_head(false);
                for item in items {
                    write_html(item, out, None, mode);
                }
                mode.swap_collect_head(prev);
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_html(child, out, head.as_deref_mut(), mode);
                }
                return;
            }
            out.push('<');
            out.push_str(e.tag);
            write_sanitized_attrs(&e.attrs, out);
            out.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            if e.tag.eq_ignore_ascii_case("head")
                && let Some(hc) = head.as_deref_mut()
            {
                match mode {
                    WriteMode::Stream {
                        head_close_offset,
                        inside_template,
                        collect_head_tag,
                        ..
                    } if *collect_head_tag && !*inside_template => {
                        hc.extend(e.children);
                        if let Some(off) = head_close_offset.as_deref_mut()
                            && off.is_none()
                        {
                            *off = Some(out.len());
                        }
                        out.push_str("</");
                        out.push_str(e.tag);
                        out.push('>');
                        return;
                    }
                    WriteMode::Buffered {
                        head_insertion,
                        pieces,
                        collect_head_tag,
                        ..
                    } if *collect_head_tag => {
                        hc.extend(e.children);
                        if let Some(ins) = head_insertion.as_deref_mut()
                            && matches!(ins, HeadInsertion::None)
                        {
                            if pieces.is_empty() {
                                *ins = HeadInsertion::OffsetInFirstStatic(out.len());
                            } else {
                                if !out.is_empty() {
                                    pieces.push(BufferedPiece::Static(std::mem::take(out)));
                                }
                                pieces.push(BufferedPiece::HeadSlot);
                                *ins = HeadInsertion::Slot;
                            }
                        }
                        out.push_str("</");
                        out.push_str(e.tag);
                        out.push('>');
                        return;
                    }
                    _ => {}
                }
            }
            for child in e.children {
                write_html(child, out, head.as_deref_mut(), mode);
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
            let prev = mode.swap_collect_head(false);
            write_html(*children, out, head, mode);
            mode.swap_collect_head(prev);
            out.push_str("</cordis-island>");
        }
        Html::Suspense {
            fallback,
            error_fallback,
            content,
        } => match mode {
            WriteMode::Stream {
                pending, next_id, ..
            } => {
                let id = **next_id;
                **next_id += 1;
                let _ = write!(
                    out,
                    "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>"
                );
                pending.push(Pending {
                    id,
                    error_fallback,
                    content,
                });
                let prev = mode.swap_collect_head(false);
                write_html(*fallback, out, head, mode);
                mode.swap_collect_head(prev);
                let _ = write!(out, "<!--/cordis-s-{id}-->");
            }
            WriteMode::Buffered {
                pieces,
                slot_arena,
                wave,
                next_id,
                ..
            } => {
                if !out.is_empty() {
                    pieces.push(BufferedPiece::Static(std::mem::take(out)));
                }
                let id = **next_id;
                **next_id += 1;
                let slot_idx = slot_arena.len();
                slot_arena.push(Vec::new());
                pieces.push(BufferedPiece::Slot(slot_idx));
                wave.push(BufferedPending {
                    id,
                    slot_idx,
                    error_fallback,
                    content,
                });
            }
            WriteMode::StaticFallback => write_html(*fallback, out, head, mode),
        },
    }
}

#[doc(hidden)]
pub fn write_static_fallback_to_string(html: Html, out: &mut String) {
    write_html(html, out, None, &mut WriteMode::StaticFallback);
}

fn splice_head_markup(html: String, head_buf: &str, head_close_offset: Option<usize>) -> String {
    if head_buf.is_empty() {
        return html;
    }
    let pos = head_close_offset.or_else(|| html.find("</head>"));
    let mut out = String::with_capacity(html.len() + head_buf.len());
    match pos {
        Some(p) => {
            out.push_str(&html[..p]);
            out.push_str(head_buf);
            out.push_str(&html[p..]);
        }
        None => {
            out.push_str(head_buf);
            out.push_str(&html);
        }
    }
    out
}

fn render_head_nodes_buffered(head_collector: HeadCollector) -> String {
    if head_collector.is_empty() {
        return String::new();
    }
    let nodes = head_collector.into_vec();
    let mut buf = String::with_capacity(nodes.iter().map(estimate_html_size).sum());
    let (mut pieces, mut arena, mut wave, mut id) = (Vec::new(), Vec::new(), Vec::new(), 0);
    let mut mode = WriteMode::Buffered {
        head_insertion: None,
        pieces: &mut pieces,
        slot_arena: &mut arena,
        wave: &mut wave,
        next_id: &mut id,
        collect_head_tag: false,
    };
    for node in nodes {
        write_html(node, &mut buf, None, &mut mode);
    }
    buf
}

/// Renders complete HTML to a `String`, awaiting all nested `Suspense` boundaries.
pub async fn render_to_string(html: Html) -> String {
    match render_to_string_with_options(html, &RenderOptions::default()).await {
        Ok(s) => s,
        Err(_) => unreachable!("ErrorMode::Fallback never returns Err"),
    }
}

/// Renders complete HTML to a `String` using the provided [`RenderOptions`].
pub async fn render_to_string_with_options(
    html: Html,
    options: &RenderOptions,
) -> Result<String, SsrError> {
    let mut current = String::with_capacity(estimate_html_size(&html));
    let mut head_collector = HeadCollector::new();
    let mut head_insertion = HeadInsertion::None;
    let (mut root_pieces, mut slot_arena, mut wave, mut next_id) =
        (Vec::new(), Vec::new(), Vec::new(), 0u64);

    {
        let mut mode = WriteMode::Buffered {
            head_insertion: Some(&mut head_insertion),
            pieces: &mut root_pieces,
            slot_arena: &mut slot_arena,
            wave: &mut wave,
            next_id: &mut next_id,
            collect_head_tag: true,
        };
        write_html(html, &mut current, Some(&mut head_collector), &mut mode);
    }

    if wave.is_empty() {
        let head_buf = render_head_nodes_buffered(head_collector);
        let offset = match head_insertion {
            HeadInsertion::OffsetInFirstStatic(o) => Some(o),
            _ => None,
        };
        return Ok(splice_head_markup(current, &head_buf, offset));
    }
    if !current.is_empty() {
        root_pieces.push(BufferedPiece::Static(current));
    }

    let deadline = RenderDeadline::new(options.render_timeout);
    while !wave.is_empty() {
        let remaining = deadline.remaining();
        let results = join_all(wave.into_iter().map(|slot| {
            let limit = effective_timeout(options.boundary_timeout, remaining);
            async move {
                let res = await_with_timeout(slot.content, limit, slot.id).await;
                (slot.slot_idx, slot.error_fallback, res)
            }
        }))
        .await;

        let mut next_wave = Vec::new();
        for (slot_idx, error_fallback, result) in results {
            let resolved = match result {
                Ok(node) => node,
                Err(err) => match options.error_mode {
                    ErrorMode::Strict => return Err(err),
                    ErrorMode::Fallback => error_fallback
                        .map(|b| *b)
                        .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                },
            };
            let mut sub_buf = String::with_capacity(estimate_html_size(&resolved));
            let mut sub_pieces = Vec::new();
            {
                let mut mode = WriteMode::Buffered {
                    head_insertion: None,
                    pieces: &mut sub_pieces,
                    slot_arena: &mut slot_arena,
                    wave: &mut next_wave,
                    next_id: &mut next_id,
                    collect_head_tag: false,
                };
                write_html(resolved, &mut sub_buf, Some(&mut head_collector), &mut mode);
            }
            if !sub_buf.is_empty() {
                sub_pieces.push(BufferedPiece::Static(sub_buf));
            }
            slot_arena[slot_idx] = sub_pieces;
        }
        wave = next_wave;
    }

    let head_buf = render_head_nodes_buffered(head_collector);
    let static_len: usize = root_pieces
        .iter()
        .chain(slot_arena.iter().flatten())
        .map(|p| match p {
            BufferedPiece::Static(s) => s.len(),
            _ => 0,
        })
        .sum();
    let mut out = String::with_capacity(static_len + head_buf.len());
    let mut head_injected = false;
    let mut first_offset = match head_insertion {
        HeadInsertion::OffsetInFirstStatic(o) => Some(o),
        _ => None,
    };
    let mut stack = vec![root_pieces.into_iter()];
    while let Some(iter) = stack.last_mut() {
        match iter.next() {
            Some(BufferedPiece::Static(s)) => {
                if let Some(o) = first_offset.take() {
                    out.push_str(&s[..o]);
                    out.push_str(&head_buf);
                    out.push_str(&s[o..]);
                    head_injected = true;
                } else {
                    out.push_str(&s);
                }
            }
            Some(BufferedPiece::HeadSlot) => {
                out.push_str(&head_buf);
                head_injected = true;
            }
            Some(BufferedPiece::Slot(idx)) => {
                stack.push(std::mem::take(&mut slot_arena[idx]).into_iter());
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

struct OutOfOrderStream {
    initial: [Option<Bytes>; 4],
    initial_idx: usize,
    pending_error: Option<SsrError>,
    closing_tail: Option<String>,
    script_open: Option<String>,
    error_mode: ErrorMode,
    boundary_timeout: Option<Duration>,
    deadline: RenderDeadline,
    #[cfg(not(target_arch = "wasm32"))]
    overall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    next_id: u64,
    active: Vec<Option<Option<Box<Html>>>>,
    emitted_head_keys: HashSet<HeadKey>,
    inflight: FuturesUnordered<InFlightFuture>,
    done: bool,
}

impl OutOfOrderStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let mut shell = String::with_capacity(estimate_html_size(&html));
        let mut head_collector = HeadCollector::new();
        let (mut head_close_offset, mut pending, mut next_id) = (None, Vec::new(), 0u64);
        {
            let mut mode = WriteMode::Stream {
                head_close_offset: Some(&mut head_close_offset),
                pending: &mut pending,
                next_id: &mut next_id,
                inside_template: false,
                collect_head_tag: true,
            };
            write_html(html, &mut shell, Some(&mut head_collector), &mut mode);
        }
        let mut emitted_head_keys = HashSet::new();
        head_collector.record_emit_once(&mut emitted_head_keys);
        let head_nodes = head_collector.into_vec();
        let mut head_buf = String::with_capacity(head_nodes.iter().map(estimate_html_size).sum());
        {
            let mut mode = WriteMode::Stream {
                head_close_offset: None,
                pending: &mut pending,
                next_id: &mut next_id,
                inside_template: false,
                collect_head_tag: false,
            };
            for node in head_nodes {
                write_html(node, &mut head_buf, None, &mut mode);
            }
        }

        let deadline = RenderDeadline::new(options.render_timeout);
        let (script_open, runtime, closing_tail) = if pending.is_empty() {
            (None, None, None)
        } else {
            let tail = shell.ends_with(CLOSING_DOCUMENT_TAIL).then(|| {
                shell.truncate(shell.len() - CLOSING_DOCUMENT_TAIL.len());
                CLOSING_DOCUMENT_TAIL.to_owned()
            });
            let open = build_script_open(options.nonce.as_deref());
            let mut rt = String::with_capacity(open.len() + SWAP_RUNTIME_BODY.len() + 9);
            rt.push_str(&open);
            rt.push_str(SWAP_RUNTIME_BODY);
            rt.push_str("</script>");
            (Some(open), Some(Bytes::from(rt)), tail)
        };

        let (shell_prefix, shell_head, shell_suffix) = if head_buf.is_empty() {
            ((!shell.is_empty()).then(|| Bytes::from(shell)), None, None)
        } else {
            let pos = head_close_offset
                .filter(|&p| p <= shell.len())
                .or_else(|| shell.find("</head>"));
            match pos {
                Some(p) => {
                    let sb = Bytes::from(shell);
                    (
                        (p > 0).then(|| sb.slice(..p)),
                        Some(Bytes::from(head_buf)),
                        (p < sb.len()).then(|| sb.slice(p..)),
                    )
                }
                None => (
                    None,
                    Some(Bytes::from(head_buf)),
                    (!shell.is_empty()).then(|| Bytes::from(shell)),
                ),
            }
        };

        let mut stream = Self {
            initial: [shell_prefix, shell_head, shell_suffix, runtime],
            initial_idx: 0,
            pending_error: None,
            closing_tail,
            script_open,
            error_mode: options.error_mode,
            boundary_timeout: options.boundary_timeout,
            deadline,
            #[cfg(not(target_arch = "wasm32"))]
            overall_sleep: None,
            next_id,
            active: Vec::new(),
            emitted_head_keys,
            inflight: FuturesUnordered::new(),
            done: false,
        };
        if !pending.is_empty() {
            stream.active.resize_with(next_id as usize, || None);
            for p in pending {
                stream.push_pending(p);
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                stream.overall_sleep = stream.deadline.sleep();
            }
        }
        stream
    }

    fn push_pending(&mut self, p: Pending) {
        let (id, idx) = (p.id, p.id as usize);
        let limit = effective_timeout(self.boundary_timeout, self.deadline.remaining());
        if idx >= self.active.len() {
            self.active.resize_with(idx + 1, || None);
        }
        self.active[idx] = Some(p.error_fallback);
        self.inflight.push(
            async move { (id, None, await_with_timeout(p.content, limit, id).await) }.boxed(),
        );
    }

    fn write_slot_chunk(
        id: u64,
        body: Html,
        script_open: Option<&str>,
        emitted: &mut HashSet<HeadKey>,
        chunk: &mut String,
        mode: &mut WriteMode<'_>,
    ) {
        let _ = write!(
            chunk,
            "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">"
        );
        let mut head_collector = HeadCollector::new();
        write_html(body, chunk, Some(&mut head_collector), mode);
        chunk.push_str("</template>");
        let nodes = head_collector.into_vec_filtering_emit_once(emitted);
        if !nodes.is_empty() {
            let head_start = chunk.len();
            let _ = write!(chunk, "<template id=\"cordis-head-{id}\">");
            let content_start = chunk.len();
            for node in nodes {
                write_html(node, chunk, None, mode);
            }
            if chunk.len() == content_start {
                chunk.truncate(head_start);
            } else {
                chunk.push_str("</template>");
            }
        }
        let open = script_open.unwrap_or("<script>");
        let _ = write!(chunk, "{open}$cordisRC({id})</script>");
    }

    fn build_deferred_chunk(&mut self, id: u64, island: Html) -> String {
        let script_open_len = self.script_open.as_deref().map_or(8, str::len);
        let tail_est = self.closing_tail.as_ref().map_or(0, String::len);
        let mut chunk =
            String::with_capacity(estimate_html_size(&island) + script_open_len + 128 + tail_est);
        let mut nested = Vec::new();
        let mut next_id = self.next_id;
        {
            let mut mode = WriteMode::Stream {
                head_close_offset: None,
                pending: &mut nested,
                next_id: &mut next_id,
                inside_template: true,
                collect_head_tag: false,
            };
            Self::write_slot_chunk(
                id,
                island,
                self.script_open.as_deref(),
                &mut self.emitted_head_keys,
                &mut chunk,
                &mut mode,
            );
        }
        self.next_id = next_id;
        for p in nested {
            self.push_pending(p);
        }
        if self.inflight.is_empty()
            && let Some(tail) = self.closing_tail.take()
        {
            chunk.push_str(&tail);
        }
        chunk
    }

    fn build_terminal_cleanup_chunk(&mut self, failed: Option<(u64, Option<Box<Html>>)>) -> String {
        let remaining = std::mem::take(&mut self.active);
        let tail = self.closing_tail.take();
        let script_open_len = self.script_open.as_deref().map_or(8, str::len);
        let active_count =
            usize::from(failed.is_some()) + remaining.iter().filter(|s| s.is_some()).count();
        let mut chunk = String::with_capacity(
            active_count * (FALLBACK.len() + script_open_len + 128)
                + tail.as_ref().map_or(0, String::len),
        );
        let remaining_slots = remaining
            .into_iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|fb| (i as u64, fb)));
        for (id, error_fallback) in failed.into_iter().chain(remaining_slots) {
            let fb = error_fallback
                .map(|b| *b)
                .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK)));
            Self::write_slot_chunk(
                id,
                fb,
                self.script_open.as_deref(),
                &mut self.emitted_head_keys,
                &mut chunk,
                &mut WriteMode::StaticFallback,
            );
        }
        if let Some(tail) = tail {
            chunk.push_str(&tail);
        }
        chunk
    }

    fn poll_next_bytes(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, SsrError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        while self.initial_idx < self.initial.len() {
            let idx = self.initial_idx;
            self.initial_idx += 1;
            if let Some(bytes) = self.initial[idx].take() {
                if self.inflight.is_empty()
                    && self.initial[self.initial_idx..].iter().all(Option::is_none)
                {
                    self.done = true;
                }
                return Poll::Ready(Some(Ok(bytes)));
            }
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
                    return match self.error_mode {
                        ErrorMode::Strict => {
                            let err = self.deadline.overall_timeout_error();
                            if !cleanup.is_empty() {
                                self.pending_error = Some(err);
                                Poll::Ready(Some(Ok(Bytes::from(cleanup))))
                            } else {
                                self.done = true;
                                Poll::Ready(Some(Err(err)))
                            }
                        }
                        ErrorMode::Fallback => {
                            self.done = true;
                            Poll::Ready((!cleanup.is_empty()).then(|| Ok(Bytes::from(cleanup))))
                        }
                    };
                }
                Poll::Pending
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(self.closing_tail.take().map(|t| Ok(Bytes::from(t))))
            }
            Poll::Ready(Some((id, inline_fb, result))) => {
                let error_fallback = self
                    .active
                    .get_mut(id as usize)
                    .and_then(Option::take)
                    .flatten()
                    .or(inline_fb);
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
                            return Poll::Ready(Some(Ok(Bytes::from(cleanup))));
                        }
                        ErrorMode::Fallback => error_fallback
                            .map(|b| *b)
                            .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                    },
                };
                let chunk = self.build_deferred_chunk(id, island);
                Poll::Ready(Some(Ok(Bytes::from(chunk))))
            }
        }
    }
}

fn contains_suspense(nodes: &[Html]) -> bool {
    let mut stack: Vec<&Html> = nodes.iter().collect();
    while let Some(node) = stack.pop() {
        match node {
            Html::Suspense { .. } => return true,
            Html::Fragment(items) | Html::Head(items) => stack.extend(items.iter()),
            Html::Element(e) => stack.extend(e.children.iter()),
            Html::Island { children, .. } => stack.push(children),
            Html::Empty | Html::Text(_) | Html::Raw(_) => {}
        }
    }
    false
}

enum InOrderFrame {
    Node(Html),
    CloseTag(&'static str),
    CloseIsland,
    CloseHead(&'static str),
}

struct ActiveSuspense {
    error_fallback: Option<Box<Html>>,
    fut: BoxFuture<'static, Result<Html, SsrError>>,
}

struct InOrderStream {
    stack: Vec<InOrderFrame>,
    buf: String,
    head_collector: HeadCollector,
    head_close_offset: Option<usize>,
    in_head: bool,
    head_flushed: bool,
    active_suspense: Option<ActiveSuspense>,
    error_mode: ErrorMode,
    boundary_timeout: Option<Duration>,
    deadline: RenderDeadline,
    next_id: u64,
    done: bool,
}

impl InOrderStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let cap = estimate_html_size(&html);
        Self {
            stack: vec![InOrderFrame::Node(html)],
            buf: String::with_capacity(cap),
            head_collector: HeadCollector::new(),
            head_close_offset: None,
            in_head: false,
            head_flushed: false,
            active_suspense: None,
            error_mode: options.error_mode,
            boundary_timeout: options.boundary_timeout,
            deadline: RenderDeadline::new(options.render_timeout),
            next_id: 0,
            done: false,
        }
    }

    fn take_flush_chunk(&mut self) -> Option<Bytes> {
        let head_buf = if self.head_collector.is_empty() {
            String::new()
        } else {
            render_head_nodes_buffered(std::mem::take(&mut self.head_collector))
        };
        let head_close_offset = self.head_close_offset.take();
        if self.buf.is_empty() && head_buf.is_empty() {
            return None;
        }
        let raw = std::mem::take(&mut self.buf);
        let chunk = splice_head_markup(raw, &head_buf, head_close_offset);
        if !self.in_head {
            self.head_flushed = true;
        }
        (!chunk.is_empty()).then(|| Bytes::from(chunk))
    }

    fn poll_next_bytes(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, SsrError>>> {
        if self.done {
            return Poll::Ready(None);
        }

        loop {
            if let Some(active) = self.active_suspense.as_mut() {
                match active.fut.poll_unpin(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => {
                        let active = self.active_suspense.take().expect("active suspense");
                        match result {
                            Ok(node) => self.stack.push(InOrderFrame::Node(node)),
                            Err(err) => match self.error_mode {
                                ErrorMode::Fallback => {
                                    let fb = active
                                        .error_fallback
                                        .map(|b| *b)
                                        .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK)));
                                    self.stack.push(InOrderFrame::Node(fb));
                                }
                                ErrorMode::Strict => {
                                    self.stack.clear();
                                    self.done = true;
                                    return Poll::Ready(Some(Err(err)));
                                }
                            },
                        }
                    }
                }
            }

            while let Some(frame) = self.stack.pop() {
                match frame {
                    InOrderFrame::CloseTag(tag) => {
                        self.buf.push_str("</");
                        self.buf.push_str(tag);
                        self.buf.push('>');
                    }
                    InOrderFrame::CloseIsland => {
                        self.buf.push_str("</cordis-island>");
                    }
                    InOrderFrame::CloseHead(tag) => {
                        self.buf.push_str("</");
                        self.buf.push_str(tag);
                        self.buf.push('>');
                        self.in_head = false;
                        self.head_flushed = true;
                    }
                    InOrderFrame::Node(html) => match html {
                        Html::Empty => {}
                        Html::Text(t) => write_escaped_text(&t, &mut self.buf),
                        Html::Raw(r) => self.buf.push_str(&r),
                        Html::Fragment(items) => {
                            self.stack
                                .extend(items.into_iter().rev().map(InOrderFrame::Node));
                        }
                        Html::Head(items) => {
                            if self.in_head {
                                self.stack
                                    .extend(items.into_iter().rev().map(InOrderFrame::Node));
                            } else if !self.head_flushed {
                                self.head_collector.extend(items);
                            }
                        }
                        Html::Element(e) => {
                            if !valid_name(e.tag) {
                                self.stack
                                    .extend(e.children.into_iter().rev().map(InOrderFrame::Node));
                                continue;
                            }
                            self.buf.push('<');
                            self.buf.push_str(e.tag);
                            write_sanitized_attrs(&e.attrs, &mut self.buf);
                            self.buf.push('>');
                            if is_void_tag(e.tag) {
                                continue;
                            }
                            if e.tag.eq_ignore_ascii_case("head")
                                && !self.in_head
                                && !self.head_flushed
                            {
                                if contains_suspense(&e.children) {
                                    self.in_head = true;
                                    self.stack.push(InOrderFrame::CloseHead(e.tag));
                                    self.stack.extend(
                                        e.children.into_iter().rev().map(InOrderFrame::Node),
                                    );
                                } else {
                                    self.head_collector.extend(e.children);
                                    if self.head_close_offset.is_none() {
                                        self.head_close_offset = Some(self.buf.len());
                                    }
                                    self.buf.push_str("</");
                                    self.buf.push_str(e.tag);
                                    self.buf.push('>');
                                }
                            } else {
                                self.stack.push(InOrderFrame::CloseTag(e.tag));
                                self.stack
                                    .extend(e.children.into_iter().rev().map(InOrderFrame::Node));
                            }
                        }
                        Html::Island {
                            name,
                            props,
                            directive,
                            children,
                        } => {
                            write_island_open(&name, &props, directive.as_ref(), &mut self.buf);
                            self.stack.push(InOrderFrame::CloseIsland);
                            self.stack.push(InOrderFrame::Node(*children));
                        }
                        Html::Suspense {
                            fallback: _,
                            error_fallback,
                            content,
                        } => {
                            let id = self.next_id;
                            self.next_id += 1;
                            let limit =
                                effective_timeout(self.boundary_timeout, self.deadline.remaining());
                            let fut: BoxFuture<'static, Result<Html, SsrError>> = if matches!(
                                limit,
                                Some((Duration::ZERO, TimeoutReason::Overall))
                            ) {
                                Box::pin(std::future::ready(Err(SsrError::Timeout(format!(
                                    "overall render timeout exceeded while awaiting suspense boundary {id}"
                                )))))
                            } else {
                                Box::pin(await_with_timeout(content, limit, id))
                            };
                            self.active_suspense = Some(ActiveSuspense {
                                error_fallback,
                                fut,
                            });
                            if let Some(bytes) = self.take_flush_chunk() {
                                return Poll::Ready(Some(Ok(bytes)));
                            }
                            break;
                        }
                    },
                }
            }

            if self.active_suspense.is_none() {
                let tail = self.take_flush_chunk();
                self.done = true;
                return Poll::Ready(tail.map(Ok));
            }
        }
    }
}

enum HtmlStreamInner {
    OutOfOrder(OutOfOrderStream),
    InOrder(InOrderStream),
}

/// Streaming HTML chunk iterator supporting [`StreamingMode::OutOfOrder`] and JS-free
/// [`StreamingMode::InOrder`] modes.
pub struct HtmlStream {
    inner: HtmlStreamInner,
}

impl HtmlStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let inner = match options.streaming_mode {
            StreamingMode::OutOfOrder => {
                HtmlStreamInner::OutOfOrder(OutOfOrderStream::new(html, options))
            }
            StreamingMode::InOrder => HtmlStreamInner::InOrder(InOrderStream::new(html, options)),
        };
        Self { inner }
    }

    fn poll_next_bytes(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, SsrError>>> {
        match &mut self.inner {
            HtmlStreamInner::OutOfOrder(s) => s.poll_next_bytes(cx),
            HtmlStreamInner::InOrder(s) => s.poll_next_bytes(cx),
        }
    }
}

impl Stream for HtmlStream {
    type Item = Result<String, SsrError>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.poll_next_bytes(cx).map(|opt| {
            opt.map(|res| {
                res.map(|b| {
                    String::from_utf8(Vec::from(b))
                        .expect("HtmlStream only produces valid UTF-8 chunks")
                })
            })
        })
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
        self.inner.poll_next_bytes(cx)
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

/// Converts an [`Html`] tree into a boxed byte stream with mapped errors.
pub fn into_box_byte_stream<E, F>(
    html: Html,
    options: RenderOptions,
    map_err: F,
) -> BoxByteStream<E>
where
    E: 'static,
    F: Fn(SsrError) -> E + Send + 'static,
{
    Box::pin(render_byte_stream_with_options(html, options).map(move |item| item.map_err(&map_err)))
}
