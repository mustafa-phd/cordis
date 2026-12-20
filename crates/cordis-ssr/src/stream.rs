//! Out-of-order `Suspense` streaming engine and buffered `render_to_string` helpers.
//!
//! Uses `FuturesUnordered` directly inside a runtime-agnostic [`Stream`] state
//! machine (no `tokio::spawn` or channels), so streaming works identically on
//! native runtimes and `wasm32-unknown-unknown`.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::future::{join_all, BoxFuture};
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};
use futures_util::FutureExt;

use crate::escape::{is_void_tag, valid_name, write_escaped_attr, write_escaped_text};
use crate::html::{Html, SsrError, FALLBACK};

/// Controls how failed deferred `Suspense` futures are handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
    /// Replace failed boundaries with their error fallback (or [`FALLBACK`]) so
    /// the rest of the page streams intact.
    #[default]
    Fallback,
    /// Propagate the first deferred error and fail rendering/streaming.
    Strict,
}

/// Rendering configuration including optional CSP `nonce` and error-boundary mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOptions {
    /// Optional Content-Security-Policy nonce added as `nonce="..."` to emitted
    /// swap `<script>` tags.
    pub nonce: Option<String>,
    /// Behavior when a deferred `Suspense` future returns `Err`.
    pub error_mode: ErrorMode,
}

impl RenderOptions {
    /// Creates default options (`nonce: None`, `error_mode: ErrorMode::Fallback`).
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
}

/// Inline runtime body that swaps a streamed `<template>` chunk into its placeholder.
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=function(i){var t=document.querySelector('template[data-cordis-c=\"'+i+'\"]'),s=document.querySelector('[data-cordis-s=\"'+i+'\"]');if(t&&s){s.replaceWith(t.content.cloneNode(true));t.remove();}}";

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

struct Pending {
    id: u64,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

fn write_node(html: Html, out: &mut String, pending: &mut Vec<Pending>, next_id: &mut u64) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, out),
        Html::Raw(r) => out.push_str(&r),
        Html::Fragment(items) => {
            for item in items {
                write_node(item, out, pending, next_id);
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_node(child, out, pending, next_id);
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
                write_node(child, out, pending, next_id);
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
            let _ = write!(out, "<div data-cordis-s=\"{id}\">");
            write_node(*fallback, out, pending, next_id);
            out.push_str("</div>");
            pending.push(Pending {
                id,
                error_fallback,
                content,
            });
        }
    }
}

fn resolve_all(html: Html, error_mode: ErrorMode) -> BoxFuture<'static, Result<Html, SsrError>> {
    Box::pin(async move {
        match html {
            Html::Suspense {
                error_fallback,
                content,
                ..
            } => match content.await {
                Ok(resolved) => resolve_all(resolved, error_mode).await,
                Err(err) => match error_mode {
                    ErrorMode::Strict => Err(err),
                    ErrorMode::Fallback => {
                        let fb = error_fallback
                            .map(|b| *b)
                            .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK)));
                        resolve_all(fb, error_mode).await
                    }
                },
            },
            Html::Element(mut e) => {
                let children = std::mem::take(&mut e.children);
                let resolved =
                    join_all(children.into_iter().map(|c| resolve_all(c, error_mode))).await;
                let mut out_children = Vec::with_capacity(resolved.len());
                for item in resolved {
                    out_children.push(item?);
                }
                e.children = out_children;
                Ok(Html::Element(e))
            }
            Html::Fragment(items) => {
                let resolved =
                    join_all(items.into_iter().map(|c| resolve_all(c, error_mode))).await;
                let mut out_items = Vec::with_capacity(resolved.len());
                for item in resolved {
                    out_items.push(item?);
                }
                Ok(Html::Fragment(out_items))
            }
            other => Ok(other),
        }
    })
}

/// Renders complete HTML to a `String`, awaiting all nested `Suspense` boundaries.
///
/// Uses [`ErrorMode::Fallback`] so any failed boundary renders its fallback markup.
pub async fn render_to_string(html: Html) -> String {
    match render_to_string_with_options(html, &RenderOptions::default()).await {
        Ok(s) => s,
        Err(_) => unreachable!("ErrorMode::Fallback never returns Err"),
    }
}

/// Renders complete HTML to a `String` using the provided [`RenderOptions`].
///
/// Under [`ErrorMode::Strict`], returns the first deferred error encountered.
pub async fn render_to_string_with_options(
    html: Html,
    options: &RenderOptions,
) -> Result<String, SsrError> {
    let resolved = resolve_all(html, options.error_mode).await?;
    let mut out = String::new();
    let mut pending = Vec::new();
    let mut next_id = 0;
    write_node(resolved, &mut out, &mut pending, &mut next_id);
    debug_assert!(pending.is_empty(), "resolve_all must drain every Suspense");
    Ok(out)
}

type InFlightFuture = BoxFuture<'static, (u64, Option<Box<Html>>, Result<Html, SsrError>)>;

/// Out-of-order streaming HTML chunk iterator driven by `FuturesUnordered`.
///
/// Yields the initial shell immediately, followed by the inline swap runtime
/// `<script>` (only when at least one `Suspense` boundary exists), followed by
/// `<template>` + swap `<script>` chunks in completion order (supporting nested
/// `Suspense` boundaries).
pub struct HtmlStream {
    shell: Option<String>,
    runtime: Option<String>,
    script_open: String,
    error_mode: ErrorMode,
    next_id: u64,
    inflight: FuturesUnordered<InFlightFuture>,
    done: bool,
}

impl HtmlStream {
    fn new(html: Html, options: RenderOptions) -> Self {
        let mut shell = String::new();
        let mut pending = Vec::new();
        let mut next_id = 0u64;
        write_node(html, &mut shell, &mut pending, &mut next_id);

        let script_open = build_script_open(options.nonce.as_deref());
        let inflight = FuturesUnordered::new();

        let runtime = if pending.is_empty() {
            None
        } else {
            for p in pending {
                inflight.push(
                    async move {
                        let res = p.content.await;
                        (p.id, p.error_fallback, res)
                    }
                    .boxed(),
                );
            }
            let mut rt = String::with_capacity(script_open.len() + SWAP_RUNTIME_BODY.len() + 9);
            rt.push_str(&script_open);
            rt.push_str(SWAP_RUNTIME_BODY);
            rt.push_str("</script>");
            Some(rt)
        };

        Self {
            shell: Some(shell),
            runtime,
            script_open,
            error_mode: options.error_mode,
            next_id,
            inflight,
            done: false,
        }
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

        match self.inflight.poll_next_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some((id, error_fallback, result))) => {
                let island = match result {
                    Ok(node) => node,
                    Err(err) => match self.error_mode {
                        ErrorMode::Strict => {
                            self.done = true;
                            return Poll::Ready(Some(Err(err)));
                        }
                        ErrorMode::Fallback => error_fallback
                            .map(|b| *b)
                            .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                    },
                };

                let mut chunk = String::new();
                let _ = write!(chunk, "<template data-cordis-c=\"{id}\">");
                let mut nested = Vec::new();
                let mut next_id = self.next_id;
                write_node(island, &mut chunk, &mut nested, &mut next_id);
                self.next_id = next_id;

                chunk.push_str("</template>");
                chunk.push_str(&self.script_open);
                let _ = write!(chunk, "$cordisRC({id})</script>");

                for p in nested {
                    self.inflight.push(
                        async move {
                            let res = p.content.await;
                            (p.id, p.error_fallback, res)
                        }
                        .boxed(),
                    );
                }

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

/// Byte-chunk streaming adapter over [`HtmlStream`], yielding `Result<Vec<u8>, SsrError>`.
pub struct ByteStream {
    inner: HtmlStream,
}

impl Stream for ByteStream {
    type Item = Result<Vec<u8>, SsrError>;

    #[inline]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(chunk.into_bytes()))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
        }
    }
}

/// Boxed async byte stream type matching `crates/cordis-server/src/body.rs::BoxByteStream`.
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Vec<u8>, E>> + Send>>;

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
