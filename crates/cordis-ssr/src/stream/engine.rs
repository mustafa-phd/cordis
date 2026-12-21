//! Out-of-order `HtmlStream` state machine and byte stream adapters.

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
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, Stream, StreamExt};

use crate::head::HeadCollector;
use crate::html::{FALLBACK, Html, SsrError};

use super::options::{ErrorMode, RenderOptions};
use super::timeout::{RenderDeadline, await_with_timeout, effective_timeout};
use super::write::{
    CLOSING_DOCUMENT_TAIL, Pending, SWAP_RUNTIME_BODY, StreamWriteCtx, build_script_open,
    estimate_html_size, write_static_fallback, write_stream_node,
};

type InFlightFuture = BoxFuture<'static, (u64, Option<Box<Html>>, Result<Html, SsrError>)>;

/// Out-of-order streaming HTML chunk iterator driven by `FuturesUnordered`.
///
/// Yields the initial shell immediately, followed by the inline O(1) swap runtime
/// `<script>` (only when at least one `Suspense` boundary exists), followed by
/// `<template>` + self-removing swap `<script>` chunks in completion order
/// (supporting nested `Suspense` boundaries and deferred `<head>` injection).
pub struct HtmlStream {
    shell_prefix: Option<Bytes>,
    shell_head: Option<Bytes>,
    shell_suffix: Option<Bytes>,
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

        let (shell_prefix, shell_head, shell_suffix) = if head_buf.is_empty() {
            let prefix = (!shell.is_empty()).then(|| Bytes::from(shell));
            (prefix, None, None)
        } else {
            let pos = head_close_offset
                .filter(|&p| p <= shell.len())
                .or_else(|| shell.find("</head>"));
            match pos {
                Some(pos) => {
                    let shell_bytes = Bytes::from(shell);
                    let prefix = (pos > 0).then(|| shell_bytes.slice(..pos));
                    let suffix = (pos < shell_bytes.len()).then(|| shell_bytes.slice(pos..));
                    (prefix, Some(Bytes::from(head_buf)), suffix)
                }
                None => {
                    let suffix = (!shell.is_empty()).then(|| Bytes::from(shell));
                    (None, Some(Bytes::from(head_buf)), suffix)
                }
            }
        };

        #[cfg(not(target_arch = "wasm32"))]
        let overall_sleep = if inflight.is_empty() {
            None
        } else {
            deadline.sleep()
        };

        Self {
            shell_prefix,
            shell_head,
            shell_suffix,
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
    fn poll_next_bytes(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, SsrError>>> {
        if self.done {
            return Poll::Ready(None);
        }

        if let Some(prefix) = self.shell_prefix.take() {
            if self.shell_head.is_none()
                && self.shell_suffix.is_none()
                && self.runtime.is_none()
                && self.inflight.is_empty()
            {
                self.done = true;
            }
            return Poll::Ready(Some(Ok(prefix)));
        }

        if let Some(head) = self.shell_head.take() {
            if self.shell_suffix.is_none() && self.runtime.is_none() && self.inflight.is_empty() {
                self.done = true;
            }
            return Poll::Ready(Some(Ok(head)));
        }

        if let Some(suffix) = self.shell_suffix.take() {
            if self.runtime.is_none() && self.inflight.is_empty() {
                self.done = true;
            }
            return Poll::Ready(Some(Ok(suffix)));
        }

        if let Some(runtime) = self.runtime.take() {
            return Poll::Ready(Some(Ok(Bytes::from(runtime))));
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
                                return Poll::Ready(Some(Ok(Bytes::from(cleanup))));
                            }
                            let err = self.pending_error.take().expect("just set");
                            self.done = true;
                            return Poll::Ready(Some(Err(err)));
                        }
                        ErrorMode::Fallback => {
                            self.done = true;
                            if !cleanup.is_empty() {
                                return Poll::Ready(Some(Ok(Bytes::from(cleanup))));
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
                    return Poll::Ready(Some(Ok(Bytes::from(tail))));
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

impl Stream for HtmlStream {
    type Item = Result<String, SsrError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.poll_next_bytes(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(bytes))) => {
                let chunk = String::from_utf8(Vec::from(bytes))
                    .expect("HtmlStream only produces valid UTF-8 chunks");
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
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
