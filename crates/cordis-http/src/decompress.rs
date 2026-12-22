//! Transport-agnostic streaming HTTP response decompression (`gzip`, `x-gzip`, `deflate`, `br`).
//!
//! Supports reverse-order stacked RFC 9110 `Content-Encoding` pipelines (up to 4 layers),
//! RFC 1950 zlib + RFC 1951 raw `deflate` fallback, zero-copy `BytesMut` output slices,
//! bounded per-poll output chunks for incremental SSE delivery, streaming zip-bomb
//! protection (`max_body_bytes` and `max_decompression_ratio`), and automatic offloading
//! of CPU-bound decompression above a configurable byte threshold to
//! `tokio::task::spawn_blocking` on native targets.

#[cfg(not(target_arch = "wasm32"))]
mod offload;
#[cfg(not(target_arch = "wasm32"))]
mod pipeline;

#[cfg(not(target_arch = "wasm32"))]
use std::pin::Pin;
#[cfg(not(target_arch = "wasm32"))]
use std::task::{Context, Poll};

#[cfg(not(target_arch = "wasm32"))]
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::Stream;

#[cfg(not(target_arch = "wasm32"))]
use crate::body::{BoxByteStream, HttpResponse, parse_content_length_header};
#[cfg(not(target_arch = "wasm32"))]
use crate::config::HttpHeaders;
#[cfg(not(target_arch = "wasm32"))]
use crate::error::HttpError;

#[cfg(not(target_arch = "wasm32"))]
use offload::OffloadedDecompressor;
#[cfg(not(target_arch = "wasm32"))]
use pipeline::{DecompressPipeline, PipelineStep};

/// Default `Accept-Encoding` header value negotiated when `auto_decompress` is enabled.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Maximum number of stacked `Content-Encoding` layers permitted per response.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_ENCODING_LAYERS: usize = 4;

/// Default byte threshold above which multi-stage decompression is offloaded to
/// `tokio::task::spawn_blocking` instead of running inline on Tokio async worker threads.
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_OFFLOAD_THRESHOLD_BYTES: usize = 32 * 1024;

#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Gzip,
    Deflate,
    Brotli,
}

#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, PartialEq, Eq)]
pub enum ParsedEncodings {
    /// No decompression needed (absent or `identity` only).
    None,
    /// Ordered list of encodings in decode order (reverse of `Content-Encoding` header order).
    Layers(Vec<ContentEncoding>),
    /// Response contained an unsupported/unknown encoding token; leave body untouched.
    Unsupported,
    /// Response exceeded [`MAX_ENCODING_LAYERS`]; reject with decode error.
    TooManyLayers(usize),
}

/// Parses `Content-Encoding` header values using O(1) header lookup and zero regex.
/// Returns layers in decode order (reverse RFC 9110 order).
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_content_encodings(headers: &HttpHeaders) -> ParsedEncodings {
    let raw_values = headers.get_all("content-encoding");
    if raw_values.is_empty() {
        return ParsedEncodings::None;
    }

    let mut layers = Vec::new();
    for header_val in raw_values {
        for raw_token in header_val.split(',') {
            let token = raw_token.trim();
            if token.is_empty() || token.eq_ignore_ascii_case("identity") {
                continue;
            }
            if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                layers.push(ContentEncoding::Gzip);
            } else if token.eq_ignore_ascii_case("deflate") {
                layers.push(ContentEncoding::Deflate);
            } else if token.eq_ignore_ascii_case("br") {
                layers.push(ContentEncoding::Brotli);
            } else {
                return ParsedEncodings::Unsupported;
            }
            if layers.len() > MAX_ENCODING_LAYERS {
                return ParsedEncodings::TooManyLayers(layers.len());
            }
        }
    }

    if layers.is_empty() {
        return ParsedEncodings::None;
    }

    // RFC 9110 §8.4: encodings are listed in the order applied; decode in reverse order.
    layers.reverse();
    ParsedEncodings::Layers(layers)
}

/// Wraps `response` in a streaming decompression pipeline when automatic decompression applies.
///
/// Strips `Content-Encoding` and `Content-Length` and clears `declared_content_length` whenever
/// decompression is attached. Skips `HEAD`, `204`, `304`, empty bodies, `identity`, unknown
/// encodings, `Range` requests, caller-supplied `Accept-Encoding`, and `auto_decompress = false`.
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub fn maybe_decompress_response(
    response: &mut HttpResponse,
    method: &str,
    auto_decompress: bool,
    caller_supplied_accept_encoding: bool,
    caller_supplied_range: bool,
    max_body_bytes: Option<usize>,
    max_decompression_ratio: Option<usize>,
) -> Result<(), HttpError> {
    if !auto_decompress || caller_supplied_accept_encoding || caller_supplied_range {
        return Ok(());
    }
    if method.eq_ignore_ascii_case("HEAD") || matches!(response.status, 204 | 304) {
        return Ok(());
    }

    let layers = match parse_content_encodings(&response.headers) {
        ParsedEncodings::None | ParsedEncodings::Unsupported => return Ok(()),
        ParsedEncodings::TooManyLayers(_) => {
            response.cancel();
            return Err(HttpError::decode_error(format!(
                "response Content-Encoding exceeds maximum of {MAX_ENCODING_LAYERS} stacked layers"
            )));
        }
        ParsedEncodings::Layers(layers) => layers,
    };

    // Skip decompression on known-empty bodies (e.g. Content-Length: 0 or empty buffer).
    let has_transfer_encoding = response.headers.contains("transfer-encoding");
    let known_compressed_len = if has_transfer_encoding {
        None
    } else {
        parse_content_length_header(&response.headers)
    };
    if response.body.is_known_empty() || known_compressed_len == Some(0) {
        return Ok(());
    }

    let upstream = response.body.into_stream();
    let decoded_stream = DecompressStream::with_offload_threshold(
        upstream,
        &layers,
        max_body_bytes,
        max_decompression_ratio,
        DEFAULT_OFFLOAD_THRESHOLD_BYTES,
        known_compressed_len,
    );

    response.headers.remove("content-encoding");
    response.headers.remove("content-length");
    response
        .body
        .replace_with_stream(Box::pin(decoded_stream), max_body_bytes);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
enum DecompressState {
    Inline {
        upstream: Option<BoxByteStream>,
        pipeline: DecompressPipeline,
        upstream_eof: bool,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    },
    Offloaded(OffloadedDecompressor),
    Finished,
}

/// Streaming multi-layer decompression wrapper enforcing `max_body_bytes` and
/// `max_decompression_ratio` per output chunk, offloading large streams to
/// `tokio::task::spawn_blocking` with bounded channel backpressure.
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub struct DecompressStream {
    state: DecompressState,
}

#[cfg(not(target_arch = "wasm32"))]
impl DecompressStream {
    #[doc(hidden)]
    pub fn new(
        upstream: BoxByteStream,
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
    ) -> Self {
        Self::with_offload_threshold(
            upstream,
            layers,
            max_body_bytes,
            max_decompression_ratio,
            DEFAULT_OFFLOAD_THRESHOLD_BYTES,
            None,
        )
    }

    #[doc(hidden)]
    pub fn with_offload_threshold(
        upstream: BoxByteStream,
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    ) -> Self {
        let pipeline = DecompressPipeline::new(layers, max_body_bytes, max_decompression_ratio);
        Self {
            state: DecompressState::Inline {
                upstream: Some(upstream),
                pipeline,
                upstream_eof: false,
                offload_threshold,
                known_compressed_len,
            },
        }
    }

    #[doc(hidden)]
    pub fn is_offloaded(&self) -> bool {
        matches!(self.state, DecompressState::Offloaded(_))
    }

    fn should_promote(
        pipeline: &DecompressPipeline,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    ) -> bool {
        if offload_threshold == usize::MAX {
            return false;
        }
        offload_threshold == 0
            || known_compressed_len.is_some_and(|len| len >= offload_threshold as u64)
            || pipeline.total_in() >= offload_threshold
            || pipeline.total_out() >= offload_threshold
    }

    fn try_promote_to_offloaded(&mut self) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let prev = std::mem::replace(&mut self.state, DecompressState::Finished);
        let DecompressState::Inline {
            upstream,
            pipeline,
            upstream_eof,
            ..
        } = prev
        else {
            self.state = prev;
            return false;
        };
        let offloaded = OffloadedDecompressor::spawn(&handle, pipeline, upstream, upstream_eof);
        self.state = DecompressState::Offloaded(offloaded);
        true
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Stream for DecompressStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.state {
                DecompressState::Finished => return Poll::Ready(None),
                DecompressState::Offloaded(offloaded) => match offloaded.poll_next(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(chunk))) => return Poll::Ready(Some(Ok(chunk))),
                    Poll::Ready(Some(Err(err))) => {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(None) => {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(None);
                    }
                },
                DecompressState::Inline {
                    pipeline,
                    offload_threshold,
                    known_compressed_len,
                    ..
                } => {
                    if Self::should_promote(pipeline, *offload_threshold, *known_compressed_len)
                        && this.try_promote_to_offloaded()
                    {
                        continue;
                    }
                    // Re-borrow after potential promotion check.
                    let DecompressState::Inline {
                        upstream,
                        pipeline,
                        upstream_eof,
                        offload_threshold,
                        ..
                    } = &mut this.state
                    else {
                        continue;
                    };

                    match pipeline.step() {
                        PipelineStep::Output(chunk) => return Poll::Ready(Some(Ok(chunk))),
                        PipelineStep::Eof => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(None);
                        }
                        PipelineStep::Error(err) => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(Some(Err(err)));
                        }
                        PipelineStep::NeedsInput => {}
                    }

                    if *upstream_eof {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(None);
                    }
                    let Some(stream_in) = upstream.as_mut() else {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(None);
                    };
                    match stream_in.as_mut().poll_next(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Ok(chunk))) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            pipeline.push_input(chunk);
                            if *offload_threshold != usize::MAX
                                && pipeline.total_in() >= *offload_threshold
                                && this.try_promote_to_offloaded()
                            {
                                continue;
                            }
                        }
                        Poll::Ready(Some(Err(err))) => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Ready(None) => {
                            *upstream = None;
                            *upstream_eof = true;
                            // Empty wire body: skip decoding without error.
                            if pipeline.total_in() == 0 {
                                this.state = DecompressState::Finished;
                                return Poll::Ready(None);
                            }
                            pipeline.set_eof();
                        }
                    }
                }
            }
        }
    }
}
