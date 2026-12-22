//! Native dynamic HTTP response compression (`br`, `gzip`, `deflate`).

use std::io::Write;
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream};

use crate::body::{BoxByteStream, Headers};
use crate::error::ServerError;
use crate::protocol::{CompressionConfig, CompressionEncoding};

pub const ASYNC_COMPRESSION_THRESHOLD: usize = 16 * 1024;
#[doc(hidden)]
pub const STREAM_COALESCE_TARGET: usize = 16 * 1024;
const BROTLI_QUALITY: u32 = 4;
const BROTLI_WINDOW_BITS: u32 = 18;
#[doc(hidden)]
pub const OUTPUT_SLAB_CAPACITY: usize = 64 * 1024;
#[doc(hidden)]
pub const OUTPUT_SLAB_REFILL_THRESHOLD: usize = 4096;

pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    preferred: &[CompressionEncoding],
) -> Option<CompressionEncoding> {
    if preferred.is_empty() {
        return None;
    }
    let names: Vec<&str> = preferred.iter().map(|e| e.as_str()).collect();
    crate::accept::negotiate_encodings(accept_encoding, &names).and_then(CompressionEncoding::parse)
}

pub fn has_no_transform(headers: &Headers) -> bool {
    headers.get_cow("cache-control").is_some_and(|cc| {
        cc.split(',').any(|d| {
            d.split('=')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("no-transform")
        })
    })
}

pub const fn is_compressible_status(status: u16) -> bool {
    status >= 200 && !matches!(status, 204 | 206 | 304)
}

pub fn is_compressible_content_type(
    content_type: Option<&str>,
    custom_filters: Option<&[String]>,
) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let media = raw.split(';').next().unwrap_or("").trim();
    if media.is_empty() || media.eq_ignore_ascii_case("text/event-stream") {
        return false;
    }
    if let Some(filters) = custom_filters {
        return filters.iter().any(|rule| matches_mime_rule(media, rule));
    }
    default_compressible_mime(media)
}

#[inline]
fn starts_with_ci(h: &str, p: &str) -> bool {
    h.get(..p.len()).is_some_and(|x| x.eq_ignore_ascii_case(p))
}

#[inline]
fn ends_with_ci(h: &str, s: &str) -> bool {
    h.len()
        .checked_sub(s.len())
        .and_then(|i| h.get(i..))
        .is_some_and(|x| x.eq_ignore_ascii_case(s))
}

fn matches_mime_rule(media: &str, rule: &str) -> bool {
    let rule = rule.trim();
    if rule.is_empty() {
        return false;
    }
    if rule == "*" || rule == "*/*" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix("/*") {
        return starts_with_ci(media, prefix) && media.as_bytes().get(prefix.len()) == Some(&b'/');
    }
    if rule.starts_with('+') {
        return ends_with_ci(media, rule);
    }
    media.eq_ignore_ascii_case(rule)
}

fn default_compressible_mime(mime: &str) -> bool {
    starts_with_ci(mime, "text/")
        || ends_with_ci(mime, "+json")
        || ends_with_ci(mime, "+xml")
        || ends_with_ci(mime, "+text")
        || [
            "application/json",
            "application/javascript",
            "application/ecmascript",
            "application/xml",
            "application/x-javascript",
            "application/x-www-form-urlencoded",
            "application/wasm",
            "image/x-icon",
            "image/vnd.microsoft.icon",
        ]
        .iter()
        .any(|m| mime.eq_ignore_ascii_case(m))
}

pub fn select_compression(
    config: &CompressionConfig,
    is_head: bool,
    status: u16,
    accept_encoding: Option<&str>,
    response_headers: &Headers,
    known_body_len: Option<u64>,
) -> Option<CompressionEncoding> {
    if !config.enabled
        || config.encodings.is_empty()
        || is_head
        || !is_compressible_status(status)
        || response_headers
            .get_cow("content-encoding")
            .is_some_and(|ce| !ce.trim().is_empty())
        || has_no_transform(response_headers)
        || known_body_len.is_some_and(|len| len < config.threshold as u64)
    {
        return None;
    }
    let ct = response_headers.get_cow("content-type");
    if !is_compressible_content_type(ct.as_deref(), config.mime_types.as_deref()) {
        return None;
    }
    negotiate_encoding(accept_encoding, &config.encodings)
}

pub fn weaken_etag(headers: &mut Headers) {
    let weak = headers.get_cow("etag").and_then(|etag| {
        let trimmed = etag.trim();
        trimmed.starts_with('"').then(|| format!("W/{trimmed}"))
    });
    if let Some(weak) = weak {
        headers.set("etag", weak);
    }
}

pub fn append_vary_accept_encoding(headers: &mut Headers) {
    let mut tokens = Vec::new();
    let mut skip = false;
    if let Some(vary) = headers.get_cow("vary") {
        for part in vary.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if part == "*" || part.eq_ignore_ascii_case("accept-encoding") {
                skip = true;
            }
            tokens.push(part.to_owned());
        }
    }
    if !skip {
        tokens.push("Accept-Encoding".to_owned());
        headers.set("vary", tokens.join(", "));
    }
}

pub fn apply_compression_headers(headers: &mut Headers, encoding: CompressionEncoding) {
    headers.delete("content-length");
    headers.set("content-encoding", encoding.as_str());
    weaken_etag(headers);
    append_vary_accept_encoding(headers);
}

pub fn compress_bytes(encoding: CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
    match encoding {
        CompressionEncoding::Gzip => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(input)?;
            enc.finish()
        }
        CompressionEncoding::Deflate => {
            let mut enc =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(input)?;
            enc.finish()
        }
        CompressionEncoding::Br => {
            let mut enc =
                brotli::CompressorWriter::new(Vec::new(), 4096, BROTLI_QUALITY, BROTLI_WINDOW_BITS);
            enc.write_all(input)?;
            enc.flush()?;
            Ok(enc.into_inner())
        }
    }
}

pub async fn compress_bytes_async(
    encoding: CompressionEncoding,
    input: impl Into<Bytes>,
) -> std::io::Result<Vec<u8>> {
    let input: Bytes = input.into();
    if input.len() < ASYNC_COMPRESSION_THRESHOLD {
        return compress_bytes(encoding, &input);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::task::spawn_blocking(move || compress_bytes(encoding, &input))
            .await
            .map_err(|err| std::io::Error::other(format!("compression task failed: {err}")))?
    }
    #[cfg(target_arch = "wasm32")]
    {
        compress_bytes(encoding, &input)
    }
}

#[doc(hidden)]
pub struct BytesMutWriter {
    pub buf: BytesMut,
}

impl BytesMutWriter {
    #[doc(hidden)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(OUTPUT_SLAB_CAPACITY),
        }
    }

    #[doc(hidden)]
    pub fn drain(&mut self) -> Bytes {
        if self.buf.is_empty() {
            return Bytes::new();
        }
        let out = self.buf.split().freeze();
        if self.buf.capacity() < OUTPUT_SLAB_REFILL_THRESHOLD {
            self.buf.reserve(OUTPUT_SLAB_CAPACITY);
        }
        out
    }

    fn into_bytes(self) -> Bytes {
        if self.buf.is_empty() {
            Bytes::new()
        } else {
            self.buf.freeze()
        }
    }
}

impl Write for BytesMutWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum StreamingEncoder {
    Gzip(flate2::write::GzEncoder<BytesMutWriter>),
    Deflate(flate2::write::ZlibEncoder<BytesMutWriter>),
    Brotli(Box<brotli::CompressorWriter<BytesMutWriter>>),
}

impl StreamingEncoder {
    fn new(encoding: CompressionEncoding) -> Self {
        match encoding {
            CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(
                BytesMutWriter::new(),
                flate2::Compression::default(),
            )),
            CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(
                BytesMutWriter::new(),
                flate2::Compression::default(),
            )),
            CompressionEncoding::Br => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                BytesMutWriter::new(),
                4096,
                BROTLI_QUALITY,
                BROTLI_WINDOW_BITS,
            ))),
        }
    }

    fn write_and_flush(&mut self, chunk: &[u8]) -> std::io::Result<Bytes> {
        match self {
            Self::Gzip(e) => {
                e.write_all(chunk)?;
                e.flush()?;
                Ok(e.get_mut().drain())
            }
            Self::Deflate(e) => {
                e.write_all(chunk)?;
                e.flush()?;
                Ok(e.get_mut().drain())
            }
            Self::Brotli(e) => {
                e.write_all(chunk)?;
                e.flush()?;
                Ok(e.get_mut().drain())
            }
        }
    }

    fn write_and_finish(mut self, chunk: &[u8]) -> std::io::Result<Bytes> {
        if !chunk.is_empty() {
            match &mut self {
                Self::Gzip(e) => e.write_all(chunk)?,
                Self::Deflate(e) => e.write_all(chunk)?,
                Self::Brotli(e) => e.write_all(chunk)?,
            }
        }
        let out = match self {
            Self::Gzip(e) => e.finish()?,
            Self::Deflate(e) => e.finish()?,
            Self::Brotli(mut e) => {
                e.flush()?;
                e.into_inner()
            }
        };
        Ok(out.into_bytes())
    }
}

enum DrainOutcome {
    Full,
    Pending,
    Eof,
    Error(ServerError),
}

async fn drain_ready_chunks(input: &mut BoxByteStream, pending: &mut Vec<u8>) -> DrainOutcome {
    std::future::poll_fn(|cx| {
        while pending.len() < STREAM_COALESCE_TARGET {
            match input.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        pending.extend_from_slice(&chunk);
                    }
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(DrainOutcome::Error(err)),
                Poll::Ready(None) => return Poll::Ready(DrainOutcome::Eof),
                Poll::Pending => return Poll::Ready(DrainOutcome::Pending),
            }
        }
        Poll::Ready(DrainOutcome::Full)
    })
    .await
}

async fn maybe_offload<T: Send + 'static>(
    len: usize,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ServerError> {
    if len < ASYNC_COMPRESSION_THRESHOLD {
        return Ok(f());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|err| ServerError::internal(format!("compression task failed: {err}")))
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(f())
    }
}

async fn run_stream_write_and_flush(
    mut encoder: StreamingEncoder,
    batch: Vec<u8>,
) -> Result<(StreamingEncoder, Vec<u8>, Bytes), ServerError> {
    let (encoder, mut batch, res) = maybe_offload(batch.len(), move || {
        let res = encoder.write_and_flush(&batch);
        (encoder, batch, res)
    })
    .await?;
    batch.clear();
    let out = res.map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
    Ok((encoder, batch, out))
}

async fn run_stream_write_and_flush_bytes(
    mut encoder: StreamingEncoder,
    chunk: Bytes,
) -> Result<(StreamingEncoder, Bytes), ServerError> {
    let (encoder, res) = maybe_offload(chunk.len(), move || {
        let res = encoder.write_and_flush(&chunk);
        (encoder, res)
    })
    .await?;
    let out = res.map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
    Ok((encoder, out))
}

async fn run_stream_finish(
    encoder: StreamingEncoder,
    batch: Vec<u8>,
) -> Result<Bytes, ServerError> {
    maybe_offload(batch.len(), move || encoder.write_and_finish(&batch))
        .await?
        .map_err(|err| ServerError::internal(format!("compression finish error: {err}")))
}

pub fn compress_stream(encoding: CompressionEncoding, input: BoxByteStream) -> BoxByteStream {
    struct CompressState {
        input: BoxByteStream,
        encoder: Option<StreamingEncoder>,
        pending: Vec<u8>,
    }
    let state = CompressState {
        input,
        encoder: Some(StreamingEncoder::new(encoding)),
        pending: Vec::new(),
    };
    Box::pin(stream::unfold(state, |mut state| async move {
        loop {
            state.encoder.as_ref()?;
            match state.input.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => continue,
                Some(Ok(chunk)) if chunk.len() >= STREAM_COALESCE_TARGET => {
                    let enc = state.encoder.take()?;
                    match run_stream_write_and_flush_bytes(enc, chunk).await {
                        Ok((enc, out)) => {
                            state.encoder = Some(enc);
                            if !out.is_empty() {
                                return Some((Ok(out), state));
                            }
                        }
                        Err(err) => return Some((Err(err), state)),
                    }
                }
                Some(Ok(chunk)) => {
                    state.pending.clear();
                    state.pending.extend_from_slice(&chunk);
                    match drain_ready_chunks(&mut state.input, &mut state.pending).await {
                        DrainOutcome::Error(err) => {
                            state.encoder = None;
                            state.pending.clear();
                            return Some((Err(err), state));
                        }
                        DrainOutcome::Eof => {
                            let enc = state.encoder.take()?;
                            let batch = std::mem::take(&mut state.pending);
                            return match run_stream_finish(enc, batch).await {
                                Ok(out) if !out.is_empty() => Some((Ok(out), state)),
                                Ok(_) => None,
                                Err(err) => Some((Err(err), state)),
                            };
                        }
                        DrainOutcome::Full | DrainOutcome::Pending => {
                            let enc = state.encoder.take()?;
                            let batch = std::mem::take(&mut state.pending);
                            match run_stream_write_and_flush(enc, batch).await {
                                Ok((enc, batch, out)) => {
                                    state.encoder = Some(enc);
                                    state.pending = batch;
                                    if !out.is_empty() {
                                        return Some((Ok(out), state));
                                    }
                                }
                                Err(err) => return Some((Err(err), state)),
                            }
                        }
                    }
                }
                Some(Err(err)) => {
                    state.encoder = None;
                    state.pending.clear();
                    return Some((Err(err), state));
                }
                None => {
                    let enc = state.encoder.take()?;
                    let batch = std::mem::take(&mut state.pending);
                    return match run_stream_finish(enc, batch).await {
                        Ok(trailer) if !trailer.is_empty() => Some((Ok(trailer), state)),
                        Ok(_) => None,
                        Err(err) => Some((Err(err), state)),
                    };
                }
            }
        }
    }))
}
