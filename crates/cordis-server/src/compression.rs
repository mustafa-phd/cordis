//! Native dynamic HTTP response compression (`br`, `gzip`, `deflate`) with TypeScript parity.
//!
//! Zero `regex` usage, `#![forbid(unsafe_code)]`, and supports both buffered and incremental
//! streaming compression (flushing per chunk to preserve streaming TTFB).

use std::io::Write;
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream};

use crate::body::{BoxByteStream, Headers};
use crate::error::ServerError;
use crate::protocol::{CompressionConfig, CompressionEncoding};

/// Byte threshold at or above which compression is offloaded to `tokio::task::spawn_blocking`.
pub const ASYNC_COMPRESSION_THRESHOLD: usize = 16 * 1024;

/// Target batch size for coalescing immediately-available stream chunks before flushing.
const STREAM_COALESCE_TARGET: usize = 16 * 1024;

/// Brotli quality level used for dynamic HTTP compression.
const BROTLI_QUALITY: u32 = 4;

/// Brotli sliding-window exponent (`lgwin = 18`, 256 KiB window) to bound per-stream heap usage.
const BROTLI_WINDOW_BITS: u32 = 18;

/// Initial and refill slab capacity for streaming compressor output buffers (64 KiB).
const OUTPUT_SLAB_CAPACITY: usize = 64 * 1024;

/// Minimum remaining slab capacity before reserving a fresh 64 KiB output slab.
const OUTPUT_SLAB_REFILL_THRESHOLD: usize = 4096;

/// Negotiates the best encoding from `preferred` against an `Accept-Encoding` header value
/// following RFC 9110 quality weights (`q=0..=1`), `*` wildcards, and server preference order
/// on equal `q` values.
///
/// Returns `None` if `accept_encoding` is absent/empty or no configured encoding is acceptable.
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

/// Returns `true` if `Cache-Control` contains the `no-transform` directive (case-insensitive).
pub fn has_no_transform(headers: &Headers) -> bool {
    let Some(cc) = headers.get_cow("cache-control") else {
        return false;
    };
    for directive in cc.split(',') {
        let token = directive.split('=').next().unwrap_or("").trim();
        if token.eq_ignore_ascii_case("no-transform") {
            return true;
        }
    }
    false
}

/// Returns `true` if the response status code is eligible for dynamic compression.
///
/// Bypasses `< 200`, `204`, `206`, and `304`.
pub const fn is_compressible_status(status: u16) -> bool {
    status >= 200 && !matches!(status, 204 | 206 | 304)
}

/// Returns `true` if the given `Content-Type` header value is eligible for dynamic compression.
///
/// Always excludes `text/event-stream` (Server-Sent Events).
pub fn is_compressible_content_type(
    content_type: Option<&str>,
    custom_filters: Option<&[String]>,
) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if media_type.is_empty() {
        return false;
    }
    if media_type.eq_ignore_ascii_case("text/event-stream") {
        return false;
    }

    if let Some(filters) = custom_filters {
        return filters
            .iter()
            .any(|rule| matches_mime_rule(media_type, rule));
    }

    default_compressible_mime(media_type)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn matches_mime_rule(media_type: &str, rule: &str) -> bool {
    let rule = rule.trim();
    if rule.is_empty() {
        return false;
    }
    if rule == "*" || rule == "*/*" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix("/*") {
        return starts_with_ignore_ascii_case(media_type, prefix)
            && media_type.as_bytes().get(prefix.len()) == Some(&b'/');
    }
    if rule.starts_with('+') {
        return ends_with_ignore_ascii_case(media_type, rule);
    }
    media_type.eq_ignore_ascii_case(rule)
}

fn default_compressible_mime(mime: &str) -> bool {
    if starts_with_ignore_ascii_case(mime, "text/") {
        return true;
    }
    if ends_with_ignore_ascii_case(mime, "+json")
        || ends_with_ignore_ascii_case(mime, "+xml")
        || ends_with_ignore_ascii_case(mime, "+text")
    {
        return true;
    }
    mime.eq_ignore_ascii_case("application/json")
        || mime.eq_ignore_ascii_case("application/javascript")
        || mime.eq_ignore_ascii_case("application/ecmascript")
        || mime.eq_ignore_ascii_case("application/xml")
        || mime.eq_ignore_ascii_case("application/x-javascript")
        || mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || mime.eq_ignore_ascii_case("application/wasm")
        || mime.eq_ignore_ascii_case("image/x-icon")
        || mime.eq_ignore_ascii_case("image/vnd.microsoft.icon")
}

/// Evaluates whether a response should be dynamically compressed and returns the negotiated
/// [`CompressionEncoding`], if any.
pub fn select_compression(
    config: &CompressionConfig,
    is_head: bool,
    status: u16,
    accept_encoding: Option<&str>,
    response_headers: &Headers,
    known_body_len: Option<u64>,
) -> Option<CompressionEncoding> {
    if !config.enabled || config.encodings.is_empty() || is_head {
        return None;
    }
    if !is_compressible_status(status) {
        return None;
    }
    if let Some(existing_ce) = response_headers.get_cow("content-encoding")
        && !existing_ce.trim().is_empty()
    {
        return None;
    }
    if has_no_transform(response_headers) {
        return None;
    }
    if let Some(len) = known_body_len
        && len < config.threshold as u64
    {
        return None;
    }
    let content_type = response_headers.get_cow("content-type");
    if !is_compressible_content_type(content_type.as_deref(), config.mime_types.as_deref()) {
        return None;
    }
    negotiate_encoding(accept_encoding, &config.encodings)
}

/// Converts a strong `ETag` (`"..."`) to a weak `ETag` (`W/"..."`).
/// Weak ETags (`W/"..."`) and missing ETags are left unchanged.
pub fn weaken_etag(headers: &mut Headers) {
    let weak = headers.get_cow("etag").and_then(|etag| {
        let trimmed = etag.trim();
        trimmed.starts_with('"').then(|| format!("W/{trimmed}"))
    });
    if let Some(weak) = weak {
        headers.set("etag", weak);
    }
}

/// Ensures `Vary` includes `Accept-Encoding` without duplicating existing tokens
/// and without mutating `Vary: *`.
pub fn append_vary_accept_encoding(headers: &mut Headers) {
    let mut tokens: Vec<String> = Vec::new();
    let mut has_accept_encoding = false;
    let mut has_wildcard = false;

    if let Some(vary) = headers.get_cow("vary") {
        for part in vary.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*" {
                has_wildcard = true;
            } else if trimmed.eq_ignore_ascii_case("accept-encoding") {
                has_accept_encoding = true;
            }
            tokens.push(trimmed.to_owned());
        }
    }

    if has_wildcard || has_accept_encoding {
        return;
    }

    tokens.push("Accept-Encoding".to_owned());
    headers.set("vary", tokens.join(", "));
}

/// Mutates response headers for a dynamically compressed response:
/// - strips `Content-Length`
/// - sets `Content-Encoding`
/// - weakens strong `ETag`
/// - appends `Vary: Accept-Encoding` (without duplicating or mutating `Vary: *`)
pub fn apply_compression_headers(headers: &mut Headers, encoding: CompressionEncoding) {
    headers.delete("content-length");
    headers.set("content-encoding", encoding.as_str());
    weaken_etag(headers);
    append_vary_accept_encoding(headers);
}

/// Compresses a complete in-memory byte slice using `encoding`.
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

/// Compresses a complete in-memory payload asynchronously, running inline below
/// [`ASYNC_COMPRESSION_THRESHOLD`] and offloading larger payloads to `tokio::task::spawn_blocking`.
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

struct BytesMutWriter {
    buf: BytesMut,
}

impl BytesMutWriter {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(OUTPUT_SLAB_CAPACITY),
        }
    }

    fn drain(&mut self) -> Bytes {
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
            return Bytes::new();
        }
        self.buf.freeze()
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
            Self::Gzip(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(enc.get_mut().drain())
            }
            Self::Deflate(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(enc.get_mut().drain())
            }
            Self::Brotli(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(enc.get_mut().drain())
            }
        }
    }

    fn write_and_finish(mut self, chunk: &[u8]) -> std::io::Result<Bytes> {
        if !chunk.is_empty() {
            match &mut self {
                Self::Gzip(enc) => enc.write_all(chunk)?,
                Self::Deflate(enc) => enc.write_all(chunk)?,
                Self::Brotli(enc) => enc.write_all(chunk)?,
            }
        }
        self.finish()
    }

    fn finish(self) -> std::io::Result<Bytes> {
        let out = match self {
            Self::Gzip(enc) => enc.finish()?,
            Self::Deflate(enc) => enc.finish()?,
            Self::Brotli(mut enc) => {
                enc.flush()?;
                enc.into_inner()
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

async fn run_stream_write_and_flush(
    mut encoder: StreamingEncoder,
    mut batch: Vec<u8>,
) -> Result<(StreamingEncoder, Vec<u8>, Bytes), ServerError> {
    if batch.len() < ASYNC_COMPRESSION_THRESHOLD {
        let out = encoder
            .write_and_flush(&batch)
            .map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        batch.clear();
        return Ok((encoder, batch, out));
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let (encoder, mut batch, res) = tokio::task::spawn_blocking(move || {
            let res = encoder.write_and_flush(&batch);
            (encoder, batch, res)
        })
        .await
        .map_err(|err| ServerError::internal(format!("compression task failed: {err}")))?;
        batch.clear();
        let out = res.map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        Ok((encoder, batch, out))
    }

    #[cfg(target_arch = "wasm32")]
    {
        let out = encoder
            .write_and_flush(&batch)
            .map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        batch.clear();
        Ok((encoder, batch, out))
    }
}

async fn run_stream_write_and_flush_bytes(
    mut encoder: StreamingEncoder,
    chunk: Bytes,
) -> Result<(StreamingEncoder, Bytes), ServerError> {
    if chunk.len() < ASYNC_COMPRESSION_THRESHOLD {
        let out = encoder
            .write_and_flush(&chunk)
            .map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        return Ok((encoder, out));
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let (encoder, res) = tokio::task::spawn_blocking(move || {
            let res = encoder.write_and_flush(&chunk);
            (encoder, res)
        })
        .await
        .map_err(|err| ServerError::internal(format!("compression task failed: {err}")))?;
        let out = res.map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        Ok((encoder, out))
    }

    #[cfg(target_arch = "wasm32")]
    {
        let out = encoder
            .write_and_flush(&chunk)
            .map_err(|err| ServerError::internal(format!("compression error: {err}")))?;
        Ok((encoder, out))
    }
}

async fn run_stream_finish(
    encoder: StreamingEncoder,
    batch: Vec<u8>,
) -> Result<Bytes, ServerError> {
    if batch.len() < ASYNC_COMPRESSION_THRESHOLD {
        return encoder
            .write_and_finish(&batch)
            .map_err(|err| ServerError::internal(format!("compression finish error: {err}")));
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::task::spawn_blocking(move || encoder.write_and_finish(&batch))
            .await
            .map_err(|err| ServerError::internal(format!("compression task failed: {err}")))?
            .map_err(|err| ServerError::internal(format!("compression finish error: {err}")))
    }

    #[cfg(target_arch = "wasm32")]
    {
        encoder
            .write_and_finish(&batch)
            .map_err(|err| ServerError::internal(format!("compression finish error: {err}")))
    }
}

/// Wraps a [`BoxByteStream`] in an incremental streaming compressor that coalesces
/// immediately-ready small chunks up to 16 KiB, flushes immediately on `Poll::Pending`
/// to preserve streaming TTFB, reuses encoder buffers, and offloads large batches.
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
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if chunk.len() >= STREAM_COALESCE_TARGET {
                        let enc = state.encoder.take()?;
                        match run_stream_write_and_flush_bytes(enc, chunk).await {
                            Ok((enc, out)) => {
                                state.encoder = Some(enc);
                                if !out.is_empty() {
                                    return Some((Ok(out), state));
                                }
                                continue;
                            }
                            Err(err) => {
                                return Some((Err(err), state));
                            }
                        }
                    }

                    state.pending.clear();
                    state.pending.extend_from_slice(&chunk);

                    let outcome = drain_ready_chunks(&mut state.input, &mut state.pending).await;

                    match outcome {
                        DrainOutcome::Error(err) => {
                            state.encoder = None;
                            state.pending.clear();
                            return Some((Err(err), state));
                        }
                        DrainOutcome::Eof => {
                            let enc = state.encoder.take()?;
                            let batch = std::mem::take(&mut state.pending);
                            match run_stream_finish(enc, batch).await {
                                Ok(out) if !out.is_empty() => return Some((Ok(out), state)),
                                Ok(_) => return None,
                                Err(err) => return Some((Err(err), state)),
                            }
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
                                Err(err) => {
                                    return Some((Err(err), state));
                                }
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
                    match run_stream_finish(enc, batch).await {
                        Ok(trailer) if !trailer.is_empty() => {
                            return Some((Ok(trailer), state));
                        }
                        Ok(_) => return None,
                        Err(err) => {
                            return Some((Err(err), state));
                        }
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_content_type_matches_case_insensitively() {
        assert!(is_compressible_content_type(
            Some("TEXT/HTML; charset=UTF-8"),
            None
        ));
        assert!(is_compressible_content_type(
            Some("  Application/Vnd.Api+JSON ; version=1 "),
            None
        ));
        assert!(is_compressible_content_type(Some("image/SVG+XML"), None));
        assert!(!is_compressible_content_type(
            Some("TEXT/EVENT-STREAM"),
            None
        ));
        assert!(!is_compressible_content_type(Some("IMAGE/PNG"), None));

        let custom = vec![
            "TEXT/*".to_owned(),
            "+XML".to_owned(),
            "application/Custom".to_owned(),
        ];
        assert!(is_compressible_content_type(
            Some("text/plain"),
            Some(&custom)
        ));
        assert!(is_compressible_content_type(
            Some("application/atom+xml"),
            Some(&custom)
        ));
        assert!(is_compressible_content_type(
            Some("APPLICATION/CUSTOM; charset=utf-8"),
            Some(&custom)
        ));
        assert!(!is_compressible_content_type(
            Some("application/json"),
            Some(&custom)
        ));
        assert!(!is_compressible_content_type(
            Some("text/event-stream"),
            Some(&custom)
        ));
    }

    #[test]
    fn drain_output_buffer_transfers_vec_ownership_without_copying() {
        let mut writer = BytesMutWriter::new();
        let initial_cap = writer.buf.capacity();
        assert!(initial_cap >= OUTPUT_SLAB_CAPACITY);
        assert!(writer.drain().is_empty());
        assert_eq!(writer.buf.capacity(), initial_cap);

        writer.write_all(b"compressed-payload-bytes").unwrap();
        let original_ptr = writer.buf.as_ptr();

        let drained = writer.drain();
        assert_eq!(drained.as_ref(), b"compressed-payload-bytes");
        assert_eq!(
            drained.as_ptr(),
            original_ptr,
            "BytesMutWriter::drain must freeze the slab slice without copying"
        );
        assert!(writer.buf.is_empty());
        assert!(
            writer.buf.capacity() > 0,
            "BytesMutWriter::drain must retain remaining slab capacity"
        );

        // Drain enough bytes to drop remaining capacity below OUTPUT_SLAB_REFILL_THRESHOLD
        // and verify the slab refills back to at least OUTPUT_SLAB_CAPACITY.
        let fill_len = writer
            .buf
            .capacity()
            .saturating_sub(OUTPUT_SLAB_REFILL_THRESHOLD - 1);
        writer.write_all(&vec![b'x'; fill_len]).unwrap();
        let drained_fill = writer.drain();
        assert_eq!(drained_fill.len(), fill_len);
        assert!(writer.buf.is_empty());
        assert!(
            writer.buf.capacity() >= OUTPUT_SLAB_CAPACITY,
            "expected slab refill to >= {OUTPUT_SLAB_CAPACITY}, got {}",
            writer.buf.capacity()
        );
    }

    #[tokio::test]
    async fn compress_stream_brotli_lgwin_18_roundtrips_multi_chunk_above_256kib() {
        use std::io::Read;

        let chunk_size = 32 * 1024;
        let num_chunks = 10; // 320 KiB > 256 KiB Brotli window
        let mut expected = Vec::with_capacity(chunk_size * num_chunks);
        let mut chunks = Vec::with_capacity(num_chunks);
        for i in 0..num_chunks {
            let mut chunk = Vec::with_capacity(chunk_size);
            for j in 0..chunk_size {
                chunk.push(((i * 31 + j * 17) & 0xff) as u8);
            }
            expected.extend_from_slice(&chunk);
            chunks.push(Ok(Bytes::from(chunk)));
        }

        let input: BoxByteStream = Box::pin(stream::iter(chunks));
        let mut compressed_stream = compress_stream(CompressionEncoding::Br, input);
        let mut compressed = Vec::new();
        let mut yielded_chunks = 0usize;
        while let Some(chunk) = compressed_stream.next().await {
            let bytes = chunk.expect("brotli stream chunk ok");
            if !bytes.is_empty() {
                yielded_chunks += 1;
                compressed.extend_from_slice(&bytes);
            }
        }
        assert!(yielded_chunks >= 2);

        let mut decoded = Vec::new();
        brotli::Decompressor::new(&compressed[..], 4096)
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, expected);
    }

    #[tokio::test]
    async fn compress_stream_bypasses_coalescing_for_large_chunks_and_roundtrips_all_encodings() {
        use std::io::Read;

        let large_a = Bytes::from(vec![b'A'; STREAM_COALESCE_TARGET]);
        let small = Bytes::from_static(b"-middle-small-chunk-");
        let large_b = Bytes::from(vec![b'B'; STREAM_COALESCE_TARGET + 4096]);
        let mut expected = Vec::new();
        expected.extend_from_slice(&large_a);
        expected.extend_from_slice(&small);
        expected.extend_from_slice(&large_b);

        for encoding in [
            CompressionEncoding::Gzip,
            CompressionEncoding::Deflate,
            CompressionEncoding::Br,
        ] {
            let input: BoxByteStream = Box::pin(stream::iter(vec![
                Ok(large_a.clone()),
                Ok(small.clone()),
                Ok(large_b.clone()),
            ]));
            let mut compressed_stream = compress_stream(encoding, input);
            let mut compressed = Vec::new();
            let mut yielded_chunks = 0usize;
            while let Some(chunk) = compressed_stream.next().await {
                let bytes = chunk.expect("compression stream chunk ok");
                if !bytes.is_empty() {
                    yielded_chunks += 1;
                    compressed.extend_from_slice(&bytes);
                }
            }
            assert!(
                yielded_chunks >= 2,
                "expected >= 16 KiB chunks to flush incrementally without waiting for full stream"
            );

            let mut decoded = Vec::new();
            match encoding {
                CompressionEncoding::Gzip => {
                    flate2::read::GzDecoder::new(&compressed[..])
                        .read_to_end(&mut decoded)
                        .unwrap();
                }
                CompressionEncoding::Deflate => {
                    flate2::read::ZlibDecoder::new(&compressed[..])
                        .read_to_end(&mut decoded)
                        .unwrap();
                }
                CompressionEncoding::Br => {
                    brotli::Decompressor::new(&compressed[..], 4096)
                        .read_to_end(&mut decoded)
                        .unwrap();
                }
            }
            assert_eq!(decoded, expected, "round-trip mismatch for {encoding:?}");
        }
    }
}
