//! Transport-agnostic streaming HTTP response decompression (`gzip`, `x-gzip`, `deflate`, `br`).
//!
//! Supports reverse-order stacked RFC 9110 `Content-Encoding` pipelines (up to 4 layers),
//! RFC 1950 zlib + RFC 1951 raw `deflate` fallback, bounded per-poll output chunks for
//! incremental SSE delivery, and streaming zip-bomb protection (`max_body_bytes` and
//! `max_decompression_ratio`).

#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, BufRead, Read};
#[cfg(not(target_arch = "wasm32"))]
use std::pin::Pin;
#[cfg(not(target_arch = "wasm32"))]
use std::task::{Context, Poll};

#[cfg(not(target_arch = "wasm32"))]
use bytes::{Buf, Bytes};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::Stream;

#[cfg(not(target_arch = "wasm32"))]
use crate::body::{BoxByteStream, HttpResponse, parse_content_length_header};
#[cfg(not(target_arch = "wasm32"))]
use crate::config::HttpHeaders;
#[cfg(not(target_arch = "wasm32"))]
use crate::error::HttpError;

/// Default `Accept-Encoding` header value negotiated when `auto_decompress` is enabled.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Maximum number of stacked `Content-Encoding` layers permitted per response.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_ENCODING_LAYERS: usize = 4;

/// Fixed per-poll output chunk size (16 KiB) for bounded streaming decompression.
#[cfg(not(target_arch = "wasm32"))]
const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;

/// Minimum decompressed byte count before applying `max_decompression_ratio` checks,
/// avoiding false positives on tiny legitimate payloads.
#[cfg(not(target_arch = "wasm32"))]
const RATIO_CHECK_MIN_OUTPUT_BYTES: usize = 1024;

/// Maximum initial bytes buffered for `deflate` RFC 1950 -> RFC 1951 fallback probing.
#[cfg(not(target_arch = "wasm32"))]
const DEFLATE_PROBE_BUFFER_LIMIT: usize = 64 * 1024;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncoding {
    Gzip,
    Deflate,
    Brotli,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParsedEncodings {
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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn parse_content_encodings(headers: &HttpHeaders) -> ParsedEncodings {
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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn maybe_decompress_response(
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
    if response.body.is_known_empty()
        || (!has_transfer_encoding && parse_content_length_header(&response.headers) == Some(0))
    {
        return Ok(());
    }

    let upstream = response.body.into_stream();
    let decoded_stream =
        DecompressStream::new(upstream, &layers, max_body_bytes, max_decompression_ratio);

    response.headers.remove("content-encoding");
    response.headers.remove("content-length");
    response
        .body
        .replace_with_stream(Box::pin(decoded_stream), max_body_bytes);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
struct ChunkReader {
    chunks: VecDeque<Bytes>,
    eof: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl ChunkReader {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            eof: false,
        }
    }

    fn from_bytes(data: Bytes, eof: bool) -> Self {
        let mut chunks = VecDeque::new();
        if !data.is_empty() {
            chunks.push_back(data);
        }
        Self { chunks, eof }
    }

    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.chunks.push_back(chunk);
        }
    }

    fn set_eof(&mut self) {
        self.eof = true;
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl BufRead for ChunkReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.chunks.front().is_some_and(Bytes::is_empty) {
            self.chunks.pop_front();
        }
        if let Some(front) = self.chunks.front() {
            Ok(front.as_ref())
        } else if self.eof {
            Ok(&[])
        } else {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    fn consume(&mut self, amt: usize) {
        let mut remaining = amt;
        while remaining > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if remaining >= front.len() {
                remaining -= front.len();
                self.chunks.pop_front();
            } else {
                front.advance(remaining);
                remaining = 0;
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Read for ChunkReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let buf = self.fill_buf()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(dst.len());
        dst[..n].copy_from_slice(&buf[..n]);
        self.consume(n);
        Ok(n)
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum StageRead {
    Data(usize),
    NeedsInput,
    Eof,
    Error(io::Error),
}

#[cfg(not(target_arch = "wasm32"))]
enum DeflateStage {
    ZlibWithFallback {
        decoder: Box<flate2::bufread::ZlibDecoder<ChunkReader>>,
        saved_input: Vec<u8>,
        eof: bool,
        produced_any: bool,
    },
    Raw(Box<flate2::bufread::DeflateDecoder<ChunkReader>>),
}

#[cfg(not(target_arch = "wasm32"))]
impl DeflateStage {
    fn new() -> Self {
        Self::ZlibWithFallback {
            decoder: Box::new(flate2::bufread::ZlibDecoder::new(ChunkReader::new())),
            saved_input: Vec::new(),
            eof: false,
            produced_any: false,
        }
    }

    fn push_input(&mut self, chunk: Bytes) {
        match self {
            Self::ZlibWithFallback {
                decoder,
                saved_input,
                produced_any,
                ..
            } => {
                if !*produced_any
                    && saved_input.len().saturating_add(chunk.len()) <= DEFLATE_PROBE_BUFFER_LIMIT
                {
                    saved_input.extend_from_slice(&chunk);
                }
                decoder.get_mut().push(chunk);
            }
            Self::Raw(decoder) => decoder.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::ZlibWithFallback { decoder, eof, .. } => {
                *eof = true;
                decoder.get_mut().set_eof();
            }
            Self::Raw(decoder) => decoder.get_mut().set_eof(),
        }
    }

    fn read_output(&mut self, out: &mut [u8]) -> StageRead {
        loop {
            match self {
                Self::ZlibWithFallback {
                    decoder,
                    saved_input,
                    eof,
                    produced_any,
                } => match read_ignoring_interrupted(decoder.as_mut(), out) {
                    Ok(n) if n > 0 => {
                        if !*produced_any {
                            *produced_any = true;
                            saved_input.clear();
                            saved_input.shrink_to_fit();
                        }
                        return StageRead::Data(n);
                    }
                    Ok(_) => {
                        if *produced_any || saved_input.is_empty() {
                            return StageRead::Eof;
                        }
                        // Zlib yielded 0 bytes without producing output on non-empty input:
                        // retry with raw RFC 1951 deflate.
                        let raw_bytes = Bytes::from(std::mem::take(saved_input));
                        let was_eof = *eof;
                        *self = Self::Raw(Box::new(flate2::bufread::DeflateDecoder::new(
                            ChunkReader::from_bytes(raw_bytes, was_eof),
                        )));
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return StageRead::NeedsInput;
                    }
                    Err(e) => {
                        if !*produced_any && !saved_input.is_empty() {
                            let raw_bytes = Bytes::from(std::mem::take(saved_input));
                            let was_eof = *eof;
                            *self = Self::Raw(Box::new(flate2::bufread::DeflateDecoder::new(
                                ChunkReader::from_bytes(raw_bytes, was_eof),
                            )));
                            continue;
                        }
                        return StageRead::Error(e);
                    }
                },
                Self::Raw(decoder) => {
                    return map_read_result(read_ignoring_interrupted(decoder.as_mut(), out));
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum DecoderStage {
    Gzip(Box<flate2::bufread::MultiGzDecoder<ChunkReader>>),
    Deflate(DeflateStage),
    Brotli(Box<brotli::Decompressor<ChunkReader>>),
}

#[cfg(not(target_arch = "wasm32"))]
impl DecoderStage {
    fn from_encoding(encoding: ContentEncoding) -> Self {
        match encoding {
            ContentEncoding::Gzip => Self::Gzip(Box::new(flate2::bufread::MultiGzDecoder::new(
                ChunkReader::new(),
            ))),
            ContentEncoding::Deflate => Self::Deflate(DeflateStage::new()),
            ContentEncoding::Brotli => Self::Brotli(Box::new(brotli::Decompressor::new(
                ChunkReader::new(),
                4096,
            ))),
        }
    }

    fn push_input(&mut self, chunk: Bytes) {
        match self {
            Self::Gzip(dec) => dec.get_mut().push(chunk),
            Self::Deflate(stage) => stage.push_input(chunk),
            Self::Brotli(dec) => dec.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::Gzip(dec) => dec.get_mut().set_eof(),
            Self::Deflate(stage) => stage.set_eof(),
            Self::Brotli(dec) => dec.get_mut().set_eof(),
        }
    }

    fn read_output(&mut self, out: &mut [u8]) -> StageRead {
        match self {
            Self::Gzip(dec) => map_read_result(read_ignoring_interrupted(dec.as_mut(), out)),
            Self::Deflate(stage) => stage.read_output(out),
            Self::Brotli(dec) => map_read_result(read_ignoring_interrupted(dec.as_mut(), out)),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_ignoring_interrupted<R: Read>(reader: &mut R, out: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(out) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn map_read_result(res: io::Result<usize>) -> StageRead {
    match res {
        Ok(0) => StageRead::Eof,
        Ok(n) => StageRead::Data(n),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => StageRead::NeedsInput,
        Err(e) => StageRead::Error(e),
    }
}

/// Streaming multi-layer decompression wrapper enforcing `max_body_bytes` and
/// `max_decompression_ratio` per output chunk.
#[cfg(not(target_arch = "wasm32"))]
struct DecompressStream {
    upstream: Option<BoxByteStream>,
    stages: Vec<DecoderStage>,
    stage_eof_propagated: Vec<bool>,
    stage_out_bytes: Vec<usize>,
    scratch: Vec<u8>,
    total_in: usize,
    total_out: usize,
    max_body_bytes: Option<usize>,
    max_decompression_ratio: Option<usize>,
    upstream_eof: bool,
    finished: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl DecompressStream {
    fn new(
        upstream: BoxByteStream,
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
    ) -> Self {
        let stages: Vec<DecoderStage> = layers
            .iter()
            .copied()
            .map(DecoderStage::from_encoding)
            .collect();
        let count = stages.len();
        Self {
            upstream: Some(upstream),
            stages,
            stage_eof_propagated: vec![false; count],
            stage_out_bytes: vec![0; count],
            scratch: vec![0u8; DECOMPRESS_CHUNK_BYTES],
            total_in: 0,
            total_out: 0,
            max_body_bytes: max_body_bytes.filter(|&n| n > 0),
            max_decompression_ratio: max_decompression_ratio.filter(|&n| n > 0),
            upstream_eof: false,
            finished: false,
        }
    }

    fn fail(&mut self, err: HttpError) -> Poll<Option<Result<Bytes, HttpError>>> {
        // Drop upstream immediately to cancel the underlying network stream.
        self.upstream = None;
        self.finished = true;
        Poll::Ready(Some(Err(err)))
    }

    fn check_output_limits(&self, out_bytes: usize, is_final_stage: bool) -> Result<(), HttpError> {
        if let Some(limit) = self.max_body_bytes {
            // Intermediate stages in stacked encodings (e.g. br -> gzip) may include framing
            // overhead slightly above small final limits; cap them safely while enforcing exact
            // `limit` on the final decompressed output.
            let effective_limit = if is_final_stage {
                limit
            } else {
                limit.saturating_add(4096)
            };
            if out_bytes > effective_limit {
                return Err(HttpError::decode_error(format!(
                    "decompressed response body exceeds maximum size of {limit} bytes"
                )));
            }
        }
        if let Some(max_ratio) = self.max_decompression_ratio
            && out_bytes > RATIO_CHECK_MIN_OUTPUT_BYTES
        {
            let allowed = self.total_in.max(1).saturating_mul(max_ratio);
            if out_bytes > allowed {
                return Err(HttpError::decode_error(format!(
                    "decompressed response body exceeds maximum expansion ratio of {max_ratio}x"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Stream for DecompressStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        if this.finished {
            return Poll::Ready(None);
        }

        let last_idx = this.stages.len() - 1;
        loop {
            // 1. Drain the final decompression stage first so output chunks are yielded
            //    incrementally with bounded memory.
            match this.stages[last_idx].read_output(&mut this.scratch) {
                StageRead::Data(n) => {
                    this.total_out = this.total_out.saturating_add(n);
                    this.stage_out_bytes[last_idx] = this.total_out;
                    if let Err(err) = this.check_output_limits(this.total_out, true) {
                        return this.fail(err);
                    }
                    return Poll::Ready(Some(Ok(Bytes::copy_from_slice(&this.scratch[..n]))));
                }
                StageRead::Eof => {
                    this.upstream = None;
                    this.finished = true;
                    return Poll::Ready(None);
                }
                StageRead::Error(err) => {
                    return this.fail(
                        HttpError::decode_error(format!(
                            "failed to decompress response body: {err}"
                        ))
                        .with_cause(err),
                    );
                }
                StageRead::NeedsInput => {}
            }

            // 2. Pump intermediate stages from right to left so downstream stages receive data.
            let mut progressed = false;
            for idx in (0..last_idx).rev() {
                if this.stage_eof_propagated[idx] {
                    continue;
                }
                match this.stages[idx].read_output(&mut this.scratch) {
                    StageRead::Data(n) => {
                        this.stage_out_bytes[idx] = this.stage_out_bytes[idx].saturating_add(n);
                        if let Err(err) = this.check_output_limits(this.stage_out_bytes[idx], false)
                        {
                            return this.fail(err);
                        }
                        let chunk = Bytes::copy_from_slice(&this.scratch[..n]);
                        this.stages[idx + 1].push_input(chunk);
                        progressed = true;
                        break;
                    }
                    StageRead::Eof => {
                        this.stage_eof_propagated[idx] = true;
                        this.stages[idx + 1].set_eof();
                        progressed = true;
                        break;
                    }
                    StageRead::Error(err) => {
                        return this.fail(
                            HttpError::decode_error(format!(
                                "failed to decompress response body: {err}"
                            ))
                            .with_cause(err),
                        );
                    }
                    StageRead::NeedsInput => {}
                }
            }
            if progressed {
                continue;
            }

            // 3. All stages need more input: poll the upstream compressed byte stream.
            if this.upstream_eof {
                this.finished = true;
                return Poll::Ready(None);
            }
            let Some(upstream) = this.upstream.as_mut() else {
                this.finished = true;
                return Poll::Ready(None);
            };
            match upstream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.total_in = this.total_in.saturating_add(chunk.len());
                    this.stages[0].push_input(chunk);
                }
                Poll::Ready(Some(Err(err))) => {
                    return this.fail(err);
                }
                Poll::Ready(None) => {
                    this.upstream = None;
                    this.upstream_eof = true;
                    // Empty wire body: skip decoding without error.
                    if this.total_in == 0 {
                        this.finished = true;
                        return Poll::Ready(None);
                    }
                    this.stages[0].set_eof();
                }
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::error::HttpErrorCode;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use futures_util::{StreamExt, stream};
    use std::io::Write;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn raw_deflate_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
            enc.write_all(data).unwrap();
        }
        out
    }

    fn one_byte_chunks(data: Vec<u8>) -> BoxByteStream {
        Box::pin(stream::iter(
            data.into_iter().map(|b| Ok(Bytes::copy_from_slice(&[b]))),
        ))
    }

    #[test]
    fn parse_content_encodings_handles_reverse_order_identity_and_limits() {
        let mut h = HttpHeaders::new();
        assert_eq!(parse_content_encodings(&h), ParsedEncodings::None);

        h.set("content-encoding", "identity");
        assert_eq!(parse_content_encodings(&h), ParsedEncodings::None);

        h.set("content-encoding", "GZIP, br");
        assert_eq!(
            parse_content_encodings(&h),
            ParsedEncodings::Layers(vec![ContentEncoding::Brotli, ContentEncoding::Gzip])
        );

        h.set("content-encoding", "x-gzip");
        h.append("content-encoding", "deflate");
        assert_eq!(
            parse_content_encodings(&h),
            ParsedEncodings::Layers(vec![ContentEncoding::Deflate, ContentEncoding::Gzip])
        );

        h.set("content-encoding", "gzip, deflate, br, gzip");
        assert!(matches!(
            parse_content_encodings(&h),
            ParsedEncodings::Layers(ref l) if l.len() == 4
        ));

        h.set("content-encoding", "gzip, deflate, br, gzip, br");
        assert_eq!(
            parse_content_encodings(&h),
            ParsedEncodings::TooManyLayers(5)
        );

        h.set("content-encoding", "zstd");
        assert_eq!(parse_content_encodings(&h), ParsedEncodings::Unsupported);
    }

    #[tokio::test]
    async fn streaming_decompress_all_codecs_and_stacked_one_byte_at_a_time() {
        let payload = b"hello cordis-http streaming decompression across 1-byte chunks! ".repeat(8);

        // gzip
        let gz = gzip_bytes(&payload);
        let mut s = DecompressStream::new(
            one_byte_chunks(gz),
            &[ContentEncoding::Gzip],
            Some(1024 * 1024),
            Some(100),
        );
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(out, payload);

        // zlib deflate (RFC 1950)
        let zl = zlib_bytes(&payload);
        let mut s = DecompressStream::new(
            one_byte_chunks(zl),
            &[ContentEncoding::Deflate],
            Some(1024 * 1024),
            Some(100),
        );
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(out, payload);

        // raw deflate (RFC 1951 fallback)
        let raw = raw_deflate_bytes(&payload);
        let mut s = DecompressStream::new(
            one_byte_chunks(raw),
            &[ContentEncoding::Deflate],
            Some(1024 * 1024),
            Some(100),
        );
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(out, payload);

        // brotli
        let br = brotli_bytes(&payload);
        let mut s = DecompressStream::new(
            one_byte_chunks(br),
            &[ContentEncoding::Brotli],
            Some(1024 * 1024),
            Some(100),
        );
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(out, payload);

        // stacked: Content-Encoding: gzip, br -> decode br first, then gzip
        let stacked = brotli_bytes(&gzip_bytes(&payload));
        let mut s = DecompressStream::new(
            one_byte_chunks(stacked),
            &[ContentEncoding::Brotli, ContentEncoding::Gzip],
            Some(1024 * 1024),
            Some(100),
        );
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn zip_bomb_aborts_on_max_body_bytes_and_ratio_cap() {
        // 256 KiB of zeros compresses to ~300 bytes in gzip (~850x ratio).
        let bomb = gzip_bytes(&vec![0u8; 256 * 1024]);

        // 1. Fails fast on max_body_bytes.
        let bomb_for_size = bomb.clone();
        let mut s = DecompressStream::new(
            Box::pin(stream::once(async move { Ok(Bytes::from(bomb_for_size)) })),
            &[ContentEncoding::Gzip],
            Some(32 * 1024),
            None,
        );
        let mut err = None;
        while let Some(item) = s.next().await {
            if let Err(e) = item {
                err = Some(e);
                break;
            }
        }
        let err = err.expect("expected max_body_bytes decode error");
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        // 2. Fails fast on max_decompression_ratio.
        let mut s = DecompressStream::new(
            Box::pin(stream::once(async move { Ok(Bytes::from(bomb)) })),
            &[ContentEncoding::Gzip],
            Some(10 * 1024 * 1024),
            Some(50),
        );
        let mut err = None;
        while let Some(item) = s.next().await {
            if let Err(e) = item {
                err = Some(e);
                break;
            }
        }
        let err = err.expect("expected ratio cap decode error");
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }
}
