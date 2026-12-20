//! Native dynamic HTTP response compression (`br`, `gzip`, `deflate`) with TypeScript parity.
//!
//! Zero `regex` usage, `#![forbid(unsafe_code)]`, and supports both buffered and incremental
//! streaming compression (flushing per chunk to preserve streaming TTFB).

use std::io::Write;

use bytes::Bytes;
use futures_util::{stream, StreamExt};

use crate::body::{BoxByteStream, Headers};
use crate::error::ServerError;
use crate::protocol::{CompressionConfig, CompressionEncoding};

/// Negotiates the best encoding from `preferred` against an `Accept-Encoding` header value
/// following RFC 9110 quality weights (`q=0..=1`), `*` wildcards, and server preference order
/// on equal `q` values.
///
/// Returns `None` if `accept_encoding` is absent/empty or no configured encoding is acceptable.
pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    preferred: &[CompressionEncoding],
) -> Option<CompressionEncoding> {
    let header = accept_encoding?.trim();
    if header.is_empty() || preferred.is_empty() {
        return None;
    }

    let mut explicit: [(Option<f32>, CompressionEncoding); 3] = [
        (None, CompressionEncoding::Br),
        (None, CompressionEncoding::Gzip),
        (None, CompressionEncoding::Deflate),
    ];
    let mut wildcard_q: Option<f32> = None;

    for raw_item in header.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        if coding.is_empty() {
            continue;
        }

        let mut q: f32 = 1.0;
        let mut valid_q = true;
        for param in parts {
            let param = param.trim();
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    match parse_qvalue(v.trim()) {
                        Some(parsed) => q = parsed,
                        None => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            }
        }
        if !valid_q {
            continue;
        }

        if coding == "*" {
            wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.max(q)));
        } else if let Some(enc) = CompressionEncoding::parse(coding) {
            for (slot, candidate) in &mut explicit {
                if *candidate == enc {
                    *slot = Some(slot.map_or(q, |prev| prev.max(q)));
                    break;
                }
            }
        }
    }

    let mut best: Option<(CompressionEncoding, f32)> = None;
    for &enc in preferred {
        let explicit_q = explicit
            .iter()
            .find_map(|(q, c)| (*c == enc).then_some(*q))
            .flatten();
        let q = explicit_q.or(wildcard_q).unwrap_or(0.0);
        if q <= 0.0 {
            continue;
        }
        match best {
            None => best = Some((enc, q)),
            Some((_, best_q)) if q > best_q => best = Some((enc, q)),
            _ => {}
        }
    }

    best.map(|(enc, _)| enc)
}

fn parse_qvalue(raw: &str) -> Option<f32> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    let val: f32 = raw.parse().ok()?;
    if val.is_finite() && (0.0..=1.0).contains(&val) {
        Some(val)
    } else {
        None
    }
}

/// Returns `true` if `Cache-Control` contains the `no-transform` directive (case-insensitive).
pub fn has_no_transform(headers: &Headers) -> bool {
    for (k, v) in headers.iter() {
        if !k.eq_ignore_ascii_case("cache-control") {
            continue;
        }
        for directive in v.split(',') {
            let token = directive.split('=').next().unwrap_or("").trim();
            if token.eq_ignore_ascii_case("no-transform") {
                return true;
            }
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
    let lower = media_type.to_ascii_lowercase();
    if lower == "text/event-stream" {
        return false;
    }

    if let Some(filters) = custom_filters {
        return filters.iter().any(|rule| matches_mime_rule(&lower, rule));
    }

    default_compressible_mime(&lower)
}

fn matches_mime_rule(media_type_lower: &str, rule: &str) -> bool {
    let rule = rule.trim().to_ascii_lowercase();
    if rule.is_empty() {
        return false;
    }
    if rule == "*" || rule == "*/*" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix("/*") {
        return media_type_lower
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'));
    }
    if rule.starts_with('+') {
        return media_type_lower.ends_with(&rule);
    }
    media_type_lower == rule
}

fn default_compressible_mime(mime: &str) -> bool {
    if mime.starts_with("text/") {
        return true;
    }
    if mime.ends_with("+json") || mime.ends_with("+xml") || mime.ends_with("+text") {
        return true;
    }
    matches!(
        mime,
        "application/json"
            | "application/javascript"
            | "application/ecmascript"
            | "application/xml"
            | "application/x-javascript"
            | "application/x-www-form-urlencoded"
            | "application/wasm"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
    )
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
    if let Some(existing_ce) = response_headers.get("content-encoding") {
        if !existing_ce.trim().is_empty() {
            return None;
        }
    }
    if has_no_transform(response_headers) {
        return None;
    }
    if let Some(len) = known_body_len {
        if len < config.threshold as u64 {
            return None;
        }
    }
    let content_type = response_headers.get("content-type");
    if !is_compressible_content_type(content_type.as_deref(), config.mime_types.as_deref()) {
        return None;
    }
    negotiate_encoding(accept_encoding, &config.encodings)
}

/// Converts a strong `ETag` (`"..."`) to a weak `ETag` (`W/"..."`).
/// Weak ETags (`W/"..."`) and missing ETags are left unchanged.
pub fn weaken_etag(headers: &mut Headers) {
    if let Some(etag) = headers.get("etag") {
        let trimmed = etag.trim();
        if trimmed.starts_with('"') {
            headers.set("etag", format!("W/{trimmed}"));
        }
    }
}

/// Ensures `Vary` includes `Accept-Encoding` without duplicating existing tokens
/// and without mutating `Vary: *`.
pub fn append_vary_accept_encoding(headers: &mut Headers) {
    let mut tokens: Vec<String> = Vec::new();
    let mut has_accept_encoding = false;
    let mut has_wildcard = false;

    for (k, v) in headers.iter() {
        if !k.eq_ignore_ascii_case("vary") {
            continue;
        }
        for part in v.split(',') {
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
            let mut enc = brotli::CompressorWriter::new(Vec::new(), 4096, 4, 22);
            enc.write_all(input)?;
            enc.flush()?;
            Ok(enc.into_inner())
        }
    }
}

enum StreamingEncoder {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Deflate(flate2::write::ZlibEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
}

impl StreamingEncoder {
    fn new(encoding: CompressionEncoding) -> Self {
        match encoding {
            CompressionEncoding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            )),
            CompressionEncoding::Deflate => Self::Deflate(flate2::write::ZlibEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            )),
            CompressionEncoding::Br => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                4,
                22,
            ))),
        }
    }

    fn write_and_flush(&mut self, chunk: &[u8]) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Gzip(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(std::mem::take(enc.get_mut()))
            }
            Self::Deflate(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(std::mem::take(enc.get_mut()))
            }
            Self::Brotli(enc) => {
                enc.write_all(chunk)?;
                enc.flush()?;
                Ok(std::mem::take(enc.get_mut()))
            }
        }
    }

    fn finish(self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Gzip(enc) => enc.finish(),
            Self::Deflate(enc) => enc.finish(),
            Self::Brotli(mut enc) => {
                enc.flush()?;
                Ok(enc.into_inner())
            }
        }
    }
}

/// Wraps a [`BoxByteStream`] in an incremental streaming compressor that flushes after
/// each input chunk to preserve streaming TTFB.
pub fn compress_stream(encoding: CompressionEncoding, input: BoxByteStream) -> BoxByteStream {
    struct CompressState {
        input: BoxByteStream,
        encoder: Option<StreamingEncoder>,
    }

    let state = CompressState {
        input,
        encoder: Some(StreamingEncoder::new(encoding)),
    };

    Box::pin(stream::unfold(state, |mut state| async move {
        loop {
            state.encoder.as_ref()?;
            match state.input.next().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let enc = state.encoder.as_mut().unwrap();
                    match enc.write_and_flush(&chunk) {
                        Ok(out) if !out.is_empty() => {
                            return Some((Ok(Bytes::from(out)), state));
                        }
                        Ok(_) => continue,
                        Err(err) => {
                            state.encoder = None;
                            return Some((
                                Err(ServerError::internal(format!("compression error: {err}"))),
                                state,
                            ));
                        }
                    }
                }
                Some(Err(err)) => {
                    state.encoder = None;
                    return Some((Err(err), state));
                }
                None => {
                    let enc = state.encoder.take()?;
                    match enc.finish() {
                        Ok(trailer) if !trailer.is_empty() => {
                            return Some((Ok(Bytes::from(trailer)), state));
                        }
                        Ok(_) => return None,
                        Err(err) => {
                            return Some((
                                Err(ServerError::internal(format!(
                                    "compression finish error: {err}"
                                ))),
                                state,
                            ));
                        }
                    }
                }
            }
        }
    }))
}
