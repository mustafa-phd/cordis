//! Streaming RFC 7578 `multipart/form-data` request body builder (`MultipartForm`, `MultipartPart`).
//!
//! Supports text, `Bytes`, arbitrary `BoxByteStream` parts, and (on non-`wasm32` targets)
//! async streaming file parts without buffering entire files in memory.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;

use crate::body::BoxByteStream;
use crate::error::HttpError;

#[cfg(not(target_arch = "wasm32"))]
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
fn generate_boundary() -> String {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).expect("OS CSPRNG failed while generating multipart boundary");
    let value = u128::from_be_bytes(random);
    format!("----cordis-formdata-{value:032x}")
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
fn generate_boundary() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static WASM_BOUNDARY_COUNTER: AtomicU64 = AtomicU64::new(1);

    let seq = WASM_BOUNDARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let a = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let b = h2.finish();

    let mut seed = [0u8; 24];
    seed[..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..16].copy_from_slice(&a.to_le_bytes());
    seed[16..24].copy_from_slice(&b.to_le_bytes());

    let digest = cordis_core::integrity::blake3_hash(&seed);
    let mut random = [0u8; 16];
    random.copy_from_slice(&digest.as_bytes()[..16]);
    let value = u128::from_be_bytes(random);
    format!("----cordis-formdata-{value:032x}")
}

enum PartBody {
    Text(String),
    Bytes(Bytes),
    Stream(BoxByteStream),
}

/// Single part inside a [`MultipartForm`].
pub struct MultipartPart {
    filename: Option<String>,
    content_type: Option<String>,
    body: PartBody,
}

impl fmt::Debug for MultipartPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.body {
            PartBody::Text(_) => "Text",
            PartBody::Bytes(_) => "Bytes",
            PartBody::Stream(_) => "Stream",
        };
        f.debug_struct("MultipartPart")
            .field("filename", &self.filename)
            .field("content_type", &self.content_type)
            .field("kind", &kind)
            .finish()
    }
}

impl MultipartPart {
    /// Creates a UTF-8 text part.
    pub fn text(value: impl Into<String>) -> Self {
        Self {
            filename: None,
            content_type: None,
            body: PartBody::Text(value.into()),
        }
    }

    /// Creates an in-memory binary part from `Bytes`.
    pub fn bytes(value: impl Into<Bytes>) -> Self {
        Self {
            filename: None,
            content_type: None,
            body: PartBody::Bytes(value.into()),
        }
    }

    /// Creates a streaming binary part from an arbitrary [`Stream`] of byte chunks.
    pub fn stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self {
            filename: None,
            content_type: None,
            body: PartBody::Stream(Box::pin(stream)),
        }
    }

    /// Creates an async streaming file part on non-`wasm32` targets without buffering the file
    /// in memory.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn file(path: impl AsRef<std::path::Path>) -> Result<Self, HttpError> {
        use futures_util::stream;
        use tokio::io::AsyncReadExt;

        let path_ref = path.as_ref();
        let file = tokio::fs::File::open(path_ref).await.map_err(|err| {
            HttpError::config_error(format!(
                "failed to open multipart file {}: {err}",
                path_ref.display()
            ))
            .with_cause(err)
        })?;

        let filename = path_ref
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty());

        let guessed_ct = filename
            .as_deref()
            .map(guess_mime_type)
            .unwrap_or("application/octet-stream");

        let display_path = path_ref.display().to_string();
        let file_stream = stream::unfold(
            (file, vec![0u8; FILE_STREAM_CHUNK_BYTES], display_path),
            |(mut file, mut buf, path_str)| async move {
                match file.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&buf[..n]);
                        Some((Ok(chunk), (file, buf, path_str)))
                    }
                    Err(err) => {
                        let http_err = HttpError::config_error(format!(
                            "failed to read multipart file {path_str}: {err}"
                        ))
                        .with_cause(err);
                        Some((Err(http_err), (file, buf, path_str)))
                    }
                }
            },
        );

        let mut part = Self::stream(file_stream).content_type(guessed_ct);
        if let Some(name) = filename {
            part = part.file_name(name);
        }
        Ok(part)
    }

    /// Attaches a `filename` parameter to this part's `Content-Disposition` header.
    pub fn file_name(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Sets this part's `Content-Type` header, sanitizing control characters by falling back
    /// to `application/octet-stream`.
    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        let raw = content_type.into();
        let sanitized = sanitize_content_type(&raw);
        self.content_type = Some(if sanitized == raw {
            raw
        } else {
            sanitized.to_owned()
        });
        self
    }

    /// Alias for [`Self::content_type`], matching `reqwest::multipart::Part::mime_str`.
    pub fn mime_str(self, content_type: impl Into<String>) -> Self {
        self.content_type(content_type)
    }
}

/// Streaming RFC 7578 `multipart/form-data` builder.
pub struct MultipartForm {
    boundary: String,
    parts: Vec<(String, MultipartPart)>,
}

impl fmt::Debug for MultipartForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultipartForm")
            .field("boundary", &self.boundary)
            .field("parts", &self.parts)
            .finish()
    }
}

impl Default for MultipartForm {
    fn default() -> Self {
        Self::new()
    }
}

impl MultipartForm {
    /// Creates a new [`MultipartForm`] with a randomly generated 128-bit boundary token.
    ///
    /// On native and WASI targets, the boundary is populated directly from the OS CSPRNG
    /// (`getrandom`) and fails closed if entropy is unavailable. On bare `wasm32-unknown-unknown`,
    /// callers requiring cryptographic boundaries should supply an explicit random token via
    /// [`Self::with_boundary`].
    pub fn new() -> Self {
        Self {
            boundary: generate_boundary(),
            parts: Vec::new(),
        }
    }

    /// Creates a new [`MultipartForm`] with an explicit boundary token (validated per RFC 2046).
    pub fn with_boundary(boundary: impl Into<String>) -> Result<Self, HttpError> {
        let boundary = boundary.into();
        if boundary.is_empty()
            || boundary.len() > 70
            || !boundary.bytes().all(is_valid_boundary_byte)
        {
            return Err(HttpError::config_error(
                "invalid multipart boundary token (must be 1..=70 RFC 2046 boundary characters)",
            ));
        }
        Ok(Self {
            boundary,
            parts: Vec::new(),
        })
    }

    /// Returns the boundary token used for this form.
    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    /// Returns the complete `Content-Type` header value (`multipart/form-data; boundary=<token>`).
    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    /// Appends a UTF-8 text field.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.parts.push((name.into(), MultipartPart::text(value)));
        self
    }

    /// Appends an in-memory binary part.
    pub fn bytes(mut self, name: impl Into<String>, value: impl Into<Bytes>) -> Self {
        self.parts.push((name.into(), MultipartPart::bytes(value)));
        self
    }

    /// Appends a custom [`MultipartPart`] (text, bytes, stream, or file).
    pub fn part(mut self, name: impl Into<String>, part: MultipartPart) -> Self {
        self.parts.push((name.into(), part));
        self
    }

    /// Appends an async streaming file part on non-`wasm32` targets.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn file(
        self,
        name: impl Into<String>,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, HttpError> {
        let part = MultipartPart::file(path).await?;
        Ok(self.part(name, part))
    }

    /// Converts this form into a lazy [`BoxByteStream`] that yields MIME frames incrementally
    /// without buffering streaming parts in memory.
    pub fn into_stream(self) -> BoxByteStream {
        Box::pin(MultipartStream {
            boundary: self.boundary,
            pending_parts: self.parts.into(),
            current_stream: None,
            queued_chunks: VecDeque::new(),
            finished: false,
        })
    }
}

struct MultipartStream {
    boundary: String,
    pending_parts: VecDeque<(String, MultipartPart)>,
    current_stream: Option<BoxByteStream>,
    queued_chunks: VecDeque<Bytes>,
    finished: bool,
}

impl Stream for MultipartStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some(chunk) = this.queued_chunks.pop_front() {
                if chunk.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(Ok(chunk)));
            }

            if let Some(stream) = this.current_stream.as_mut() {
                match stream.as_mut().poll_next(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(chunk))) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.current_stream = None;
                        this.pending_parts.clear();
                        this.finished = true;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(None) => {
                        this.current_stream = None;
                        this.queued_chunks.push_back(Bytes::from_static(b"\r\n"));
                        continue;
                    }
                }
            }

            if this.finished {
                return Poll::Ready(None);
            }

            let Some((name, part)) = this.pending_parts.pop_front() else {
                this.finished = true;
                let closing = format!("--{}--\r\n", this.boundary);
                return Poll::Ready(Some(Ok(Bytes::from(closing))));
            };

            let escaped_name = escape_form_data(&normalize_linefeeds(&name));
            let mut header = format!(
                "--{}\r\nContent-Disposition: form-data; name=\"{escaped_name}\"",
                this.boundary
            );
            if let Some(ref filename) = part.filename {
                let escaped_filename = escape_form_data(filename);
                header.push_str(&format!("; filename=\"{escaped_filename}\""));
            }
            let effective_ct = match part.content_type.as_deref() {
                Some(ct) => Some(sanitize_content_type(ct)),
                None if part.filename.is_some() => Some("application/octet-stream"),
                None => None,
            };
            if let Some(ct) = effective_ct {
                header.push_str(&format!("\r\nContent-Type: {ct}"));
            }
            header.push_str("\r\n\r\n");

            this.queued_chunks.push_back(Bytes::from(header));
            match part.body {
                PartBody::Text(value) => {
                    let normalized = normalize_linefeeds(&value);
                    if !normalized.is_empty() {
                        this.queued_chunks.push_back(Bytes::from(normalized));
                    }
                    this.queued_chunks.push_back(Bytes::from_static(b"\r\n"));
                }
                PartBody::Bytes(bytes) => {
                    if !bytes.is_empty() {
                        this.queued_chunks.push_back(bytes);
                    }
                    this.queued_chunks.push_back(Bytes::from_static(b"\r\n"));
                }
                PartBody::Stream(stream) => {
                    this.current_stream = Some(stream);
                }
            }
        }
    }
}

fn is_valid_boundary_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

/// Sanitizes a part `Content-Type` header value, falling back to `application/octet-stream`
/// if empty or containing any control characters (`< 0x20` or `0x7f`).
pub(crate) fn sanitize_content_type(content_type: &str) -> &str {
    let trimmed = content_type.trim();
    if trimmed.is_empty() || content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
        "application/octet-stream"
    } else {
        trimmed
    }
}

/// Escapes `name` and `filename` values per RFC 7578 / WHATWG multipart rules without regex.
pub(crate) fn escape_form_data(value: &str) -> String {
    if !value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'"')) {
        return value.to_owned();
    }
    let mut escaped = String::with_capacity(value.len() + 4);
    for ch in value.chars() {
        match ch {
            '\n' => escaped.push_str("%0A"),
            '\r' => escaped.push_str("%0D"),
            '"' => escaped.push_str("%22"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Normalizes bare `\r` and `\n` line endings to `\r\n` (matching `cordis-server`).
pub(crate) fn normalize_linefeeds(value: &str) -> String {
    if !value.bytes().any(|b| b == b'\r' || b == b'\n') {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push_str("\r\n");
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else if bytes[i] == b'\n' {
            out.push_str("\r\n");
            i += 1;
        } else {
            let ch = value[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn guess_mime_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[test]
    fn escaping_and_content_type_sanitization() {
        assert_eq!(escape_form_data("plain"), "plain");
        assert_eq!(escape_form_data("a\"b\r\nc"), "a%22b%0D%0Ac");
        assert_eq!(normalize_linefeeds("a\nb\rc\r\nd"), "a\r\nb\r\nc\r\nd");

        assert_eq!(sanitize_content_type("image/png"), "image/png");
        assert_eq!(
            sanitize_content_type("text/plain\r\nX-Injected: 1"),
            "application/octet-stream"
        );
        assert_eq!(sanitize_content_type("   "), "application/octet-stream");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn multipart_form_streams_text_bytes_and_stream_parts() {
        let form = MultipartForm::with_boundary("test-boundary-123")
            .unwrap()
            .text("greeting", "hello\nworld")
            .part(
                "file\"1",
                MultipartPart::bytes(Bytes::from_static(b"PNGDATA"))
                    .file_name("pic\"1.png")
                    .content_type("image/png\r\nEvil: 1"),
            )
            .part(
                "streamed",
                MultipartPart::stream(futures_util::stream::iter(vec![
                    Ok(Bytes::from_static(b"chunk1-")),
                    Ok(Bytes::from_static(b"chunk2")),
                ]))
                .file_name("big.bin"),
            );

        assert_eq!(
            form.content_type(),
            "multipart/form-data; boundary=test-boundary-123"
        );

        let mut stream = form.into_stream();
        let mut collected = Vec::new();
        while let Some(chunk) = stream.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        let body = String::from_utf8(collected).unwrap();
        let expected = concat!(
            "--test-boundary-123\r\n",
            "Content-Disposition: form-data; name=\"greeting\"\r\n\r\n",
            "hello\r\nworld\r\n",
            "--test-boundary-123\r\n",
            "Content-Disposition: form-data; name=\"file%221\"; filename=\"pic%221.png\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n",
            "PNGDATA\r\n",
            "--test-boundary-123\r\n",
            "Content-Disposition: form-data; name=\"streamed\"; filename=\"big.bin\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n",
            "chunk1-chunk2\r\n",
            "--test-boundary-123--\r\n",
        );
        assert_eq!(body, expected);
    }

    #[test]
    fn generated_boundaries_are_random_rfc2046_and_unique() {
        use std::collections::HashSet;

        const PREFIX: &str = "----cordis-formdata-";
        const SAMPLE_COUNT: usize = 64;

        let mut seen = HashSet::with_capacity(SAMPLE_COUNT);
        let mut parsed_values = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let form = MultipartForm::new();
            let boundary = form.boundary();

            // 20-byte prefix + 32 lowercase hex characters = 52 ASCII bytes (<= 70 RFC 2046 limit).
            assert_eq!(boundary.len(), 52);
            assert!(boundary.starts_with(PREFIX));
            assert!(boundary.bytes().all(is_valid_boundary_byte));
            assert!(MultipartForm::with_boundary(boundary).is_ok());

            let suffix = &boundary[PREFIX.len()..];
            assert_eq!(suffix.len(), 32);
            assert!(
                suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "expected lowercase hex suffix, got: {suffix}"
            );

            let val = u128::from_str_radix(suffix, 16).expect("valid 128-bit hex suffix");
            assert!(
                seen.insert(boundary.to_owned()),
                "duplicate boundary generated: {boundary}"
            );
            parsed_values.push(val);
        }

        // Verify consecutive boundaries are not sequential (+1) counter increments.
        let sequential_pairs = parsed_values
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert_eq!(
            sequential_pairs, 0,
            "generated multipart boundaries must not be sequential"
        );
    }
}
