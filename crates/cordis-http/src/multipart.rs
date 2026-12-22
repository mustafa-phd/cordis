//! Streaming RFC 7578 `multipart/form-data` request body builder.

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
    format!("----cordis-formdata-{:032x}", u128::from_be_bytes(random))
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
fn generate_boundary() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut seed = [0u8; 24];
    seed[..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..16].copy_from_slice(&h1.finish().to_le_bytes());
    seed[16..24].copy_from_slice(&h2.finish().to_le_bytes());
    let digest = cordis_core::integrity::blake3_hash(&seed);
    let random: [u8; 16] = digest.as_bytes()[..16].try_into().unwrap();
    format!("----cordis-formdata-{:032x}", u128::from_be_bytes(random))
}

enum PartBody {
    Text(String),
    Bytes(Bytes),
    Stream(BoxByteStream),
}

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
    fn new(body: PartBody) -> Self {
        Self {
            filename: None,
            content_type: None,
            body,
        }
    }
    pub fn text(value: impl Into<String>) -> Self {
        Self::new(PartBody::Text(value.into()))
    }
    pub fn bytes(value: impl Into<Bytes>) -> Self {
        Self::new(PartBody::Bytes(value.into()))
    }
    pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(stream: S) -> Self {
        Self::new(PartBody::Stream(Box::pin(stream)))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn file(path: impl AsRef<std::path::Path>) -> Result<Self, HttpError> {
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
            .map_or("application/octet-stream", crate::protocol::guess_mime_type);
        let display_path = path_ref.display().to_string();
        let file_stream = futures_util::stream::unfold(
            (file, vec![0u8; FILE_STREAM_CHUNK_BYTES], display_path),
            |(mut file, mut buf, path_str)| async move {
                match file.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => Some((Ok(Bytes::copy_from_slice(&buf[..n])), (file, buf, path_str))),
                    Err(err) => Some((
                        Err(HttpError::config_error(format!(
                            "failed to read multipart file {path_str}: {err}"
                        ))
                        .with_cause(err)),
                        (file, buf, path_str),
                    )),
                }
            },
        );
        let mut part = Self::stream(file_stream).content_type(guessed_ct);
        if let Some(name) = filename {
            part = part.file_name(name);
        }
        Ok(part)
    }

    pub fn file_name(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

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

    pub fn mime_str(self, content_type: impl Into<String>) -> Self {
        self.content_type(content_type)
    }
}

#[derive(Debug)]
pub struct MultipartForm {
    boundary: String,
    parts: Vec<(String, MultipartPart)>,
}

impl Default for MultipartForm {
    fn default() -> Self {
        Self::new()
    }
}

impl MultipartForm {
    pub fn new() -> Self {
        Self {
            boundary: generate_boundary(),
            parts: Vec::new(),
        }
    }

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

    pub fn boundary(&self) -> &str {
        &self.boundary
    }
    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }
    pub fn text(self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.part(name, MultipartPart::text(value))
    }
    pub fn bytes(self, name: impl Into<String>, value: impl Into<Bytes>) -> Self {
        self.part(name, MultipartPart::bytes(value))
    }
    pub fn part(mut self, name: impl Into<String>, part: MultipartPart) -> Self {
        self.parts.push((name.into(), part));
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn file(
        self,
        name: impl Into<String>,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, HttpError> {
        Ok(self.part(name, MultipartPart::file(path).await?))
    }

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
                if !chunk.is_empty() {
                    return Poll::Ready(Some(Ok(chunk)));
                }
                continue;
            }
            if let Some(stream) = this.current_stream.as_mut() {
                match stream.as_mut().poll_next(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(chunk))) if !chunk.is_empty() => {
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                    Poll::Ready(Some(Ok(_))) => continue,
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
                return Poll::Ready(Some(Ok(Bytes::from(format!("--{}--\r\n", this.boundary)))));
            };
            let escaped_name = escape_form_data(&normalize_linefeeds(&name));
            let mut header = format!(
                "--{}\r\nContent-Disposition: form-data; name=\"{escaped_name}\"",
                this.boundary
            );
            if let Some(ref filename) = part.filename {
                header.push_str(&format!("; filename=\"{}\"", escape_form_data(filename)));
            }
            let ct = part
                .content_type
                .as_deref()
                .map(sanitize_content_type)
                .or(part
                    .filename
                    .is_some()
                    .then_some("application/octet-stream"));
            if let Some(ct) = ct {
                header.push_str(&format!("\r\nContent-Type: {ct}"));
            }
            header.push_str("\r\n\r\n");
            this.queued_chunks.push_back(Bytes::from(header));
            match part.body {
                PartBody::Text(v) => {
                    this.queued_chunks
                        .push_back(Bytes::from(normalize_linefeeds(&v)));
                    this.queued_chunks.push_back(Bytes::from_static(b"\r\n"));
                }
                PartBody::Bytes(b) => {
                    this.queued_chunks.push_back(b);
                    this.queued_chunks.push_back(Bytes::from_static(b"\r\n"));
                }
                PartBody::Stream(s) => this.current_stream = Some(s),
            }
        }
    }
}

#[doc(hidden)]
pub fn is_valid_boundary_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b)
}

#[doc(hidden)]
pub fn sanitize_content_type(content_type: &str) -> &str {
    let trimmed = content_type.trim();
    if trimmed.is_empty() || content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
        "application/octet-stream"
    } else {
        trimmed
    }
}

#[doc(hidden)]
pub fn escape_form_data(value: &str) -> String {
    if !value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'"')) {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len() + 4);
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '"' => out.push_str("%22"),
            other => out.push(other),
        }
    }
    out
}

#[doc(hidden)]
pub fn normalize_linefeeds(value: &str) -> String {
    if !value.bytes().any(|b| b == b'\r' || b == b'\n') {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                out.push_str("\r\n");
                chars.next_if_eq(&'\n');
            }
            '\n' => out.push_str("\r\n"),
            other => out.push(other),
        }
    }
    out
}
