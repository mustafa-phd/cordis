//! Streaming `multipart/form-data` extractor and buffered `FormData` codec.

use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::StreamExt;
use memchr::memmem::Finder;
use serde::{Deserialize, Serialize};

use crate::body::{BoxByteStream, Headers};
use crate::error::{HttpError, ServerError};

pub const DEFAULT_MULTIPART_MAX_PARTS: usize = 1_000;
pub const DEFAULT_MULTIPART_MAX_FILE_PARTS: usize = 100;
pub const DEFAULT_MULTIPART_MAX_TEXT_FIELDS: usize = 1_000;
pub const DEFAULT_MULTIPART_MAX_HEADER_BYTES: usize = 16_384;
pub const DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES: usize = 1_048_576;
pub const DEFAULT_MULTIPART_MAX_FILE_BYTES: usize = 10 * 1_048_576;
const MAX_BOUNDARY_LWSP_BYTES: usize = 64;

/// Per-part resource limits enforced incrementally by [`Multipart`], serializable via `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MultipartLimits {
    pub max_parts: Option<usize>,
    pub max_file_parts: Option<usize>,
    pub max_text_fields: Option<usize>,
    pub max_header_bytes: Option<usize>,
    pub max_text_field_bytes: Option<usize>,
    pub max_file_bytes: Option<usize>,
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_parts: Some(DEFAULT_MULTIPART_MAX_PARTS),
            max_file_parts: Some(DEFAULT_MULTIPART_MAX_FILE_PARTS),
            max_text_fields: Some(DEFAULT_MULTIPART_MAX_TEXT_FIELDS),
            max_header_bytes: Some(DEFAULT_MULTIPART_MAX_HEADER_BYTES),
            max_text_field_bytes: Some(DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES),
            max_file_bytes: Some(DEFAULT_MULTIPART_MAX_FILE_BYTES),
        }
    }
}

impl MultipartLimits {
    pub const fn unlimited() -> Self {
        Self {
            max_parts: None,
            max_file_parts: None,
            max_text_fields: None,
            max_header_bytes: None,
            max_text_field_bytes: None,
            max_file_bytes: None,
        }
    }
    pub const fn with_max_parts(mut self, v: Option<usize>) -> Self {
        self.max_parts = v;
        self
    }
    pub const fn with_max_file_parts(mut self, v: Option<usize>) -> Self {
        self.max_file_parts = v;
        self
    }
    pub const fn with_max_text_fields(mut self, v: Option<usize>) -> Self {
        self.max_text_fields = v;
        self
    }
    pub const fn with_max_header_bytes(mut self, v: Option<usize>) -> Self {
        self.max_header_bytes = v;
        self
    }
    pub const fn with_max_text_field_bytes(mut self, v: Option<usize>) -> Self {
        self.max_text_field_bytes = v;
        self
    }
    pub const fn with_max_file_bytes(mut self, v: Option<usize>) -> Self {
        self.max_file_bytes = v;
        self
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormEntry {
    Text(String),
    File {
        filename: String,
        content_type: String,
        bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormData {
    fields: Vec<(String, FormEntry)>,
}

impl FormData {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn append_text(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.fields
            .push((name.into(), FormEntry::Text(value.into())));
    }
    pub fn append_file(
        &mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) {
        let raw = content_type.into();
        let sanitized = sanitize_content_type(&raw);
        let content_type = if sanitized == raw {
            raw
        } else {
            sanitized.to_owned()
        };
        self.fields.push((
            name.into(),
            FormEntry::File {
                filename: filename.into(),
                content_type,
                bytes,
            },
        ));
    }
    pub fn get(&self, name: &str) -> Option<&FormEntry> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
    pub fn entries(&self) -> &[(String, FormEntry)] {
        &self.fields
    }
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

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
fn generate_boundary() -> String {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).expect("OS CSPRNG failed while generating multipart boundary");
    format!("----formdata-cordis-{:032x}", u128::from_be_bytes(r))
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
    let r: [u8; 16] = digest.as_bytes()[..16].try_into().unwrap();
    format!("----formdata-cordis-{:032x}", u128::from_be_bytes(r))
}

fn escape_form_data(v: &str) -> String {
    v.replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('"', "%22")
}

#[doc(hidden)]
pub fn normalize_linefeeds(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let (bytes, mut i) = (value.as_bytes(), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.push_str("\r\n");
                i += usize::from(i + 1 < bytes.len() && bytes[i + 1] == b'\n') + 1;
            }
            b'\n' => {
                out.push_str("\r\n");
                i += 1;
            }
            _ => {
                let ch = value[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

pub fn encode_form_data(data: &FormData) -> (String, Vec<u8>) {
    encode_form_data_with_boundary(data, generate_boundary)
}

#[doc(hidden)]
pub fn encode_form_data_with_boundary(
    data: &FormData,
    mut next_boundary: impl FnMut() -> String,
) -> (String, Vec<u8>) {
    enum Entry<'a> {
        Text(String),
        File(&'a str, &'a str, &'a [u8]),
    }
    let prepared: Vec<(&str, Entry<'_>)> = data
        .entries()
        .iter()
        .map(|(n, e)| {
            (
                n.as_str(),
                match e {
                    FormEntry::Text(v) => Entry::Text(normalize_linefeeds(v)),
                    FormEntry::File {
                        filename,
                        content_type,
                        bytes,
                    } => Entry::File(filename, content_type, bytes),
                },
            )
        })
        .collect();

    let boundary = loop {
        let candidate = next_boundary();
        let finder = Finder::new(candidate.as_bytes());
        if !prepared.iter().any(|(_, e)| {
            finder
                .find(match e {
                    Entry::Text(s) => s.as_bytes(),
                    Entry::File(_, _, b) => b,
                })
                .is_some()
        }) {
            break candidate;
        }
    };

    let mut body = Vec::new();
    for (name, entry) in &prepared {
        let en = escape_form_data(&normalize_linefeeds(name));
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{en}\"").as_bytes(),
        );
        match entry {
            Entry::Text(s) => body.extend_from_slice(format!("\r\n\r\n{s}\r\n").as_bytes()),
            Entry::File(fname, ct, bytes) => {
                let ef = escape_form_data(fname);
                let sct = sanitize_content_type(ct);
                body.extend_from_slice(
                    format!("; filename=\"{ef}\"\r\nContent-Type: {sct}\r\n\r\n").as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

pub fn parse_form_data(content_type: &str, body: &[u8]) -> Result<FormData, ServerError> {
    let boundary = extract_boundary(content_type)
        .ok_or_else(|| HttpError::new(400, Some("Missing multipart boundary")))?;
    let delim = format!("--{boundary}").into_bytes();
    let finder = Finder::new(&delim);
    let mut form = FormData::new();
    let Some(first) = finder.find(body) else {
        return Ok(form);
    };
    let mut pos = first + delim.len();
    while pos < body.len() && !body[pos..].starts_with(b"--") {
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }
        let Some((hlen, slen)) = find_header_end(&body[pos..]) else {
            break;
        };
        let header_str = String::from_utf8_lossy(&body[pos..pos + hlen]);
        let start = pos + hlen + slen;
        let Some(next_rel) = finder.find(&body[start..]) else {
            break;
        };
        let raw = &body[start..start + next_rel];
        let part = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        let (mut name, mut filename, mut part_ct) =
            (None, None, "application/octet-stream".to_owned());
        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                if k.eq_ignore_ascii_case("content-disposition") {
                    let cd = parse_content_disposition(v);
                    (name, filename) = (cd.name, cd.file_name);
                } else if k.eq_ignore_ascii_case("content-type") {
                    part_ct = v.trim().to_owned();
                }
            }
        }
        if let Some(n) = name {
            if let Some(f) = filename {
                form.append_file(n, f, part_ct, part.to_vec());
            } else {
                form.append_text(n, String::from_utf8_lossy(part).into_owned());
            }
        }
        pos = start + next_rel + delim.len();
    }
    Ok(form)
}

#[doc(hidden)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ContentDisposition {
    pub name: Option<String>,
    pub file_name: Option<String>,
}

#[doc(hidden)]
pub fn parse_content_disposition(header_val: &str) -> ContentDisposition {
    let (mut name, mut filename, mut filename_star) = (None, None, None);
    for_each_header_param(header_val, |k, v| {
        if k.eq_ignore_ascii_case("name") {
            name = Some(v);
        } else if k.eq_ignore_ascii_case("filename*") {
            if let Some(d) = decode_rfc5987(&v) {
                filename_star = Some(d);
            }
        } else if k.eq_ignore_ascii_case("filename") {
            filename = Some(v);
        }
    });
    ContentDisposition {
        name,
        file_name: filename_star.or(filename),
    }
}

#[doc(hidden)]
pub fn extract_boundary(content_type: &str) -> Option<String> {
    let mut out = None;
    for_each_header_param(content_type, |k, v| {
        if k.eq_ignore_ascii_case("boundary") && !v.is_empty() && out.is_none() {
            out = Some(v);
        }
    });
    out
}

pub(crate) fn extract_multipart_boundary(content_type: &str) -> Result<String, ServerError> {
    let media = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if !media
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("multipart/"))
    {
        return Err(HttpError::new(400, Some("Invalid multipart Content-Type"))
            .with_code("INVALID_MULTIPART")
            .into());
    }
    extract_boundary(content_type).ok_or_else(|| {
        HttpError::new(400, Some("Missing multipart boundary"))
            .with_code("INVALID_MULTIPART")
            .into()
    })
}

fn for_each_header_param(header_val: &str, mut f: impl FnMut(&str, String)) {
    let bytes = header_val.as_bytes();
    let len = bytes.len();
    let Some(first) = memchr::memchr(b';', bytes) else {
        return;
    };
    let mut pos = first + 1;
    while pos < len {
        while pos < len && matches!(bytes[pos], b' ' | b'\t' | b';') {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let ks = pos;
        while pos < len && bytes[pos] != b'=' && bytes[pos] != b';' {
            pos += 1;
        }
        if pos >= len || bytes[pos] == b';' {
            pos = pos.saturating_add(1);
            continue;
        }
        let key = header_val[ks..pos].trim();
        pos += 1;
        while pos < len && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        let val = if pos < len && bytes[pos] == b'"' {
            pos += 1;
            let (mut unescaped, mut seg) = (String::new(), pos);
            while pos < len {
                match bytes[pos] {
                    b'\\' if pos + 1 < len => {
                        unescaped.push_str(&header_val[seg..pos]);
                        pos += 1;
                        let ch = header_val[pos..].chars().next().unwrap();
                        unescaped.push(ch);
                        pos += ch.len_utf8();
                        seg = pos;
                    }
                    b'"' => {
                        unescaped.push_str(&header_val[seg..pos]);
                        pos += 1;
                        seg = pos;
                        break;
                    }
                    _ => pos += 1,
                }
            }
            if seg < pos {
                unescaped.push_str(&header_val[seg..pos]);
            }
            pos = memchr::memchr(b';', &bytes[pos..]).map_or(len, |s| pos + s + 1);
            unescaped
        } else {
            let vs = pos;
            if let Some(s) = memchr::memchr(b';', &bytes[pos..]) {
                let raw = header_val[vs..pos + s].trim().to_owned();
                pos += s + 1;
                raw
            } else {
                pos = len;
                header_val[vs..len].trim().to_owned()
            }
        };
        if !key.is_empty() {
            f(key, val);
        }
    }
}

fn decode_rfc5987(raw: &str) -> Option<String> {
    let (charset, rest) = raw.split_once('\'')?;
    let (_, encoded) = rest.split_once('\'')?;
    let bytes = crate::http_util::decode_percent_bytes_lenient(encoded, false);
    if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("utf8") {
        String::from_utf8(bytes.into_owned()).ok()
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        Some(bytes.iter().copied().map(char::from).collect())
    } else {
        None
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if buf.starts_with(b"\n") {
        return Some((0, 1));
    }
    match (
        memchr::memmem::find(buf, b"\r\n\r\n"),
        memchr::memmem::find(buf, b"\n\n"),
    ) {
        (Some(a), Some(b)) => Some(if a <= b { (a, 4) } else { (b, 2) }),
        (Some(a), None) => Some((a, 4)),
        (None, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Preamble,
    ReadyForNextPart,
    ReadingFieldBody,
    Finished,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryAfter {
    NextPart(usize),
    Closing(usize),
    NeedMore,
    FalseMatch,
}

fn classify_after_delimiter(tail: &[u8]) -> BoundaryAfter {
    if tail.is_empty() {
        return BoundaryAfter::NeedMore;
    }
    if tail[0] == b'-' {
        return if tail.len() < 2 {
            BoundaryAfter::NeedMore
        } else if tail[1] == b'-' {
            BoundaryAfter::Closing(2)
        } else {
            BoundaryAfter::FalseMatch
        };
    }
    let mut i = 0;
    while i < tail.len() && matches!(tail[i], b' ' | b'\t') {
        i += 1;
        if i > MAX_BOUNDARY_LWSP_BYTES {
            return BoundaryAfter::FalseMatch;
        }
    }
    if i == tail.len() {
        return BoundaryAfter::NeedMore;
    }
    match tail[i] {
        b'\n' => BoundaryAfter::NextPart(i + 1),
        b'\r' if i + 1 >= tail.len() => BoundaryAfter::NeedMore,
        b'\r' if tail[i + 1] == b'\n' => BoundaryAfter::NextPart(i + 2),
        _ => BoundaryAfter::FalseMatch,
    }
}

/// Incremental, bounded-memory `multipart/form-data` streaming extractor.
pub struct Multipart {
    stream: Option<BoxByteStream>,
    buf: BytesMut,
    delimiter_len: usize,
    delim_finder: Finder<'static>,
    limits: MultipartLimits,
    state: ParserState,
    scan_offset: usize,
    parts_count: usize,
    file_parts_count: usize,
    text_fields_count: usize,
    active_field_bytes: usize,
    active_field_limit: Option<usize>,
    active_field_is_file: bool,
}

impl Multipart {
    pub fn from_content_type(
        content_type: &str,
        stream: BoxByteStream,
        limits: MultipartLimits,
    ) -> Result<Self, ServerError> {
        let boundary = extract_multipart_boundary(content_type)?;
        Self::from_stream(stream, boundary, limits)
    }

    pub fn from_stream(
        stream: BoxByteStream,
        boundary: impl AsRef<str>,
        limits: MultipartLimits,
    ) -> Result<Self, ServerError> {
        let boundary = boundary.as_ref();
        if boundary.is_empty() {
            return Err(HttpError::new(400, Some("Missing multipart boundary"))
                .with_code("INVALID_MULTIPART")
                .into());
        }
        let delim = format!("--{boundary}").into_bytes();
        let delimiter_len = delim.len();
        Ok(Self {
            stream: Some(stream),
            buf: BytesMut::new(),
            delimiter_len,
            delim_finder: Finder::new(&delim).into_owned(),
            limits,
            state: ParserState::Preamble,
            scan_offset: 0,
            parts_count: 0,
            file_parts_count: 0,
            text_fields_count: 0,
            active_field_bytes: 0,
            active_field_limit: None,
            active_field_is_file: false,
        })
    }

    pub const fn limits(&self) -> MultipartLimits {
        self.limits
    }

    fn fail(&mut self, err: HttpError) -> ServerError {
        self.stream = None;
        self.buf.clear();
        self.state = ParserState::Failed;
        err.into()
    }

    async fn pull_chunk(&mut self) -> Result<bool, ServerError> {
        loop {
            let Some(stream) = self.stream.as_mut() else {
                return Ok(false);
            };
            match stream.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => continue,
                Some(Ok(chunk)) => {
                    self.buf.extend_from_slice(&chunk);
                    return Ok(true);
                }
                Some(Err(err)) => {
                    self.stream = None;
                    self.buf.clear();
                    self.state = ParserState::Failed;
                    return Err(err);
                }
                None => {
                    self.stream = None;
                    return Ok(false);
                }
            }
        }
    }

    async fn skip_preamble(&mut self) -> Result<(), ServerError> {
        let keep_tail = self.delimiter_len.saturating_sub(1);
        loop {
            if let Some(rel) = self.delim_finder.find(&self.buf[self.scan_offset..]) {
                let dpos = self.scan_offset + rel;
                if dpos > 0 {
                    self.buf.advance(dpos);
                }
                self.scan_offset = 0;
                loop {
                    match classify_after_delimiter(&self.buf[self.delimiter_len..]) {
                        BoundaryAfter::NextPart(c) => {
                            self.buf.advance(self.delimiter_len + c);
                            self.state = ParserState::ReadyForNextPart;
                            return Ok(());
                        }
                        BoundaryAfter::Closing(_) => {
                            self.stream = None;
                            self.buf.clear();
                            self.state = ParserState::Finished;
                            return Ok(());
                        }
                        BoundaryAfter::FalseMatch => {
                            self.buf.advance(1);
                            self.scan_offset = 0;
                            break;
                        }
                        BoundaryAfter::NeedMore => {
                            if !self.pull_chunk().await? {
                                self.stream = None;
                                self.buf.clear();
                                self.state = ParserState::Finished;
                                return Ok(());
                            }
                        }
                    }
                }
            } else {
                if self.buf.len() > keep_tail {
                    let discard = self.buf.len() - keep_tail;
                    self.buf.advance(discard);
                }
                let prev = self.buf.len();
                if !self.pull_chunk().await? {
                    self.buf.clear();
                    self.state = ParserState::Finished;
                    return Ok(());
                }
                self.scan_offset = prev.saturating_sub(keep_tail);
            }
        }
    }

    pub async fn next_field(&mut self) -> Result<Option<MultipartField<'_>>, ServerError> {
        if self.state == ParserState::ReadingFieldBody {
            while self.read_field_chunk().await?.is_some() {}
        }
        if self.state == ParserState::Preamble {
            self.skip_preamble().await?;
        }
        match self.state {
            ParserState::Finished | ParserState::Failed => return Ok(None),
            ParserState::ReadyForNextPart => {}
            _ => unreachable!(),
        }

        let (hlen, slen) = loop {
            if let Some((h, s)) = find_header_end(&self.buf) {
                if self.limits.max_header_bytes.is_some_and(|m| h > m) {
                    return Err(self.fail(
                        HttpError::new(413, Some("Multipart part headers too large"))
                            .with_code("MULTIPART_HEADER_TOO_LARGE"),
                    ));
                }
                break (h, s);
            }
            if self
                .limits
                .max_header_bytes
                .is_some_and(|m| self.buf.len() > m + 4)
            {
                return Err(self.fail(
                    HttpError::new(413, Some("Multipart part headers too large"))
                        .with_code("MULTIPART_HEADER_TOO_LARGE"),
                ));
            }
            if !self.pull_chunk().await? {
                return Err(self.fail(
                    HttpError::new(400, Some("Unexpected EOF in multipart headers"))
                        .with_code("INVALID_MULTIPART"),
                ));
            }
        };

        let header_bytes = self.buf.split_to(hlen);
        self.buf.advance(slen);
        let (mut headers, mut name, mut file_name, mut content_type) =
            (Headers::new(), None, None, None);
        for line in String::from_utf8_lossy(&header_bytes).lines() {
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if !k.is_empty() {
                    headers.append(k, v);
                }
                if k.eq_ignore_ascii_case("content-disposition") {
                    let cd = parse_content_disposition(v);
                    (name, file_name) = (cd.name, cd.file_name);
                } else if k.eq_ignore_ascii_case("content-type") {
                    content_type = Some(v.to_owned());
                }
            }
        }

        self.parts_count += 1;
        if self.limits.max_parts.is_some_and(|m| self.parts_count > m) {
            return Err(self.fail(
                HttpError::new(413, Some("Too many multipart parts"))
                    .with_code("MULTIPART_TOO_MANY_PARTS"),
            ));
        }

        let is_file = file_name.is_some();
        if is_file {
            self.file_parts_count += 1;
            if self
                .limits
                .max_file_parts
                .is_some_and(|m| self.file_parts_count > m)
            {
                return Err(self.fail(
                    HttpError::new(413, Some("Too many multipart file parts"))
                        .with_code("MULTIPART_TOO_MANY_FILES"),
                ));
            }
            self.active_field_limit = self.limits.max_file_bytes;
        } else {
            self.text_fields_count += 1;
            if self
                .limits
                .max_text_fields
                .is_some_and(|m| self.text_fields_count > m)
            {
                return Err(self.fail(
                    HttpError::new(413, Some("Too many multipart text fields"))
                        .with_code("MULTIPART_TOO_MANY_FIELDS"),
                ));
            }
            self.active_field_limit = self.limits.max_text_field_bytes;
        }

        self.active_field_bytes = 0;
        self.active_field_is_file = is_file;
        self.scan_offset = 0;
        self.state = ParserState::ReadingFieldBody;

        Ok(Some(MultipartField {
            multipart: self,
            name,
            file_name,
            content_type,
            headers,
        }))
    }

    fn record_field_bytes(&mut self, len: usize) -> Result<(), ServerError> {
        let next = self.active_field_bytes.saturating_add(len);
        if self.active_field_limit.is_some_and(|m| next > m) {
            let (msg, code) = if self.active_field_is_file {
                (
                    "Multipart file exceeds size limit",
                    "MULTIPART_FILE_TOO_LARGE",
                )
            } else {
                (
                    "Multipart field exceeds size limit",
                    "MULTIPART_FIELD_TOO_LARGE",
                )
            };
            return Err(self.fail(HttpError::new(413, Some(msg)).with_code(code)));
        }
        self.active_field_bytes = next;
        Ok(())
    }

    async fn read_field_chunk(&mut self) -> Result<Option<Bytes>, ServerError> {
        if self.state != ParserState::ReadingFieldBody {
            return Ok(None);
        }
        let lookahead = self.delimiter_len + 2;
        let overlap = self.delimiter_len.saturating_sub(1);
        loop {
            if let Some(rel) = self.delim_finder.find(&self.buf[self.scan_offset..]) {
                let dpos = self.scan_offset + rel;
                let data_end = if dpos >= 2 && &self.buf[dpos - 2..dpos] == b"\r\n" {
                    dpos - 2
                } else if dpos >= 1 && self.buf[dpos - 1] == b'\n' {
                    dpos - 1
                } else if dpos == 0 && self.active_field_bytes == 0 {
                    0
                } else {
                    self.scan_offset = dpos + 1;
                    continue;
                };
                let after = dpos + self.delimiter_len;
                match classify_after_delimiter(&self.buf[after..]) {
                    BoundaryAfter::NextPart(c) => {
                        let chunk = if data_end > 0 {
                            self.record_field_bytes(data_end)?;
                            Some(self.buf.split_to(data_end).freeze())
                        } else {
                            None
                        };
                        self.buf.advance((after - data_end) + c);
                        self.scan_offset = 0;
                        self.state = ParserState::ReadyForNextPart;
                        return Ok(chunk);
                    }
                    BoundaryAfter::Closing(_) => {
                        let chunk = if data_end > 0 {
                            self.record_field_bytes(data_end)?;
                            Some(self.buf.split_to(data_end).freeze())
                        } else {
                            None
                        };
                        self.stream = None;
                        self.buf.clear();
                        self.scan_offset = 0;
                        self.state = ParserState::Finished;
                        return Ok(chunk);
                    }
                    BoundaryAfter::FalseMatch => {
                        self.scan_offset = dpos + 1;
                    }
                    BoundaryAfter::NeedMore => {
                        if data_end > 0 {
                            self.record_field_bytes(data_end)?;
                            let chunk = self.buf.split_to(data_end).freeze();
                            self.scan_offset = 0;
                            return Ok(Some(chunk));
                        }
                        if !self.pull_chunk().await? {
                            return Err(self.fail(
                                HttpError::new(400, Some("Unexpected EOF in multipart body"))
                                    .with_code("INVALID_MULTIPART"),
                            ));
                        }
                        self.scan_offset = 0;
                    }
                }
            } else if self.buf.len() > lookahead {
                let emit = self.buf.len() - lookahead;
                self.record_field_bytes(emit)?;
                let chunk = self.buf.split_to(emit).freeze();
                self.scan_offset = self.buf.len().saturating_sub(overlap);
                return Ok(Some(chunk));
            } else {
                let prev = self.buf.len();
                if !self.pull_chunk().await? {
                    return Err(self.fail(
                        HttpError::new(400, Some("Unexpected EOF in multipart body"))
                            .with_code("INVALID_MULTIPART"),
                    ));
                }
                self.scan_offset = prev.saturating_sub(overlap);
            }
        }
    }
}

pub struct MultipartField<'a> {
    multipart: &'a mut Multipart,
    name: Option<String>,
    file_name: Option<String>,
    content_type: Option<String>,
    headers: Headers,
}

impl MultipartField<'_> {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    pub fn headers(&self) -> &Headers {
        &self.headers
    }
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, ServerError> {
        self.multipart.read_field_chunk().await
    }
    pub async fn bytes(mut self) -> Result<Bytes, ServerError> {
        let Some(first) = self.chunk().await? else {
            return Ok(Bytes::new());
        };
        let Some(second) = self.chunk().await? else {
            return Ok(first);
        };
        let mut buf = BytesMut::with_capacity(first.len() + second.len());
        buf.extend_from_slice(&first);
        buf.extend_from_slice(&second);
        while let Some(chunk) = self.chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(buf.freeze())
    }
    pub async fn text(self) -> Result<String, ServerError> {
        String::from_utf8(self.bytes().await?.to_vec()).map_err(|_| {
            HttpError::new(400, Some("Invalid UTF-8 in multipart field"))
                .with_code("INVALID_MULTIPART")
                .into()
        })
    }
}
