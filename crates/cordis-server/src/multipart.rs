//! Streaming `multipart/form-data` extractor (`Multipart`, `MultipartField`, `MultipartLimits`)
//! and buffered Fetch-compatible `FormData` / `FormEntry` encoding and parsing.

use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::StreamExt;
use memchr::memmem::Finder;
use serde::{Deserialize, Serialize};

use crate::body::{BoxByteStream, Headers};
use crate::error::{HttpError, ServerError};

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
fn generate_boundary() -> String {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).expect("OS CSPRNG failed while generating multipart boundary");
    let value = u128::from_be_bytes(random);
    format!("----formdata-cordis-{value:032x}")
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
    format!("----formdata-cordis-{value:032x}")
}

/// Default maximum total number of parts (text fields + file parts) in a multipart stream.
pub const DEFAULT_MULTIPART_MAX_PARTS: usize = 1_000;

/// Default maximum number of file parts in a multipart stream.
pub const DEFAULT_MULTIPART_MAX_FILE_PARTS: usize = 100;

/// Default maximum number of non-file text fields in a multipart stream.
pub const DEFAULT_MULTIPART_MAX_TEXT_FIELDS: usize = 1_000;

/// Default maximum header bytes per multipart part (`16 KiB`).
pub const DEFAULT_MULTIPART_MAX_HEADER_BYTES: usize = 16_384;

/// Default maximum body bytes per non-file text field (`1 MiB`).
pub const DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES: usize = 1_048_576;

/// Default maximum body bytes per file part (`10 MiB`).
pub const DEFAULT_MULTIPART_MAX_FILE_BYTES: usize = 10 * 1_048_576;

/// Maximum transport padding (LWSP) bytes accepted after a boundary delimiter before CRLF/LF.
const MAX_BOUNDARY_LWSP_BYTES: usize = 64;

/// Per-part resource limits enforced incrementally by [`Multipart`], serializable via `postcard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MultipartLimits {
    /// Maximum total number of parts (text fields + file parts). `None` disables this cap.
    pub max_parts: Option<usize>,
    /// Maximum number of file parts (parts with a `filename` / `filename*`). `None` disables this cap.
    pub max_file_parts: Option<usize>,
    /// Maximum number of text fields (parts without a filename). `None` disables this cap.
    pub max_text_fields: Option<usize>,
    /// Maximum header bytes per part (excluding the terminating `\r\n\r\n` or `\n\n`). `None` disables this cap.
    pub max_header_bytes: Option<usize>,
    /// Maximum body bytes per text field. `None` disables this cap.
    pub max_text_field_bytes: Option<usize>,
    /// Maximum body bytes per file part. `None` disables this cap.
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
    /// Creates [`MultipartLimits`] with all per-part caps disabled (`None`).
    ///
    /// Note that the request's [`crate::BodyLimit`] still applies unless overridden on the route.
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

    /// Sets the maximum total number of parts.
    pub const fn with_max_parts(mut self, max_parts: Option<usize>) -> Self {
        self.max_parts = max_parts;
        self
    }

    /// Sets the maximum number of file parts.
    pub const fn with_max_file_parts(mut self, max_file_parts: Option<usize>) -> Self {
        self.max_file_parts = max_file_parts;
        self
    }

    /// Sets the maximum number of text fields.
    pub const fn with_max_text_fields(mut self, max_text_fields: Option<usize>) -> Self {
        self.max_text_fields = max_text_fields;
        self
    }

    /// Sets the maximum header bytes per part.
    pub const fn with_max_header_bytes(mut self, max_header_bytes: Option<usize>) -> Self {
        self.max_header_bytes = max_header_bytes;
        self
    }

    /// Sets the maximum body bytes per text field.
    pub const fn with_max_text_field_bytes(mut self, max_text_field_bytes: Option<usize>) -> Self {
        self.max_text_field_bytes = max_text_field_bytes;
        self
    }

    /// Sets the maximum body bytes per file part.
    pub const fn with_max_file_bytes(mut self, max_file_bytes: Option<usize>) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Serializes these limits to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`MultipartLimits`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Entry stored inside a [`FormData`] payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormEntry {
    /// UTF-8 text field.
    Text(String),
    /// Binary file entry (preserving empty filenames).
    File {
        filename: String,
        content_type: String,
        bytes: Vec<u8>,
    },
}

/// Multipart form-data container matching Fetch `FormData`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormData {
    fields: Vec<(String, FormEntry)>,
}

impl FormData {
    /// Creates an empty [`FormData`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a text field.
    pub fn append_text(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.fields
            .push((name.into(), FormEntry::Text(value.into())));
    }

    /// Appends a file field (filename may be empty).
    pub fn append_file(
        &mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) {
        let raw_ct = content_type.into();
        let sanitized = sanitize_content_type(&raw_ct);
        let ct = if sanitized == raw_ct {
            raw_ct
        } else {
            sanitized.to_owned()
        };
        self.fields.push((
            name.into(),
            FormEntry::File {
                filename: filename.into(),
                content_type: ct,
                bytes,
            },
        ));
    }

    /// Returns the first entry matching `name`.
    pub fn get(&self, name: &str) -> Option<&FormEntry> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// Returns all entries.
    pub fn entries(&self) -> &[(String, FormEntry)] {
        &self.fields
    }
}

pub(crate) fn sanitize_content_type(content_type: &str) -> &str {
    let trimmed = content_type.trim();
    if trimmed.is_empty() || content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
        "application/octet-stream"
    } else {
        trimmed
    }
}

fn escape_form_data(value: &str) -> String {
    value
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('"', "%22")
}

fn normalize_linefeeds(value: &str) -> String {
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

enum PreparedEntry<'a> {
    Text(String),
    File {
        filename: &'a str,
        content_type: &'a str,
        bytes: &'a [u8],
    },
}

impl PreparedEntry<'_> {
    fn payload_bytes(&self) -> &[u8] {
        match self {
            Self::Text(normalized) => normalized.as_bytes(),
            Self::File { bytes, .. } => bytes,
        }
    }
}

/// Encodes [`FormData`] as `multipart/form-data`, returning `(content_type, body_bytes)`.
pub fn encode_form_data(data: &FormData) -> (String, Vec<u8>) {
    encode_form_data_with_boundary(data, generate_boundary)
}

fn encode_form_data_with_boundary(
    data: &FormData,
    mut next_boundary: impl FnMut() -> String,
) -> (String, Vec<u8>) {
    let prepared: Vec<(&str, PreparedEntry<'_>)> = data
        .entries()
        .iter()
        .map(|(name, entry)| {
            let prepared_entry = match entry {
                FormEntry::Text(value) => PreparedEntry::Text(normalize_linefeeds(value)),
                FormEntry::File {
                    filename,
                    content_type,
                    bytes,
                } => PreparedEntry::File {
                    filename,
                    content_type,
                    bytes,
                },
            };
            (name.as_str(), prepared_entry)
        })
        .collect();

    let boundary = loop {
        let candidate = next_boundary();
        let finder = Finder::new(candidate.as_bytes());
        let collides = prepared
            .iter()
            .any(|(_, entry)| finder.find(entry.payload_bytes()).is_some());
        if !collides {
            break candidate;
        }
    };

    let mut body = Vec::new();
    for (name, entry) in &prepared {
        let escaped_name = escape_form_data(&normalize_linefeeds(name));
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{escaped_name}\"")
                .as_bytes(),
        );
        match entry {
            PreparedEntry::Text(normalized) => {
                body.extend_from_slice(format!("\r\n\r\n{normalized}\r\n").as_bytes());
            }
            PreparedEntry::File {
                filename,
                content_type,
                bytes,
            } => {
                let escaped_filename = escape_form_data(filename);
                let ct = sanitize_content_type(content_type);
                body.extend_from_slice(
                    format!("; filename=\"{escaped_filename}\"\r\nContent-Type: {ct}\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Parses a `multipart/form-data` body given its `Content-Type` header.
pub fn parse_form_data(content_type: &str, body: &[u8]) -> Result<FormData, ServerError> {
    let boundary = extract_boundary(content_type)
        .ok_or_else(|| HttpError::new(400, Some("Missing multipart boundary")))?;
    let delimiter = format!("--{boundary}").into_bytes();
    let delim_finder = Finder::new(&delimiter);
    let mut form = FormData::new();

    let mut pos = match delim_finder.find(body) {
        Some(idx) => idx + delimiter.len(),
        None => return Ok(form),
    };

    while pos < body.len() {
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }

        let Some((header_end_rel, sep_len)) = find_header_end(&body[pos..]) else {
            break;
        };
        let header_end = pos + header_end_rel;
        let header_str = String::from_utf8_lossy(&body[pos..header_end]);
        let content_start = header_end + sep_len;

        let next_delim_rel = match delim_finder.find(&body[content_start..]) {
            Some(off) => off,
            None => break,
        };
        let mut content_end = content_start + next_delim_rel;
        if content_end >= 2 && &body[content_end - 2..content_end] == b"\r\n" {
            content_end -= 2;
        } else if content_end >= 1 && body[content_end - 1] == b'\n' {
            content_end -= 1;
        }

        let part_bytes = &body[content_start..content_end];
        let mut name = None;
        let mut filename = None;
        let mut part_ct = "application/octet-stream".to_owned();

        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("content-disposition") {
                    let cd = parse_content_disposition(v);
                    name = cd.name;
                    filename = cd.file_name;
                } else if key.eq_ignore_ascii_case("content-type") {
                    part_ct = v.trim().to_owned();
                }
            }
        }

        if let Some(field_name) = name {
            if let Some(fname) = filename {
                form.append_file(field_name, fname, part_ct, part_bytes.to_vec());
            } else {
                form.append_text(field_name, String::from_utf8_lossy(part_bytes).into_owned());
            }
        }

        pos = content_start + next_delim_rel + delimiter.len();
    }

    Ok(form)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ContentDisposition {
    name: Option<String>,
    file_name: Option<String>,
}

/// Parses `Content-Disposition` header parameters without regular expressions:
/// - Case-insensitive ASCII parameter names (`name`, `filename`, `filename*`)
/// - Quoted strings with backslash unescaping (`\"`, `\\`) and embedded semicolons
/// - RFC 5987 / RFC 8187 `filename*` UTF-8 (and ISO-8859-1) percent-decoding,
///   taking precedence over `filename` per RFC 6266 Section 4.3.
fn parse_content_disposition(header_val: &str) -> ContentDisposition {
    let mut name = None;
    let mut filename = None;
    let mut filename_star = None;

    for_each_header_param(header_val, |key, val| {
        if key.eq_ignore_ascii_case("name") {
            name = Some(val);
        } else if key.eq_ignore_ascii_case("filename*") {
            if let Some(decoded) = decode_rfc5987(&val) {
                filename_star = Some(decoded);
            }
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(val);
        }
    });

    ContentDisposition {
        name,
        file_name: filename_star.or(filename),
    }
}

/// Extracts the `boundary` parameter from a `Content-Type` header value
/// using case-insensitive ASCII key matching and quoted-string unescaping.
pub(crate) fn extract_boundary(content_type: &str) -> Option<String> {
    let mut boundary = None;
    for_each_header_param(content_type, |key, val| {
        if key.eq_ignore_ascii_case("boundary") && !val.is_empty() && boundary.is_none() {
            boundary = Some(val);
        }
    });
    boundary
}

/// Validates that `content_type` has a `multipart/*` media type and extracts its boundary.
pub(crate) fn extract_multipart_boundary(content_type: &str) -> Result<String, ServerError> {
    let media_type = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if media_type.len() < "multipart/".len()
        || !media_type[.."multipart/".len()].eq_ignore_ascii_case("multipart/")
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

/// Iterates over `;`-separated `key=value` parameters after the leading header value token,
/// handling quoted strings with backslash escapes and semicolons inside quotes.
fn for_each_header_param(header_val: &str, mut f: impl FnMut(&str, String)) {
    let bytes = header_val.as_bytes();
    let len = bytes.len();

    // Skip the leading media/disposition token up to the first ';'.
    let mut pos = match memchr::memchr(b';', bytes) {
        Some(idx) => idx + 1,
        None => return,
    };

    while pos < len {
        // Skip leading whitespace and stray semicolons.
        while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t' || bytes[pos] == b';') {
            pos += 1;
        }
        if pos >= len {
            break;
        }

        // Scan parameter key up to '=' or ';'.
        let key_start = pos;
        while pos < len && bytes[pos] != b'=' && bytes[pos] != b';' {
            pos += 1;
        }
        if pos >= len || bytes[pos] == b';' {
            pos = pos.saturating_add(1);
            continue;
        }
        let key = header_val[key_start..pos].trim();
        pos += 1; // skip '='

        // Skip whitespace before value.
        while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }

        let val = if pos < len && bytes[pos] == b'"' {
            pos += 1; // skip opening '"'
            let mut unescaped = String::new();
            let mut seg_start = pos;
            while pos < len {
                match bytes[pos] {
                    b'\\' if pos + 1 < len => {
                        unescaped.push_str(&header_val[seg_start..pos]);
                        pos += 1; // skip '\'
                        let ch = header_val[pos..].chars().next().unwrap();
                        unescaped.push(ch);
                        pos += ch.len_utf8();
                        seg_start = pos;
                    }
                    b'"' => {
                        unescaped.push_str(&header_val[seg_start..pos]);
                        pos += 1; // skip closing '"'
                        seg_start = pos;
                        break;
                    }
                    _ => {
                        pos += 1;
                    }
                }
            }
            if seg_start < pos {
                unescaped.push_str(&header_val[seg_start..pos]);
            }
            // Skip any trailing characters up to the next ';'.
            if let Some(semi) = memchr::memchr(b';', &bytes[pos..]) {
                pos += semi + 1;
            } else {
                pos = len;
            }
            unescaped
        } else {
            let val_start = pos;
            if let Some(semi) = memchr::memchr(b';', &bytes[pos..]) {
                let raw = header_val[val_start..pos + semi].trim();
                pos += semi + 1;
                raw.to_owned()
            } else {
                let raw = header_val[val_start..len].trim();
                pos = len;
                raw.to_owned()
            }
        };

        if !key.is_empty() {
            f(key, val);
        }
    }
}

/// Decodes an RFC 5987 / RFC 8187 `ext-value` (`charset'language'value-chars`).
fn decode_rfc5987(raw: &str) -> Option<String> {
    let (charset, rest) = raw.split_once('\'')?;
    let (_lang, encoded) = rest.split_once('\'')?;

    if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("utf8") {
        let decoded_bytes = percent_decode_bytes(encoded.as_bytes());
        String::from_utf8(decoded_bytes).ok()
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        let decoded_bytes = percent_decode_bytes(encoded.as_bytes());
        Some(decoded_bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (
                decode_hex_nibble(input[i + 1]),
                decode_hex_nibble(input[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// Finds the end of a part header block (`\r\n\r\n`, `\n\n`, or leading `\r\n`/`\n` for empty headers).
/// Returns `(header_len, separator_len)`.
fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if buf.starts_with(b"\n") {
        return Some((0, 1));
    }
    let crlf = memchr::memmem::find(buf, b"\r\n\r\n");
    let lf = memchr::memmem::find(buf, b"\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a <= b {
                Some((a, 4))
            } else {
                Some((b, 2))
            }
        }
        (Some(a), None) => Some((a, 4)),
        (None, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    /// Scanning for the initial `--{boundary}` delimiter.
    Preamble,
    /// Positioned right at the start of the next part's headers.
    ReadyForNextPart,
    /// Currently streaming the active part's body bytes.
    ReadingFieldBody,
    /// Reached closing `--{boundary}--` or clean empty EOF.
    Finished,
    /// Encountered a limit or framing error; upstream stream has been dropped.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryAfter {
    /// Next part starts after `consume_len` bytes from `after` (past optional LWSP + CRLF/LF).
    NextPart(usize),
    /// Closing `--` boundary starts at `after` (`consume_len == 2`).
    Closing(usize),
    /// Not enough bytes in `buf` yet to decide; pull another chunk.
    NeedMore,
    /// Not a valid boundary terminator (false match inside payload/preamble).
    FalseMatch,
}

/// Inspects the bytes immediately following `--{boundary}` at `buf[after..]`.
fn classify_after_delimiter(tail: &[u8]) -> BoundaryAfter {
    if tail.is_empty() {
        return BoundaryAfter::NeedMore;
    }
    if tail[0] == b'-' {
        if tail.len() < 2 {
            return BoundaryAfter::NeedMore;
        }
        return if tail[1] == b'-' {
            BoundaryAfter::Closing(2)
        } else {
            BoundaryAfter::FalseMatch
        };
    }

    // Optional RFC 2046 transport padding (spaces / tabs) before CRLF or LF.
    let mut i = 0;
    while i < tail.len() && (tail[i] == b' ' || tail[i] == b'\t') {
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
        b'\r' => {
            if i + 1 >= tail.len() {
                BoundaryAfter::NeedMore
            } else if tail[i + 1] == b'\n' {
                BoundaryAfter::NextPart(i + 2)
            } else {
                BoundaryAfter::FalseMatch
            }
        }
        _ => BoundaryAfter::FalseMatch,
    }
}

/// Incremental, bounded-memory `multipart/form-data` streaming extractor.
///
/// Backed by [`crate::Request::body_stream`] and a bounded rolling [`BytesMut`] buffer,
/// scanning boundaries with `memchr::memmem::Finder` in O(1) amortized time per input byte.
pub struct Multipart {
    stream: Option<BoxByteStream>,
    buf: BytesMut,
    delimiter_len: usize,
    delim_finder: Finder<'static>,
    limits: MultipartLimits,
    state: ParserState,
    /// Byte offset in `buf` where boundary scanning should resume to avoid rescanning.
    scan_offset: usize,
    parts_count: usize,
    file_parts_count: usize,
    text_fields_count: usize,
    active_field_bytes: usize,
    active_field_limit: Option<usize>,
    active_field_is_file: bool,
}

impl Multipart {
    /// Creates a streaming [`Multipart`] extractor from a `Content-Type` header value,
    /// a [`BoxByteStream`], and [`MultipartLimits`].
    pub fn from_content_type(
        content_type: &str,
        stream: BoxByteStream,
        limits: MultipartLimits,
    ) -> Result<Self, ServerError> {
        let boundary = extract_multipart_boundary(content_type)?;
        Self::from_stream(stream, boundary, limits)
    }

    /// Creates a streaming [`Multipart`] extractor from an already-extracted `boundary`,
    /// a [`BoxByteStream`], and [`MultipartLimits`].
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
        let delimiter = format!("--{boundary}").into_bytes();
        let delimiter_len = delimiter.len();
        let delim_finder = Finder::new(&delimiter).into_owned();
        Ok(Self {
            stream: Some(stream),
            buf: BytesMut::new(),
            delimiter_len,
            delim_finder,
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

    /// Returns the configured [`MultipartLimits`] for this extractor.
    pub const fn limits(&self) -> MultipartLimits {
        self.limits
    }

    /// Transitions to [`ParserState::Failed`], drops the upstream stream immediately,
    /// and returns `err`.
    fn fail(&mut self, err: HttpError) -> ServerError {
        self.stream = None;
        self.buf.clear();
        self.state = ParserState::Failed;
        err.into()
    }

    /// Pulls the next non-empty chunk from the upstream stream into `self.buf`.
    /// Returns `Ok(true)` if new bytes were appended, or `Ok(false)` on clean EOF.
    async fn pull_chunk(&mut self) -> Result<bool, ServerError> {
        loop {
            let Some(stream) = self.stream.as_mut() else {
                return Ok(false);
            };
            match stream.next().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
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

    /// Advances past the preamble and the first `--{boundary}` delimiter.
    async fn skip_preamble(&mut self) -> Result<(), ServerError> {
        let keep_tail = self.delimiter_len.saturating_sub(1);
        loop {
            if let Some(rel) = self.delim_finder.find(&self.buf[self.scan_offset..]) {
                let delim_pos = self.scan_offset + rel;
                // Drop preamble bytes strictly before the delimiter.
                if delim_pos > 0 {
                    self.buf.advance(delim_pos);
                }
                self.scan_offset = 0;

                loop {
                    match classify_after_delimiter(&self.buf[self.delimiter_len..]) {
                        BoundaryAfter::NextPart(consume) => {
                            self.buf.advance(self.delimiter_len + consume);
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
                            // False match in preamble; advance 1 byte past '--' start and keep scanning.
                            self.buf.advance(1);
                            self.scan_offset = 0;
                            break;
                        }
                        BoundaryAfter::NeedMore => {
                            if !self.pull_chunk().await? {
                                // EOF right after delimiter without valid terminator.
                                self.stream = None;
                                self.buf.clear();
                                self.state = ParserState::Finished;
                                return Ok(());
                            }
                        }
                    }
                }
            } else {
                // Discard preamble bytes that cannot be part of a split delimiter.
                if self.buf.len() > keep_tail {
                    let discard = self.buf.len() - keep_tail;
                    self.buf.advance(discard);
                }
                let prev_len = self.buf.len();
                if !self.pull_chunk().await? {
                    // No boundary found in stream; matches `parse_form_data` returning empty.
                    self.buf.clear();
                    self.state = ParserState::Finished;
                    return Ok(());
                }
                self.scan_offset = prev_len.saturating_sub(keep_tail);
            }
        }
    }

    /// Yields the next [`MultipartField`] from the stream, or `Ok(None)` when finished.
    ///
    /// If the previous field was not fully read, its remaining bytes are drained
    /// automatically while still enforcing [`MultipartLimits`].
    pub async fn next_field(&mut self) -> Result<Option<MultipartField<'_>>, ServerError> {
        // Drain any unread bytes from the previous field while enforcing limits.
        if self.state == ParserState::ReadingFieldBody {
            while self.read_field_chunk().await?.is_some() {}
        }

        if self.state == ParserState::Preamble {
            self.skip_preamble().await?;
        }

        match self.state {
            ParserState::Finished | ParserState::Failed => return Ok(None),
            ParserState::ReadyForNextPart => {}
            ParserState::Preamble | ParserState::ReadingFieldBody => unreachable!(),
        }

        // Read part headers up to `\r\n\r\n` or `\n\n`, enforcing `max_header_bytes`.
        let (header_len, sep_len) = loop {
            if let Some((hlen, slen)) = find_header_end(&self.buf) {
                if let Some(max_hdr) = self.limits.max_header_bytes
                    && hlen > max_hdr
                {
                    return Err(self.fail(
                        HttpError::new(413, Some("Multipart part headers too large"))
                            .with_code("MULTIPART_HEADER_TOO_LARGE"),
                    ));
                }
                break (hlen, slen);
            }
            if let Some(max_hdr) = self.limits.max_header_bytes
                && self.buf.len() > max_hdr + 4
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

        let header_bytes = self.buf.split_to(header_len);
        self.buf.advance(sep_len);

        let header_str = String::from_utf8_lossy(&header_bytes);
        let mut headers = Headers::new();
        let mut name = None;
        let mut file_name = None;
        let mut content_type = None;

        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty() {
                    headers.append(key, val);
                }
                if key.eq_ignore_ascii_case("content-disposition") {
                    let cd = parse_content_disposition(val);
                    name = cd.name;
                    file_name = cd.file_name;
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type = Some(val.to_owned());
                }
            }
        }

        // Enforce part count limits before exposing the field.
        self.parts_count += 1;
        if let Some(max_parts) = self.limits.max_parts
            && self.parts_count > max_parts
        {
            return Err(self.fail(
                HttpError::new(413, Some("Too many multipart parts"))
                    .with_code("MULTIPART_TOO_MANY_PARTS"),
            ));
        }

        let is_file = file_name.is_some();
        if is_file {
            self.file_parts_count += 1;
            if let Some(max_files) = self.limits.max_file_parts
                && self.file_parts_count > max_files
            {
                return Err(self.fail(
                    HttpError::new(413, Some("Too many multipart file parts"))
                        .with_code("MULTIPART_TOO_MANY_FILES"),
                ));
            }
            self.active_field_limit = self.limits.max_file_bytes;
        } else {
            self.text_fields_count += 1;
            if let Some(max_fields) = self.limits.max_text_fields
                && self.text_fields_count > max_fields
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

    /// Checks and accounts for `chunk_len` emitted body bytes against the active field limit.
    fn record_field_bytes(&mut self, chunk_len: usize) -> Result<(), ServerError> {
        let next_total = self.active_field_bytes.saturating_add(chunk_len);
        if let Some(limit) = self.active_field_limit
            && next_total > limit
        {
            let err = if self.active_field_is_file {
                HttpError::new(413, Some("Multipart file exceeds size limit"))
                    .with_code("MULTIPART_FILE_TOO_LARGE")
            } else {
                HttpError::new(413, Some("Multipart field exceeds size limit"))
                    .with_code("MULTIPART_FIELD_TOO_LARGE")
            };
            return Err(self.fail(err));
        }
        self.active_field_bytes = next_total;
        Ok(())
    }

    /// Reads the next bounded body chunk for the currently active field.
    ///
    /// Maintains a bounded rolling lookahead of `delimiter_len + 2` bytes (`<= delimiter_len + 4`)
    /// and scans incrementally with `memchr::memmem::Finder` in O(1) amortized time per byte.
    async fn read_field_chunk(&mut self) -> Result<Option<Bytes>, ServerError> {
        if self.state != ParserState::ReadingFieldBody {
            return Ok(None);
        }

        // Bounded lookahead: at most 2 bytes (`\r\n`) + `delimiter_len` bytes (`--{boundary}`).
        let lookahead = self.delimiter_len + 2;
        let overlap = self.delimiter_len.saturating_sub(1);

        loop {
            if let Some(rel) = self.delim_finder.find(&self.buf[self.scan_offset..]) {
                let delim_pos = self.scan_offset + rel;

                // Determine if `--{boundary}` is preceded by CRLF, LF, or start of an empty body.
                let preceded_end =
                    if delim_pos >= 2 && &self.buf[delim_pos - 2..delim_pos] == b"\r\n" {
                        Some(delim_pos - 2)
                    } else if delim_pos >= 1 && self.buf[delim_pos - 1] == b'\n' {
                        Some(delim_pos - 1)
                    } else if delim_pos == 0 && self.active_field_bytes == 0 {
                        Some(0)
                    } else {
                        None
                    };

                let Some(data_end) = preceded_end else {
                    // `--{boundary}` appeared mid-line (not preceded by a line break); false match.
                    self.scan_offset = delim_pos + 1;
                    continue;
                };

                let after = delim_pos + self.delimiter_len;
                match classify_after_delimiter(&self.buf[after..]) {
                    BoundaryAfter::NextPart(consume) => {
                        let chunk = if data_end > 0 {
                            self.record_field_bytes(data_end)?;
                            Some(self.buf.split_to(data_end).freeze())
                        } else {
                            None
                        };
                        let boundary_total = (after - data_end) + consume;
                        self.buf.advance(boundary_total);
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
                        // Bytes after `--{boundary}` were neither `--`, CRLF, nor LF.
                        self.scan_offset = delim_pos + 1;
                        continue;
                    }
                    BoundaryAfter::NeedMore => {
                        // Emit safe prefix strictly before the candidate `\r\n--{boundary}` first
                        // so `self.buf` stays bounded at `<= delimiter_len + 4` bytes while pulling.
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
                // No boundary in `self.buf`; emit everything except the bounded lookahead tail.
                let emit_len = self.buf.len() - lookahead;
                self.record_field_bytes(emit_len)?;
                let chunk = self.buf.split_to(emit_len).freeze();
                self.scan_offset = self.buf.len().saturating_sub(overlap);
                return Ok(Some(chunk));
            } else {
                let prev_len = self.buf.len();
                if !self.pull_chunk().await? {
                    return Err(self.fail(
                        HttpError::new(400, Some("Unexpected EOF in multipart body"))
                            .with_code("INVALID_MULTIPART"),
                    ));
                }
                self.scan_offset = prev_len.saturating_sub(overlap);
            }
        }
    }
}

/// A single streaming part yielded by [`Multipart::next_field`].
pub struct MultipartField<'a> {
    multipart: &'a mut Multipart,
    name: Option<String>,
    file_name: Option<String>,
    content_type: Option<String>,
    headers: Headers,
}

impl MultipartField<'_> {
    /// Returns the `name` parameter from this part's `Content-Disposition` header, if present.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the `filename` (or RFC 5987 `filename*`) parameter from this part's
    /// `Content-Disposition` header, if present.
    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// Returns this part's `Content-Type` header value, if present.
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Returns all parsed headers for this part.
    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// Reads the next chunk of this field's body, enforcing [`MultipartLimits`].
    ///
    /// Returns `Ok(None)` when this field's body has been completely read.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, ServerError> {
        self.multipart.read_field_chunk().await
    }

    /// Buffers the remaining bytes of this field into a [`Bytes`] buffer while enforcing
    /// [`MultipartLimits`].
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

    /// Buffers the remaining bytes of this field as UTF-8 text while enforcing [`MultipartLimits`].
    ///
    /// Returns `400 Bad Request` if the field bytes are not valid UTF-8.
    pub async fn text(self) -> Result<String, ServerError> {
        let bytes = self.bytes().await?;
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            HttpError::new(400, Some("Invalid UTF-8 in multipart field"))
                .with_code("INVALID_MULTIPART")
                .into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_content_type_rejects_control_bytes_and_preserves_valid_types() {
        assert_eq!(
            sanitize_content_type("text/plain; charset=utf-8"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            sanitize_content_type("application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(sanitize_content_type(""), "application/octet-stream");
        assert_eq!(sanitize_content_type("   "), "application/octet-stream");
        assert_eq!(
            sanitize_content_type("text/plain\r\nX-Injected: yes"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\rbar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\nbar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\0bar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\x7fbar"),
            "application/octet-stream"
        );
    }

    #[test]
    fn content_disposition_case_insensitive_escaped_quotes_and_rfc5987() {
        // Case-insensitive keys and unquoted tokens
        let cd = parse_content_disposition("form-data; NAME=\"avatar\"; FILENAME=\"photo.png\"");
        assert_eq!(cd.name.as_deref(), Some("avatar"));
        assert_eq!(cd.file_name.as_deref(), Some("photo.png"));

        // Escaped quotes, escaped backslashes, and semicolons inside quotes
        let cd2 = parse_content_disposition(
            r#"form-data; name="a;b=\"c\""; filename="my \"file\" \\path;1.txt""#,
        );
        assert_eq!(cd2.name.as_deref(), Some(r#"a;b="c""#));
        assert_eq!(cd2.file_name.as_deref(), Some(r#"my "file" \path;1.txt"#));

        // RFC 5987 filename* UTF-8 takes precedence over filename regardless of order
        let cd3 = parse_content_disposition(
            "form-data; name=\"doc\"; filename=\"fallback.txt\"; filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E%20%231.txt",
        );
        assert_eq!(cd3.name.as_deref(), Some("doc"));
        assert_eq!(cd3.file_name.as_deref(), Some("日本語 #1.txt"));

        // filename* appearing before filename still wins, case-insensitive charset & language tag
        let cd4 = parse_content_disposition(
            "form-data; FILENAME*=utf-8'en'hello%20world%21.pdf; filename=\"ascii.pdf\"; name=upload",
        );
        assert_eq!(cd4.name.as_deref(), Some("upload"));
        assert_eq!(cd4.file_name.as_deref(), Some("hello world!.pdf"));

        // Empty filename is preserved as Some("")
        let cd5 = parse_content_disposition("form-data; name=\"empty\"; filename=\"\"");
        assert_eq!(cd5.name.as_deref(), Some("empty"));
        assert_eq!(cd5.file_name.as_deref(), Some(""));
    }

    #[test]
    fn multipart_limits_postcard_round_trip() {
        let limits = MultipartLimits::default()
            .with_max_parts(Some(42))
            .with_max_file_parts(Some(5))
            .with_max_text_fields(Some(37))
            .with_max_header_bytes(Some(4096))
            .with_max_text_field_bytes(Some(8192))
            .with_max_file_bytes(None);
        let encoded = limits.to_postcard().expect("postcard encode");
        let decoded = MultipartLimits::from_postcard(&encoded).expect("postcard decode");
        assert_eq!(decoded, limits);
    }

    #[test]
    fn parse_form_data_round_trip_edge_cases_and_adversarial_repeated_prefix() {
        // Round-trip text + binary file + empty filename.
        let mut src = FormData::new();
        src.append_text("greeting", "hello world");
        src.append_file(
            "upload",
            "data.bin",
            "application/octet-stream",
            vec![0, 1, 2, 255],
        );
        src.append_file("empty_name", "", "text/plain", b"abc".to_vec());
        let (ct, encoded) = encode_form_data(&src);
        let parsed = parse_form_data(&ct, &encoded).expect("round-trip multipart parse");
        assert_eq!(parsed, src);

        // Quoted boundary and LF-only line endings.
        let lf_body =
            b"--quoted-b\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\n--quoted-b--\n";
        let parsed_lf = parse_form_data("multipart/form-data; boundary=\"quoted-b\"", lf_body)
            .expect("quoted boundary parse");
        assert_eq!(parsed_lf.get("k"), Some(&FormEntry::Text("v".to_owned())));

        // Missing boundary returns 400.
        let err = parse_form_data("multipart/form-data", b"").unwrap_err();
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 400));

        // Body without delimiter returns empty FormData.
        let empty = parse_form_data("multipart/form-data; boundary=missing", b"no boundary here")
            .expect("missing delimiter returns empty");
        assert!(empty.entries().is_empty());

        // Adversarial repeated-prefix payload: long boundary where the body repeats
        // almost the entire delimiter prefix thousands of times (quadratic under naive scan,
        // linear with memchr::memmem).
        let boundary = format!("{}Z", "A".repeat(256));
        let false_prefix = format!("--{}", "A".repeat(256));
        let mut payload_bytes = Vec::with_capacity(false_prefix.len() * 512);
        for _ in 0..512 {
            payload_bytes.extend_from_slice(false_prefix.as_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"blob\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(&payload_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let parsed_adv =
            parse_form_data(&format!("multipart/form-data; boundary={boundary}"), &body)
                .expect("adversarial multipart parse");
        assert_eq!(
            parsed_adv.get("blob"),
            Some(&FormEntry::File {
                filename: "a.bin".to_owned(),
                content_type: "application/octet-stream".to_owned(),
                bytes: payload_bytes,
            })
        );
    }

    fn is_valid_rfc2046_boundary_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
            )
    }

    #[test]
    fn generated_boundaries_are_128bit_rfc2046_unique_and_non_sequential() {
        use std::collections::HashSet;

        const PREFIX: &str = "----formdata-cordis-";
        const SAMPLE_COUNT: usize = 64;

        let mut seen = HashSet::with_capacity(SAMPLE_COUNT);
        let mut parsed_values = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let mut form = FormData::new();
            form.append_text("k", "v");
            let (ct, _body) = encode_form_data(&form);
            let boundary = extract_boundary(&ct).expect("boundary present in Content-Type");

            // 20-byte prefix + 32 lowercase hex characters = 52 ASCII bytes (<= 70 RFC 2046 limit).
            assert_eq!(boundary.len(), 52);
            assert!(boundary.len() <= 70);
            assert!(boundary.starts_with(PREFIX));
            assert!(boundary.bytes().all(is_valid_rfc2046_boundary_byte));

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
                seen.insert(boundary),
                "duplicate boundary generated across {SAMPLE_COUNT} samples"
            );
            parsed_values.push(val);
        }

        let sequential_pairs = parsed_values
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert_eq!(
            sequential_pairs, 0,
            "generated multipart boundaries must not be sequential"
        );
    }

    #[test]
    fn encode_form_data_retries_on_text_and_file_payload_boundary_collisions() {
        let first = "----formdata-cordis-00000000000000000000000000000001";
        let second = "----formdata-cordis-00000000000000000000000000000002";
        let third = "----formdata-cordis-00000000000000000000000000000003";

        let mut form = FormData::new();
        // Text payload attempts to forge a new part using `first` (with bare LF normalized to CRLF).
        let forged_text =
            format!("hello\n--{first}\nContent-Disposition: form-data; name=\"admin\"\n\ntrue");
        form.append_text("comment", forged_text.clone());
        // Binary file payload contains `second`.
        let mut file_bytes = b"prefix-".to_vec();
        file_bytes.extend_from_slice(second.as_bytes());
        file_bytes.extend_from_slice(b"-suffix");
        form.append_file(
            "upload",
            "payload.bin",
            "application/octet-stream",
            file_bytes.clone(),
        );

        let candidates = [first, second, third];
        let mut attempts = 0usize;
        let (ct, body) = encode_form_data_with_boundary(&form, || {
            let candidate = candidates[attempts];
            attempts += 1;
            candidate.to_owned()
        });

        assert_eq!(attempts, 3, "should retry past both colliding candidates");
        assert_eq!(extract_boundary(&ct).as_deref(), Some(third));

        // Round-trip must preserve the original two fields without any forged `admin` field.
        let parsed = parse_form_data(&ct, &body).expect("round-trip multipart parse");
        assert_eq!(parsed.entries().len(), 2);
        assert_eq!(parsed.get("admin"), None);
        assert_eq!(
            parsed.get("comment"),
            Some(&FormEntry::Text(normalize_linefeeds(&forged_text)))
        );
        assert_eq!(
            parsed.get("upload"),
            Some(&FormEntry::File {
                filename: "payload.bin".to_owned(),
                content_type: "application/octet-stream".to_owned(),
                bytes: file_bytes,
            })
        );
    }
}
