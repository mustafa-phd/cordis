use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::StreamExt;
use memchr::memmem::Finder;

use crate::body::{BoxByteStream, Headers};
use crate::error::{HttpError, ServerError};

use super::codec::{extract_multipart_boundary, find_header_end, parse_content_disposition};
use super::types::{MAX_BOUNDARY_LWSP_BYTES, MultipartLimits};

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
