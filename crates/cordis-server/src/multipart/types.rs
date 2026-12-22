use serde::{Deserialize, Serialize};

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
pub(super) const MAX_BOUNDARY_LWSP_BYTES: usize = 64;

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

#[doc(hidden)]
pub fn sanitize_content_type(content_type: &str) -> &str {
    let trimmed = content_type.trim();
    if trimmed.is_empty() || content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
        "application/octet-stream"
    } else {
        trimmed
    }
}
