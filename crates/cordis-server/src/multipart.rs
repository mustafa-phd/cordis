//! Streaming `multipart/form-data` extractor (`Multipart`, `MultipartField`, `MultipartLimits`)
//! and buffered Fetch-compatible `FormData` / `FormEntry` encoding and parsing.

mod codec;
mod stream;
mod types;

pub(crate) use codec::extract_multipart_boundary;
#[doc(hidden)]
pub use codec::{
    ContentDisposition, encode_form_data_with_boundary, extract_boundary, normalize_linefeeds,
    parse_content_disposition,
};
pub use codec::{encode_form_data, parse_form_data};
pub use stream::{Multipart, MultipartField};
#[doc(hidden)]
pub use types::sanitize_content_type;
pub use types::{
    DEFAULT_MULTIPART_MAX_FILE_BYTES, DEFAULT_MULTIPART_MAX_FILE_PARTS,
    DEFAULT_MULTIPART_MAX_HEADER_BYTES, DEFAULT_MULTIPART_MAX_PARTS,
    DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES, DEFAULT_MULTIPART_MAX_TEXT_FIELDS, FormData, FormEntry,
    MultipartLimits,
};
