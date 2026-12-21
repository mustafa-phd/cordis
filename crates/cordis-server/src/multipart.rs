//! Streaming `multipart/form-data` extractor (`Multipart`, `MultipartField`, `MultipartLimits`)
//! and buffered Fetch-compatible `FormData` / `FormEntry` encoding and parsing.

mod codec;
mod stream;
mod types;

#[cfg(test)]
mod tests;

#[cfg(test)]
use codec::extract_boundary;
pub(crate) use codec::extract_multipart_boundary;
pub use codec::{encode_form_data, parse_form_data};
pub use stream::{Multipart, MultipartField};
#[cfg(test)]
use types::sanitize_content_type;
pub use types::{
    DEFAULT_MULTIPART_MAX_FILE_BYTES, DEFAULT_MULTIPART_MAX_FILE_PARTS,
    DEFAULT_MULTIPART_MAX_HEADER_BYTES, DEFAULT_MULTIPART_MAX_PARTS,
    DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES, DEFAULT_MULTIPART_MAX_TEXT_FIELDS, FormData, FormEntry,
    MultipartLimits,
};
