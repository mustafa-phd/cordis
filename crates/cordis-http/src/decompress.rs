//! Transport-agnostic streaming HTTP response decompression (`gzip`, `x-gzip`, `deflate`, `br`).

#[cfg(not(target_arch = "wasm32"))]
mod native;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::AUTO_ACCEPT_ENCODING;
#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    ContentEncoding, DEFAULT_OFFLOAD_THRESHOLD_BYTES, DecompressStream, ParsedEncodings,
    maybe_decompress_response, parse_content_encodings,
};
