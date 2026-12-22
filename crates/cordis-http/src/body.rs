//! Request/response bodies, streaming abstractions, and decoded HTTP responses.

mod form;
mod request;
mod response;

pub(crate) use form::encode_query_pairs;
#[cfg(not(target_arch = "wasm32"))]
pub use request::{BodyChunk, BoxChunkStream, BoxNtexByteStream};
pub use request::{BoxByteStream, HttpRequestMeta, RequestBody};
#[doc(hidden)]
pub use request::{decode_json_bytes, encode_json_bytes};
#[doc(hidden)]
pub use response::multi_chunk_capacity;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use response::parse_content_length_header;
pub use response::{DecodedValue, HttpResponse, ResponseBody};
