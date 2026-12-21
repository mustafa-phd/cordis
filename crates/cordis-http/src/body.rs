//! Request/response bodies, streaming abstractions, and decoded HTTP responses.

mod form;
mod request;
mod response;
#[cfg(test)]
mod tests;

#[cfg(not(target_arch = "wasm32"))]
pub use request::{BodyChunk, BoxChunkStream, BoxNtexByteStream};
pub use request::{BoxByteStream, HttpRequestMeta, RequestBody};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use response::parse_content_length_header;
pub use response::{DecodedValue, HttpResponse, ResponseBody};
