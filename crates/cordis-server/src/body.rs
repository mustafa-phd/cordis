//! HTTP `Headers`, `FormData`, streaming `BodyStream` with `bodyLimit` enforcement,
//! `Request`, `Response`, and `HttpResponseData` matching `packages/server/core/src/body.ts`.

mod form;
mod headers;
mod request;
mod response;
mod stream;

pub use crate::multipart::{FormData, FormEntry, encode_form_data, parse_form_data};
pub use headers::{Headers, generate_request_id};
pub use request::Request;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use response::NativeFinalizedBody;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use response::ResponseBody;
pub use response::{FinalizedBody, HttpResponseData, Response};
#[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
pub(crate) use stream::NativeIncomingBody;
#[cfg(not(target_arch = "wasm32"))]
pub use stream::{BodyChunk, BoxChunkStream};
pub use stream::{BoxByteStream, IncomingBody, TeeBodyStream};
