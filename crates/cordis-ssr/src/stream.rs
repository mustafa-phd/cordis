//! Out-of-order `Suspense` streaming engine and buffered `render_to_string` helpers.
//!
//! Uses `FuturesUnordered` directly inside a runtime-agnostic [`Stream`] state
//! machine (no `tokio::spawn` or channels), so streaming works identically on
//! native runtimes and `wasm32-unknown-unknown`.

#[cfg(doc)]
use futures_util::stream::Stream;

mod buffered;
mod engine;
mod options;
mod timeout;
mod write;

pub use buffered::{render_to_string, render_to_string_with_options};
pub use engine::{
    BoxByteStream, ByteStream, HtmlStream, into_box_byte_stream, render_byte_stream,
    render_byte_stream_with_options, render_stream, render_stream_with_options,
};
pub use options::{DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_RENDER_TIMEOUT, ErrorMode, RenderOptions};
#[doc(hidden)]
pub use write::write_static_fallback_to_string;
pub use write::{write_island_open, write_island_open_with_encoded_props};
