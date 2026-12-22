//! Native `std:server` + `std:fs` static file middleware implementation.

mod resolve;
mod serve;
mod types;

#[doc(hidden)]
pub use serve::apply_headers;
pub use serve::register;
pub use types::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle};
