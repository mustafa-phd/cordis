//! Native `std:server` + `std:fs` static file middleware implementation.

mod resolve;
mod serve;
mod types;

pub use serve::register;
pub use types::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle};
