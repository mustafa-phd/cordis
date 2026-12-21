//! Core `std:http` service built on `cordis-core`.
//!
//! Provides interceptable defaults, case-insensitive header merging, declarative proxy
//! registration & caching, custom response decoders, `file:` (via `cordis-fs`) and `data:`
//! URL handlers, automatic retries with `Retry-After` backoff, and context-scoped `ws()`.

mod client;
mod proxy_cache;
mod request;
mod runtime;
#[cfg(test)]
mod tests;

pub use client::{DecoderFn, Http, WsOpenError};
