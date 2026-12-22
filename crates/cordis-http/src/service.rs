//! Core `std:http` service built on `cordis-core`.
//!
//! Provides interceptable defaults, case-insensitive header merging, declarative proxy
//! registration & caching, custom response decoders, `file:` (via `cordis-fs`) and `data:`
//! URL handlers, automatic retries with `Retry-After` backoff, and context-scoped `ws()`.

mod builder;
mod client;
mod proxy_cache;
mod request;
mod runtime;

pub use builder::RequestBuilder;
pub use client::{DecoderFn, Http, WsOpenError};
#[doc(hidden)]
pub use proxy_cache::{
    PROXY_RESOLUTION_CACHE_LIMIT, ProxyResolutionCache, ResolvedProxyCacheEntry,
};
#[doc(hidden)]
pub use runtime::default_transport;
