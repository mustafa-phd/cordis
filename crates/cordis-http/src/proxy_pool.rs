//! 64-entry LRU proxy connector pool keyed by structured normalized [`ProxyKey`] and registration
//! scope, backed by an O(1) `HashMap` + `Vec`-indexed doubly-linked list under
//! `#![forbid(unsafe_code)]`, with scope-based eviction on proxy override or disposer cleanup.

mod key;
mod pool;

#[doc(hidden)]
pub use key::is_normalized_http_url;
pub use key::{ProxyKey, ProxyScopeKey, proxy_cache_key};
pub use pool::{LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT};
