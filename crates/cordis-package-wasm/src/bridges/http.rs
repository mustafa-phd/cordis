mod client;
mod dns_cache;
mod policy;

#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub use client::response_initial_capacity;
pub use client::{HttpRpcExecutor, http_rpc_service};
#[cfg(feature = "http-bridge")]
pub use client::{http_client_rpc_service, http_client_rpc_service_with_policy};
#[doc(hidden)]
pub use dns_cache::DnsCache;
pub use dns_cache::{DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL};
pub use policy::{DEFAULT_MAX_HTTP_REDIRECTS, WasmHttpPolicy};
