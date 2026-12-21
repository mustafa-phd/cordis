mod client;
mod dns_cache;
mod policy;
#[cfg(test)]
mod tests;

pub use client::{HttpRpcExecutor, http_rpc_service};
#[cfg(feature = "http-bridge")]
pub use client::{http_client_rpc_service, http_client_rpc_service_with_policy};
pub use dns_cache::{DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL};
pub use policy::{DEFAULT_MAX_HTTP_REDIRECTS, WasmHttpPolicy};
