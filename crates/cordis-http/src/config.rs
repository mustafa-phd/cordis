//! Configuration, header merging, URL resolution, credential sanitization,
//! `noProxy` matching, declarative `ProxyDescriptor` types, and binary `postcard` helpers.

mod headers;
mod request;
mod types;
mod url_proxy;
mod validation;

#[doc(hidden)]
pub use headers::STACK_HEADER_KEY_LEN;
pub(crate) use headers::apply_header_patch;
pub use headers::{HeaderPatch, HeaderPatchOp, HttpHeaders, merge_headers};
pub use request::{
    HttpProxyScope, ProxyDescriptor, ProxyResolver, RequestConfig, ResponseType, SocksDnsMode,
    SocksProxyDescriptor, SocksVersion, StatusValidator, default_validate_status,
};
pub use types::{
    CachedNoProxy, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO,
    DEFAULT_MAX_SSE_EVENT_BYTES, HttpConfig, HttpIntercept, RedirectMode, RetryConfig,
    from_postcard_bytes, to_postcard_bytes,
};
pub use url_proxy::{
    CompiledNoProxy, CompiledNoProxyRule, bypass_proxy, compile_no_proxy, default_port,
    normalize_method, resolve_url, sanitize_parsed_url, sanitize_text, sanitize_url,
};
#[doc(hidden)]
pub use url_proxy::{NO_PROXY_INDEX_THRESHOLD, redirect_changes_host_or_port};
pub use validation::{
    ConfigValidationError, http_config_schema, validate_http_config, validate_raw_config_json,
};
