//! SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors, `std:http`
//! scheme registration component, and native `ntex` CONNECT/SOCKS connectors.

#[cfg(not(target_arch = "wasm32"))]
mod connector;
#[cfg(feature = "socks")]
mod resolver;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use connector::DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub use connector::{
    ParsedHttpProxy, parse_http_proxy_url, socks4_reply_reason, socks5_reply_reason,
};
#[cfg(not(target_arch = "wasm32"))]
pub use connector::{
    ProxyConnector, ProxyConnectorKind, negotiate_http_connect, negotiate_socks4, negotiate_socks5,
    open_http_connect_stream, open_socks_stream,
};
#[cfg(feature = "socks")]
pub use resolver::{
    DEFAULT_SOCKS_PORT, SOCKS_SCHEMES, http_socks_component, register_http_socks,
    resolve_socks_descriptor, resolve_socks_descriptor_with_timeout,
};
