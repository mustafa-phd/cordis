//! SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors, `std:http`
//! scheme registration component, and native `ntex` CONNECT/SOCKS connectors.

#[cfg(not(target_arch = "wasm32"))]
mod connector;
#[cfg(feature = "socks")]
mod resolver;

#[cfg(not(target_arch = "wasm32"))]
pub use connector::{
    negotiate_http_connect, negotiate_socks4, negotiate_socks5, open_http_connect_stream,
    open_socks_stream, ProxyConnector, ProxyConnectorKind,
};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use connector::{
    parse_http_proxy_url, ConnectTimeoutRegistry, DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS,
};
#[cfg(feature = "socks")]
pub use resolver::{
    http_socks_component, register_http_socks, resolve_socks_descriptor,
    resolve_socks_descriptor_with_timeout, DEFAULT_SOCKS_PORT, SOCKS_SCHEMES,
};
