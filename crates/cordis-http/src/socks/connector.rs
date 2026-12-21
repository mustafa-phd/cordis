//! Custom `ntex::connect::Connector` supporting HTTP CONNECT tunneling and
//! SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h handshakes (local/remote DNS modes and
//! optional RFC 1929 username/password authentication).

mod handshake;
mod http_connect;
mod service;
#[cfg(test)]
mod tests;

pub use handshake::{negotiate_socks4, negotiate_socks5, open_socks_stream};
#[cfg(test)]
use handshake::{socks4_reply_reason, socks5_reply_reason};
#[cfg(test)]
use http_connect::ParsedHttpProxy;
pub(crate) use http_connect::parse_http_proxy_url;
pub use http_connect::{negotiate_http_connect, open_http_connect_stream};
pub(crate) use service::{ConnectTimeoutRegistry, DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS};
pub use service::{ProxyConnector, ProxyConnectorKind};
