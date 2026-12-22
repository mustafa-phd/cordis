//! SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors, `std:http`
//! scheme registration component, and native `ntex` CONNECT/SOCKS connectors.

#[cfg(feature = "socks")]
mod resolver {
    use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, Inject, Service};
    use url::Url;

    use crate::{Http, ProxyDescriptor, SocksDnsMode, SocksProxyDescriptor, SocksVersion};

    /// Default SOCKS TCP port per RFC 1928 Section 3.
    pub const DEFAULT_SOCKS_PORT: u16 = 1080;

    /// URL schemes registered by [`register_http_socks`] and [`http_socks_component`].
    pub const SOCKS_SCHEMES: &[&str] = &["socks", "socks4", "socks4a", "socks5", "socks5h"];

    /// Converts a SOCKS [`Url`] into a declarative [`SocksProxyDescriptor`].
    pub fn resolve_socks_descriptor(url: &Url) -> SocksProxyDescriptor {
        resolve_socks_descriptor_with_timeout(url, None)
    }

    /// Converts a SOCKS [`Url`] into a [`SocksProxyDescriptor`] with an optional timeout override.
    pub fn resolve_socks_descriptor_with_timeout(
        url: &Url,
        timeout: Option<u64>,
    ) -> SocksProxyDescriptor {
        let (version, dns) = match url.scheme() {
            "socks4" => (SocksVersion::V4, SocksDnsMode::Local),
            "socks4a" => (SocksVersion::V4, SocksDnsMode::Remote),
            "socks5" => (SocksVersion::V5, SocksDnsMode::Local),
            "socks" | "socks5h" => (SocksVersion::V5, SocksDnsMode::Remote),
            other => unreachable!("unexpected SOCKS scheme: {other}"),
        };
        let decode = |s: &str| {
            (!s.is_empty()).then(|| crate::http_util::decode_percent_lossy(s).into_owned())
        };
        SocksProxyDescriptor {
            version,
            host: url.host_str().unwrap_or("").to_owned(),
            port: url.port().unwrap_or(DEFAULT_SOCKS_PORT),
            dns,
            username: decode(url.username()),
            password: url.password().and_then(decode),
            timeout,
        }
    }

    /// Registers declarative SOCKS proxy resolvers on `ctx`'s `std:http` service.
    pub fn register_http_socks(ctx: &Context) -> Result<Disposable, CoreError> {
        let http = ctx
            .get_named::<Http>(Http::NAME)
            .ok_or_else(|| CoreError::custom("std:http service is not registered on context"))?;
        http.proxy_in(ctx, SOCKS_SCHEMES, |url| {
            ProxyDescriptor::Socks(resolve_socks_descriptor(url))
        })
    }

    /// Builds a `cordis-core` [`Component`] registering the declarative SOCKS proxy resolvers.
    pub fn http_socks_component() -> Component {
        Component::new(|ctx| {
            register_http_socks(&ctx)?;
            Ok(EffectOutput::None)
        })
        .with_name("http-socks")
        .with_inject(Inject::empty().require::<Http>())
    }
}

#[cfg(feature = "socks")]
pub use resolver::{
    DEFAULT_SOCKS_PORT, SOCKS_SCHEMES, http_socks_component, register_http_socks,
    resolve_socks_descriptor, resolve_socks_descriptor_with_timeout,
};

#[cfg(not(target_arch = "wasm32"))]
mod connector;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use connector::DEFAULT_PROXY_HANDSHAKE_TIMEOUT_MS;
#[cfg(not(target_arch = "wasm32"))]
pub use connector::{
    ParsedHttpProxy, ProxyConnector, ProxyConnectorKind, negotiate_http_connect, negotiate_socks4,
    negotiate_socks5, open_http_connect_stream, open_socks_stream, parse_http_proxy_url,
    socks4_reply_reason, socks5_reply_reason,
};
