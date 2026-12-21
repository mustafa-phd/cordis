#![forbid(unsafe_code)]

//! Declarative SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors for Cordis `std:http`.
//!
//! Port of `packages/http-socks/src/index.ts`:
//! Registers `socks`, `socks4`, `socks4a`, `socks5`, and `socks5h` proxy resolvers on `std:http`
//! with default port `1080` (RFC 1928 Section 3), local DNS for `socks4`/`socks5`, remote DNS
//! for `socks4a`/`socks`/`socks5h`, and percent-decoded optional username/password credentials.

use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, Inject, Service};
use cordis_http::{Http, ProxyDescriptor, SocksDnsMode, SocksProxyDescriptor, SocksVersion};
use percent_encoding::percent_decode_str;
use url::Url;

/// Default SOCKS TCP port per RFC 1928 Section 3.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

/// URL schemes registered by [`register_http_socks`] and [`http_socks_component`].
pub const SOCKS_SCHEMES: &[&str] = &["socks", "socks4", "socks4a", "socks5", "socks5h"];

/// Converts a `socks://`, `socks4://`, `socks4a://`, `socks5://`, or `socks5h://` [`Url`]
/// into a declarative [`SocksProxyDescriptor`] whose `timeout` is `None` so the transport
/// inherits the caller's effective `connect_timeout` / `timeout`.
pub fn resolve_socks_descriptor(url: &Url) -> SocksProxyDescriptor {
    resolve_socks_descriptor_with_timeout(url, None)
}

/// Converts a SOCKS [`Url`] into a declarative [`SocksProxyDescriptor`] with an optional
/// explicit handshake timeout override in milliseconds (`None` inherits the caller's timeout).
pub fn resolve_socks_descriptor_with_timeout(
    url: &Url,
    timeout: Option<u64>,
) -> SocksProxyDescriptor {
    let port = url.port().unwrap_or(DEFAULT_SOCKS_PORT);
    let host = url.host_str().unwrap_or("").to_owned();

    let (version, dns) = match url.scheme() {
        "socks4" => (SocksVersion::V4, SocksDnsMode::Local),
        "socks4a" => (SocksVersion::V4, SocksDnsMode::Remote),
        "socks5" => (SocksVersion::V5, SocksDnsMode::Local),
        "socks" | "socks5h" => (SocksVersion::V5, SocksDnsMode::Remote),
        other => unreachable!("unexpected SOCKS scheme: {other}"),
    };

    let username = if url.username().is_empty() {
        None
    } else {
        Some(
            percent_decode_str(url.username())
                .decode_utf8_lossy()
                .into_owned(),
        )
    };
    let password = url.password().and_then(|p| {
        if p.is_empty() {
            None
        } else {
            Some(percent_decode_str(p).decode_utf8_lossy().into_owned())
        }
    });

    SocksProxyDescriptor {
        version,
        host,
        port,
        dns,
        username,
        password,
        timeout,
    }
}

/// Registers declarative `socks`, `socks4`, `socks4a`, `socks5`, and `socks5h` proxy
/// resolvers on `ctx`'s `std:http` service, returning a fiber-scoped [`Disposable`].
pub fn register_http_socks(ctx: &Context) -> Result<Disposable, CoreError> {
    let http = ctx
        .get_named::<Http>(Http::NAME)
        .ok_or_else(|| CoreError::custom("std:http service is not registered on context"))?;
    http.proxy_in(ctx, SOCKS_SCHEMES, |url| {
        ProxyDescriptor::Socks(resolve_socks_descriptor(url))
    })
}

/// Builds a `cordis-core` [`Component`] (`name = "http-socks"`, `inject = ["std:http"]`)
/// that registers the declarative SOCKS proxy resolvers when loaded via `ctx.components().use_(...)`.
pub fn http_socks_component() -> Component {
    Component::new(|ctx| {
        register_http_socks(&ctx)?;
        Ok(EffectOutput::None)
    })
    .with_name("http-socks")
    .with_inject(Inject::empty().require::<Http>())
}
