#![forbid(unsafe_code)]
//! `std:server` HTTP service for Cordis.

macro_rules! ensure {
  ($cond:expr, $err:expr) => {
    if !($cond) {
      return Err($err);
    }
  };
}
macro_rules! bail_if {
  ($cond:expr) => {
    if $cond {
      return;
    }
  };
  ($cond:expr, $ret:expr) => {
    if $cond {
      return $ret;
    }
  };
}
use bytes::Bytes;
use cordis_http::HttpHeaders;
use futures_util::Stream;
use std::pin::Pin;
macro_rules! impl_from {
  ($($src:ty => $dst:ty : |$v:ident| $body:expr);* $(;)?) => { $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })* };
}
macro_rules! impl_zeroize_on_drop {
  ($ty:ty, |$s:ident| $body:expr) => {
    impl zeroize::Zeroize for $ty {
      fn zeroize(&mut self) {
        let $s = self;
        $body;
      }
    }
    impl zeroize::ZeroizeOnDrop for $ty {}
    impl Drop for $ty {
      fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
      }
    }
  };
}
mod error;
pub mod events;
pub mod extract;
pub mod http;
pub mod middleware;
pub mod protocol;
#[path = "."]
mod runtime {
  use std::any::{Any, TypeId};
  use std::collections::HashMap;
  use std::sync::Arc;

  pub(super) mod request;
  pub(super) mod response;
  #[cfg(not(target_arch = "wasm32"))]
  pub mod server;

  pub(in crate::runtime) fn downcast_arc<T: Send + Sync + 'static>(map: &HashMap<TypeId, Arc<dyn Any + Send + Sync>>) -> Option<Arc<T>> {
    map.get(&TypeId::of::<T>()).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::runtime) fn fmt_stack<const N: usize>(val: impl std::fmt::Display, buf: &mut [u8; N]) -> &[u8] {
    use std::io::Write;
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{val}");
    let n = cur.position() as usize;
    &buf[..n]
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::server;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub mod tls;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use tls::TlsReloadHandle;
pub mod wasm;
type Res<T> = Result<T, ServerError>;
pub type Headers = HttpHeaders;
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Res<NativeBytes>> + Send>>;
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) enum InlineBuf<T, const N: usize> {
  Inline([T; N], usize),
  Heap(Vec<T>),
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl<T, const N: usize> InlineBuf<T, N> {
  #[inline]
  pub(crate) const fn new(init: T) -> Self
  where
    T: Copy,
  {
    Self::Inline([init; N], 0)
  }

  #[inline]
  pub(crate) const fn new_none<U>() -> InlineBuf<Option<U>, N> {
    InlineBuf::Inline([const { None }; N], 0)
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    match self {
      Self::Inline(_, n) => *n,
      Self::Heap(v) => v.len(),
    }
  }

  #[inline]
  pub(crate) fn push(&mut self, val: T)
  where
    T: Default,
  {
    match self {
      Self::Inline(buf, n) if *n < buf.len() => {
        buf[*n] = val;
        *n += 1;
      }
      Self::Inline(buf, n) => {
        let mut v = Vec::with_capacity(N.saturating_mul(2).max(1));
        v.extend(buf[..*n].iter_mut().map(std::mem::take));
        v.push(val);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.push(val),
    }
  }

  #[inline]
  pub(crate) fn truncate(&mut self, n: usize) {
    match self {
      Self::Inline(_, len) => *len = n.min(*len),
      Self::Heap(v) => v.truncate(n),
    }
  }

  #[inline]
  pub(crate) fn clear(&mut self) {
    match self {
      Self::Inline(_, len) => *len = 0,
      Self::Heap(v) => v.clear(),
    }
  }

  #[inline]
  pub(crate) fn as_slice(&self) -> &[T] {
    match self {
      Self::Inline(buf, n) => &buf[..*n],
      Self::Heap(v) => v,
    }
  }
}
pub use events::*;
pub use extract::{ClientIp, Extension, Form, FromRef, FromRequest, FromRequestParts, Host, MatchedPath, Method, Path, Query, RawQuery, Scheme, State, Uri};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub use http::compression;
pub use http::cookie::{self, CookieJar, CookieKey, CookieKeyRing, DecryptedCookie, PrivateCookieJar, PrivateCookieKeyRing, SignedCookieJar, VerifiedCookie};
pub use http::{accept, sse};
#[cfg(feature = "acl")]
pub use middleware::acl;
#[cfg(feature = "cors")]
pub use middleware::cors;
pub use middleware::csrf::{self, CsrfConfig, CsrfToken};
pub use middleware::etag;
#[cfg(feature = "forwarded")]
pub use middleware::forwarded;
#[cfg(all(not(target_arch = "wasm32"), feature = "rate-limit"))]
pub use middleware::rate_limit::ClientIpKeyExtractor;
#[cfg(feature = "rate-limit")]
pub use middleware::rate_limit::{self, KeyExtractor};
#[cfg(feature = "static-files")]
pub use middleware::static_files;
pub use middleware::tracing;
pub use protocol::*;
pub use runtime::request::{Request, RouteParams, RoutePath};
#[cfg(feature = "json")]
pub use runtime::response::Json;
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub use runtime::response::NamedFile;
#[cfg(feature = "static-files")]
pub use runtime::response::SendFileOptions;
pub use runtime::response::{
  AppendHeaders, ContentDisposition, DispositionType, FinalizedBody, Html, HttpResponseData, IntoResponse, IntoResponseParts, Postcard, Redirect, Response, ResponseBatch, ResponseInfo, ResponseParts,
  ResponseRef, ResponseTrailers, Text,
};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
  FallbackHandle, HttpMiddleware, HttpRoute, OnSendHook, RouteGroup, RouteHooks, RouteNext, Server, ServerHookHandle, async_handler, async_middleware, typed_handler, typed_middleware,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr"))]
pub use server::{ServerActionOptions, server_action_handler, server_action_handler_with_options, server_island_handler};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};
#[cfg(not(target_arch = "wasm32"))]
pub use {
  extract::{Handler, MiddlewareHandler},
  http::sse::Sse,
  ntex::http::StatusCode,
  ntex::util::Bytes as NativeBytes,
  server::router::UrlParam,
};

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::{SchemaType, value::ConfigValue};
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = SchemaType::string;
    let u0 = || SchemaType::integer_range(Some(0), None);
    let port = || SchemaType::integer_range(Some(0), Some(65535));
    let any = || SchemaType::object().lenient().build();
    let body_limit = SchemaType::union([SchemaType::object().required_field("Bytes", u0()).build(), SchemaType::one_of(["Unlimited"])]);
    let mut b = SchemaType::object().field_with_default("host", s(), ConfigValue::String("127.0.0.1".into())).with_description("Bind host address");
    for (k, ty, desc) in [
      ("port", port(), Some("Bind TCP port")),
      ("max_port", port().optional(), Some("Upper port bound for fallback")),
      ("public_url", s().optional(), Some("Externally visible base URL")),
      ("body_limit", body_limit, Some("Maximum request body size")),
      ("force_close_connections", SchemaType::one_of(["Idle", "Force"]), Some("Connection close policy on shutdown")),
      ("return_503_on_closing", SchemaType::boolean(), Some("Return HTTP 503 while shutting down")),
      ("close_timeout_ms", u0().optional(), None),
      ("workers", SchemaType::integer_range(Some(1), None).optional(), Some("HTTP worker thread count")),
      ("compression", any(), Some("Response compression settings")),
      ("request_decompression", any(), Some("Incoming request decompression settings")),
      ("security_headers", any(), Some("HTTP security response header policy")),
      ("tls", any().optional(), Some("TLS certificate and key configuration")),
      ("unix_socket", s().optional(), Some("Bind Unix domain socket path")),
      ("unix_socket_mode", SchemaType::integer_range(Some(0), Some(0o777)).optional(), Some("Unix domain socket file permission mode")),
      ("request_id_header", s().optional(), None),
      ("error_format", SchemaType::one_of(["Legacy", "ProblemDetails"]), None),
      ("expose_internal_errors", SchemaType::boolean(), Some("Include internal error details in HTTP 500 responses")),
      ("trailing_slash", SchemaType::one_of(["ignore", "Ignore", "strict", "Strict", "redirect", "Redirect"]), Some("Router trailing-slash handling policy")),
    ] {
      b = desc.into_iter().fold(b.field(k, ty, false), cordis_spec::ObjectBuilder::with_description);
    }
    b = middleware::add_config_schema_fields(b);
    ["keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_concurrent_requests", "max_header_bytes"].into_iter().fold(b, |b, k| b.field(k, u0(), false)).build()
  });
  &SCHEMA
}
