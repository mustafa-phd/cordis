#![forbid(unsafe_code)]
//! `std:server` HTTP service for Cordis.

use bytes::Bytes;
use cordis_http::HttpHeaders;
use futures_util::Stream;
use std::{
  any::{Any, TypeId},
  collections::HashMap,
  pin::Pin,
  sync::Arc,
};

macro_rules! impl_from {
  ($($src:ty => $dst:ty : |$v:ident| $body:expr);* $(;)?) => {
    $(impl From<$src> for $dst { fn from($v: $src) -> Self { $body } })*
  };
}
macro_rules! impl_delegators {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)*])? => $body:expr;)*) => {
    $($(#[$m])* $vis fn $name $(<$($g)*>)? ($($args)*) $(-> $ret)? $(where $($w)*)? { $body })*
  };
}
macro_rules! impl_async_delegators {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $ret:ty)? => $body:expr;)*) => {
    $($(#[$m])* $vis async fn $name $(<$($g)*>)? ($($args)*) $(-> $ret)? { $body })*
  };
}

mod error;
pub mod events;
pub mod extract;
pub mod http;
pub mod middleware;
pub mod protocol;
mod request;
mod response;
#[cfg(not(target_arch = "wasm32"))]
mod router;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub mod tls;
pub mod wasm;

type Res<T> = Result<T, ServerError>;
pub type Headers = HttpHeaders;
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub use ntex::util::Bytes as NativeBytes;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Res<NativeBytes>> + Send>>;

pub(crate) fn downcast_arc<T: Send + Sync + 'static>(map: &HashMap<TypeId, Arc<dyn Any + Send + Sync>>) -> Option<Arc<T>> {
  map.get(&TypeId::of::<T>()).and_then(|v| Arc::clone(v).downcast::<T>().ok())
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "rate-limit", feature = "static-files")))]
pub(crate) use cordis_integrity::ascii::fmt_u64;
pub(crate) use cordis_integrity::ascii::{fmt_i64, fmt_u128};

#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn fmt_stack<const N: usize>(val: impl std::fmt::Display, buf: &mut [u8; N]) -> &[u8] {
  use std::io::Write;
  let mut cur = std::io::Cursor::new(&mut buf[..]);
  let _ = write!(cur, "{val}");
  let len = cur.position() as usize;
  &buf[..len]
}

pub use events::*;
#[cfg(not(target_arch = "wasm32"))]
pub use extract::Handler;
pub use extract::{Extension, Form, FromRequest, FromRequestParts, MatchedPath, Path, Query, State};
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub use http::compression;
pub use http::cookie::{CookieKey, CookieKeyRing, VerifiedCookie};
#[cfg(not(target_arch = "wasm32"))]
pub use http::sse::Sse;
pub use http::{accept, cookie, sse};
#[cfg(feature = "acl")]
pub use middleware::acl;
#[cfg(feature = "cors")]
pub use middleware::cors;
#[cfg(feature = "forwarded")]
pub use middleware::forwarded;
#[cfg(feature = "rate-limit")]
pub use middleware::rate_limit;
#[cfg(feature = "static-files")]
pub use middleware::static_files;
#[cfg(not(target_arch = "wasm32"))]
pub use ntex::http::StatusCode;
pub use protocol::*;
pub use request::{Request, RouteParams, RoutePath};
#[cfg(feature = "json")]
pub use response::Json;
pub use response::{FinalizedBody, Html, HttpResponseData, IntoResponse, Postcard, Redirect, Response, Text};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, ServerHookHandle, async_handler, async_middleware, typed_handler};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::{SchemaType, value::ConfigValue};
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = SchemaType::string;
    let u0 = || SchemaType::integer_range(Some(0), None);
    let port = || SchemaType::integer_range(Some(0), Some(65535));
    let any = || SchemaType::object().lenient().build();
    let body_limit = SchemaType::union([SchemaType::object().required_field("Bytes", u0()).build(), SchemaType::one_of(["Unlimited"])]);
    let mut b = SchemaType::object()
      .field_with_default("host", s(), ConfigValue::String("127.0.0.1".into()))
      .with_description("Bind host address")
      .field("port", port(), false)
      .with_description("Bind TCP port")
      .field("max_port", port().optional(), false)
      .with_description("Upper port bound for fallback")
      .field("public_url", s().optional(), false)
      .with_description("Externally visible base URL")
      .field("body_limit", body_limit, false)
      .with_description("Maximum request body size")
      .field("force_close_connections", SchemaType::one_of(["Idle", "Force"]), false)
      .with_description("Connection close policy on shutdown")
      .field("return_503_on_closing", SchemaType::Boolean, false)
      .with_description("Return HTTP 503 while shutting down")
      .field("close_timeout_ms", u0().optional(), false)
      .field("workers", SchemaType::integer_range(Some(1), None).optional(), false)
      .with_description("HTTP worker thread count")
      .field("compression", any(), false)
      .with_description("Response compression settings")
      .field("request_decompression", any(), false)
      .with_description("Incoming request decompression settings")
      .field("security_headers", any(), false)
      .with_description("HTTP security response header policy")
      .field("tls", any().optional(), false)
      .with_description("TLS certificate and key configuration")
      .field("request_id_header", s().optional(), false)
      .field("error_format", SchemaType::one_of(["Legacy", "ProblemDetails"]), false)
      .field("expose_internal_errors", SchemaType::Boolean, false)
      .with_description("Include internal error details in HTTP 500 responses");
    for k in ["keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes"] {
      b = b.field(k, u0(), false);
    }
    b.build()
  });
  &SCHEMA
}
