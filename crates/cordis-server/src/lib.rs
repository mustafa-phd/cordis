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
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub use http::compression;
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
