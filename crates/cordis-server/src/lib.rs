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

const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[cfg(all(not(target_arch = "wasm32"), any(feature = "rate-limit", feature = "static-files")))]
#[inline]
pub(crate) fn fmt_u64(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  let mut i = 20usize;
  while v >= 100 {
    let rem = ((v % 100) as usize) * 2;
    v /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if v >= 10 {
    let rem = (v as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (v as u8);
  }
  &buf[i..]
}

#[inline]
pub(crate) fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &[u8] {
  let neg = v < 0;
  let mut u = v.unsigned_abs();
  let mut i = 21usize;
  while u >= 100 {
    let rem = ((u % 100) as usize) * 2;
    u /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if u >= 10 {
    let rem = (u as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (u as u8);
  }
  if neg {
    i -= 1;
    buf[i] = b'-';
  }
  &buf[i..]
}

#[inline]
pub(crate) fn fmt_u128(mut v: u128, buf: &mut [u8; 40]) -> &[u8] {
  let mut i = 40usize;
  while v >= 100 {
    let rem = ((v % 100) as usize) * 2;
    v /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if v >= 10 {
    let rem = (v as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (v as u8);
  }
  &buf[i..]
}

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
pub use response::{FinalizedBody, Html, HttpResponseData, IntoResponse, Json, Postcard, Redirect, Response, Text};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{FallbackHandle, HttpMiddleware, HttpRoute, RouteGroup, RouteHooks, RouteNext, Server, ServerHookHandle, async_handler, async_middleware, typed_handler};
pub use wasm::{WasmHttpHandler, WasmPluginHandler};
