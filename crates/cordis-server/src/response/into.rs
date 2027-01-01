use super::{CT_TEXT_PLAIN, FinalizedBody, HttpResponseData, Response, set_static_ct};
#[cfg(not(target_arch = "wasm32"))]
use crate::NativeBytes;
use crate::http::cookie::{CookieJar, PrivateCookieJar, SignedCookieJar};
use crate::{Headers, Res, ServerError};
use bytes::Bytes;
use cordis_core::lock::lock;
use serde::Serialize;
use std::convert::Infallible;
use std::sync::atomic::Ordering;

pub trait IntoResponse: Sized {
  fn into_response(self, res: &Response) -> Res<()>;

  fn to_response_data(self) -> Res<HttpResponseData> {
    let res = Response::new();
    self.into_response(&res)?;
    Ok(res.finalize())
  }
}

#[derive(Debug)]
pub struct ResponseParts<'a> {
  headers: &'a mut Headers,
}

impl ResponseParts<'_> {
  #[inline]
  pub fn headers(&self) -> &Headers {
    self.headers
  }

  #[inline]
  pub fn headers_mut(&mut self) -> &mut Headers {
    self.headers
  }
}

pub trait IntoResponseParts {
  type Error: Into<ServerError>;
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendHeaders<I>(pub I);

fn append_pairs<K: AsRef<str>, V: AsRef<str>>(headers: &mut Headers, iter: impl IntoIterator<Item = (K, V)>) {
  for (k, v) in iter {
    headers.append_sanitized(k.as_ref(), v.as_ref());
  }
}

fn part_into_response<P: IntoResponseParts>(part: P, res: &Response) -> Res<()> {
  let mut g = lock(&res.slot.inner);
  part.into_response_parts(ResponseParts { headers: &mut g.data.headers }).map_err(Into::into)?;
  if !res.slot.finalized.load(Ordering::Acquire) {
    g.set_body(FinalizedBody::Empty);
    res.slot.finalized.store(true, Ordering::Release);
  }
  Ok(())
}

impl IntoResponseParts for () {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    Ok(res)
  }
}

impl<P: IntoResponseParts> IntoResponseParts for Option<P> {
  type Error = P::Error;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    match self {
      Some(p) => p.into_response_parts(res),
      None => Ok(res),
    }
  }
}

impl IntoResponseParts for Headers {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    res.headers.override_from(&self);
    Ok(res)
  }
}

impl<K: AsRef<str>, V: AsRef<str>, const N: usize> IntoResponseParts for [(K, V); N] {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    for (k, v) in self {
      let (k, v) = (k.as_ref(), v.as_ref());
      if k.eq_ignore_ascii_case("set-cookie") {
        res.headers.append_sanitized(k, v);
      } else {
        res.headers.set_sanitized(k, v);
      }
    }
    Ok(res)
  }
}

impl IntoResponseParts for AppendHeaders<Headers> {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    res.headers.extend_from(&self.0);
    Ok(res)
  }
}

impl<K: AsRef<str>, V: AsRef<str>, const N: usize> IntoResponseParts for AppendHeaders<[(K, V); N]> {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    append_pairs(res.headers, self.0);
    Ok(res)
  }
}

impl<K: AsRef<str>, V: AsRef<str>> IntoResponseParts for AppendHeaders<Vec<(K, V)>> {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    append_pairs(res.headers, self.0);
    Ok(res)
  }
}

impl<K: AsRef<str>, V: AsRef<str>> IntoResponseParts for AppendHeaders<&[(K, V)]> {
  type Error = Infallible;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    append_pairs(res.headers, self.0.iter().map(|(k, v)| (k.as_ref(), v.as_ref())));
    Ok(res)
  }
}

impl IntoResponseParts for CookieJar {
  type Error = ServerError;
  #[inline]
  fn into_response_parts<'a>(self, mut res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    self.apply_to_headers(res.headers_mut())?;
    Ok(res)
  }
}

impl IntoResponseParts for SignedCookieJar {
  type Error = ServerError;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    self.into_jar().into_response_parts(res)
  }
}

impl IntoResponseParts for PrivateCookieJar {
  type Error = ServerError;
  #[inline]
  fn into_response_parts<'a>(self, res: ResponseParts<'a>) -> Result<ResponseParts<'a>, Self::Error> {
    self.into_jar().into_response_parts(res)
  }
}

macro_rules! def_resp_wrappers {
  ($($(#[$m:meta])* $ty:ident),* $(,)?) => {
    $($(#[$m])* #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct $ty<T>(pub T);)*
  };
}

def_resp_wrappers!(
  #[cfg(feature = "json")]
  Json, Html, Text, Postcard
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
  status: u16,
  location: String,
}

impl Redirect {
  pub fn to(location: impl Into<String>) -> Self {
    Self::with_status(303, location)
  }

  pub fn temporary(location: impl Into<String>) -> Self {
    Self::with_status(307, location)
  }

  pub fn permanent(location: impl Into<String>) -> Self {
    Self::with_status(308, location)
  }

  pub fn with_status(status: u16, location: impl Into<String>) -> Self {
    Self { status, location: location.into() }
  }
}

macro_rules! impl_into_resp {
  ($($(#[$m:meta])* impl[$($g:tt)*] $t:ty => |$s:ident, $r:ident| $b:expr;)*) => {
    $($(#[$m])* impl<$($g)*> IntoResponse for $t { fn into_response($s, $r: &Response) -> Res<()> { $b } })*
  };
}

impl_into_resp! {
  impl[] () => |self, r| {
    if !r.is_finalized() {
      let mut g = lock(&r.slot.inner);
      if !r.slot.finalized.load(Ordering::Acquire) {
        g.set_body(FinalizedBody::Empty);
        r.slot.finalized.store(true, Ordering::Release);
      }
    }
    Ok(())
  };
  impl[] String => |self, r| { r.text(self); Ok(()) };
  impl[] &'static str => |self, r| {
    let mut g = lock(&r.slot.inner);
    set_static_ct(&mut g.data.headers, CT_TEXT_PLAIN, false);
    g.set_body(FinalizedBody::from_static(self.as_bytes()));
    r.slot.finalized.store(true, Ordering::Release);
    Ok(())
  };
  impl[] Bytes => |self, r| { r.bytes(self); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] NativeBytes => |self, r| { r.native_bytes(self); Ok(()) };
  impl[] Vec<u8> => |self, r| { lock(&r.slot.inner).set_body(FinalizedBody::from_vec(self)); r.slot.finalized.store(true, Ordering::Release); Ok(()) };
  impl[] &'static [u8] => |self, r| { lock(&r.slot.inner).set_body(FinalizedBody::from_static(self)); r.slot.finalized.store(true, Ordering::Release); Ok(()) };
  impl[] HttpResponseData => |self, r| { r.apply_data(self); Ok(()) };
  impl[] Option<HttpResponseData> => |self, r| { if let Some(d) = self { r.apply_data(d); } Ok(()) };
  #[cfg(feature = "json")] impl[T: Serialize] Json<T> => |self, r| { r.json(&self.0)?; Ok(()) };
  impl[T: Serialize] Postcard<T> => |self, r| { r.postcard(&self.0)?; Ok(()) };
  impl[T: Into<String>] Html<T> => |self, r| { r.html(self.0); Ok(()) };
  impl[T: Into<String>] Text<T> => |self, r| { r.text(self.0); Ok(()) };
  impl[] Redirect => |self, r| { r.redirect_with_status(self.status, &self.location)?; Ok(()) };
  #[cfg(feature = "ssr")] impl[] cordis_ssr::PreparedStream => |self, r| { r.set_prepared_stream(self); Ok(()) };
  impl[T: IntoResponse] (u16, T) => |self, r| { self.1.into_response(r)?; r.status(self.0); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] ntex::http::StatusCode => |self, r| { r.finish_with(|d| d.set_status(self.as_u16()), FinalizedBody::Empty); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[T: IntoResponse] (ntex::http::StatusCode, T) => |self, r| { self.1.into_response(r)?; r.status(self.0.as_u16()); Ok(()) };
  impl[] Headers => |self, r| part_into_response(self, r);
  impl[K: AsRef<str>, V: AsRef<str>, const N: usize] [(K, V); N] => |self, r| part_into_response(self, r);
  impl[] CookieJar => |self, r| part_into_response(self, r);
  impl[] SignedCookieJar => |self, r| part_into_response(self, r);
  impl[] PrivateCookieJar => |self, r| part_into_response(self, r);
  impl[T: IntoResponse, E: Into<ServerError>] Result<T, E> => |self, r| match self { Ok(v) => v.into_response(r), Err(e) => Err(e.into()) };
}

impl<I> IntoResponse for AppendHeaders<I>
where
  Self: IntoResponseParts,
{
  fn into_response(self, res: &Response) -> Res<()> {
    part_into_response(self, res)
  }
}

macro_rules! impl_into_response_tuples {
  () => {};
  ($head:ident : $H:ident $(, $rest:ident : $R:ident)*) => {
    impl_into_response_tuples!($($rest : $R),*);
    impl_into_response_tuples!(@impl ($H, $($R,)* B) => ($head, $($rest,)* body), body, batch => {}; [$head : $H $(, $rest : $R)*]);
    impl_into_response_tuples!(@impl (u16, $H, $($R,)* B) => (status, $head, $($rest,)* body), body, batch => { batch.status(status); }; [$head : $H $(, $rest : $R)*]);
    #[cfg(not(target_arch = "wasm32"))]
    impl_into_response_tuples!(@impl (ntex::http::StatusCode, $H, $($R,)* B) => (status, $head, $($rest,)* body), body, batch => { batch.status(status.as_u16()); }; [$head : $H $(, $rest : $R)*]);
  };
  (@impl $tuple_ty:ty => $pat:pat, $body:ident, $batch:ident => $finish:block; [$($p:ident : $T:ident),+]) => {
    impl<$($T: IntoResponseParts,)+ B: IntoResponse> IntoResponse for $tuple_ty {
      fn into_response(self, res: &Response) -> Res<()> {
        let $pat = self;
        $body.into_response(res)?;
        res.batch(|$batch| {
          let mut parts = ResponseParts { headers: $batch.headers_mut() };
          $(parts = $p.into_response_parts(parts).map_err(Into::into)?;)+
          let _ = parts;
          $finish
          Ok(())
        })
      }
    }
  };
}

impl_into_response_tuples!(p1: P1, p2: P2, p3: P3, p4: P4);
