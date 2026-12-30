use super::{CT_TEXT_PLAIN, FinalizedBody, HttpResponseData, Response, set_static_ct};
#[cfg(not(target_arch = "wasm32"))]
use crate::NativeBytes;
use crate::{Headers, Res, ServerError};
use bytes::Bytes;
use cordis_core::lock::lock;
use serde::Serialize;
use std::sync::atomic::Ordering;

pub trait IntoResponse: Sized {
  fn into_response(self, res: &Response) -> Res<()>;

  fn to_response_data(self) -> Res<HttpResponseData> {
    let res = Response::new();
    self.into_response(&res)?;
    Ok(res.finalize())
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
  #[cfg(feature = "json")] impl[T: Serialize] Json<T> => |self, r| { r.json(&self.0)?; Ok(()) };
  impl[T: Serialize] Postcard<T> => |self, r| { r.postcard(&self.0)?; Ok(()) };
  impl[T: Into<String>] Html<T> => |self, r| { r.html(self.0); Ok(()) };
  impl[T: Into<String>] Text<T> => |self, r| { r.text(self.0); Ok(()) };
  impl[] Redirect => |self, r| { r.redirect_with_status(self.status, &self.location)?; Ok(()) };
  #[cfg(feature = "ssr")] impl[] cordis_ssr::PreparedStream => |self, r| { r.set_prepared_stream(self); Ok(()) };
  impl[T: IntoResponse] (u16, T) => |self, r| { self.1.into_response(r)?; r.status(self.0); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[] ntex::http::StatusCode => |self, r| { r.finish_with(|d| d.set_status(self.as_u16()), FinalizedBody::Empty); Ok(()) };
  #[cfg(not(target_arch = "wasm32"))] impl[T: IntoResponse] (ntex::http::StatusCode, T) => |self, r| { self.1.into_response(r)?; r.status(self.0.as_u16()); Ok(()) };
  impl[T: IntoResponse] (Headers, T) => |self, r| { self.1.into_response(r)?; r.with_headers(|h| h.override_from(&self.0)); Ok(()) };
  impl[T: IntoResponse, E: Into<ServerError>] Result<T, E> => |self, r| match self { Ok(v) => v.into_response(r), Err(e) => Err(e.into()) };
}
