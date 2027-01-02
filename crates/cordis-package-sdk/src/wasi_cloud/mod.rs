//! Ergonomic WASI Cloud (`wasi:keyvalue`, `wasi:config`, `wasi:logging`, `wasi:otel`, `wasi:blobstore`, `wasi:messaging`, `cordis:sql`, `wasmcloud:secrets`) guest wrappers.

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({
    path: "../cordis-package-wasm/wit/wasi-cloud",
    world: "wasi-cloud-sdk",
    generate_all,
    ownership: Borrowing { duplicate_if_necessary: true },
  });
  #[doc(hidden)]
  pub mod messaging_handler {
    wit_bindgen::generate!({
      path: "../cordis-package-wasm/wit/wasi-cloud",
      world: "wasi-messaging-handler",
      ownership: Borrowing { duplicate_if_necessary: true },
      pub_export_macro: true,
      export_macro_name: "export_wasi_messaging_handler",
      with: {
        "wasi:messaging/types@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::types,
        "wasi:messaging/producer@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::producer,
        "wasi:messaging/request-reply@0.2.0-draft": crate::wasi_cloud::wit::wasi::messaging::request_reply,
      },
    });
  }
}

macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr $(; from $src:ty => $map:expr)?) => {
    impl ::core::fmt::Display for $ty { fn fmt(&self, $f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result { let $s = self; $body } }
    impl ::core::error::Error for $ty {}
    $(impl From<$src> for $ty { fn from(err: $src) -> Self { $map(err) } })?
  };
}

macro_rules! impl_wasi_methods {
  ($ty:ty; $($fn:ident($($sig:tt)*) $(-> $ret:ty)? { $wasm:expr $(; native: $native:expr)? })*) => {
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    impl $ty { $(pub fn $fn($($sig)*) $(-> $ret)? { $wasm })* }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    impl $ty { $(#[allow(unused_variables)] pub fn $fn($($sig)*) $(-> $ret)? { impl_wasi_methods!(@nat $($native)?) })* }
  };
  (@nat) => { Err(unsup()) };
  (@nat $native:expr) => { $native };
}

macro_rules! impl_wasi_fns {
  ($($fn:ident($($sig:tt)*) $(-> $ret:ty)? { $wasm:expr $(; native: $native:expr)? })*) => { $(
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    pub fn $fn($($sig)*) $(-> $ret)? { $wasm }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    #[allow(unused_variables)]
    pub fn $fn($($sig)*) $(-> $ret)? { impl_wasi_methods!(@nat $($native)?) }
  )* };
}

macro_rules! impl_unsup {
  ($ty:ty, $ctor:path, $iface:literal) => {
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    fn unsup() -> $ty {
      $ctor(alloc::string::String::from(concat!($iface, " requires wasm32 with the `wasi-cloud` feature")))
    }
  };
}

macro_rules! impl_named_debug {
  ($($ty:ty => $name:literal $(, $field:ident)?;)*) => {
    $(impl ::core::fmt::Debug for $ty {
      fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        let mut s = f.debug_struct($name);
        $(s.field(stringify!($field), &self.$field);)?
        impl_named_debug!(@finish s $(, $field)?)
      }
    })*
  };
  (@finish $s:ident) => { $s.finish_non_exhaustive() };
  (@finish $s:ident, $field:ident) => { $s.finish() };
}

#[path = "blob.rs"]
pub mod blobstore;
pub mod config;
pub mod kv;
pub mod logging;
pub mod messaging;
mod otel;
pub mod secrets;
pub mod sql;

pub use otel::{logs, metrics, tracing};
