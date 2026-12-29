//! Server middlewares: built-in `tracing` and feature-gated `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`.

#[cfg(all(not(target_arch = "wasm32"), any(feature = "acl", feature = "cors", feature = "rate-limit")))]
macro_rules! on_request {
  ($ctx:expr, $f:expr) => {
    $ctx.on_cascade_async::<crate::ServerRequestEvent, _>($f, Default::default())
  };
}
#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "cors")]
pub mod cors;
#[cfg(feature = "forwarded")]
pub mod forwarded;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "static-files")]
pub mod static_files;
pub mod tracing;
