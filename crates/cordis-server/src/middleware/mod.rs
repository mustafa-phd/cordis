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

pub(crate) fn add_config_schema_fields(mut b: cordis_spec::ObjectBuilder) -> cordis_spec::ObjectBuilder {
  for (k, ty, desc) in [
    #[cfg(feature = "forwarded")]
    ("trust_proxy", forwarded::trust_proxy_schema(), "Trusted reverse proxy configuration"),
    #[cfg(feature = "acl")]
    ("acl", acl::config_schema().optional(), "Host access control list middleware configuration"),
    #[cfg(feature = "cors")]
    ("cors", cors::config_schema().optional(), "Cross-Origin Resource Sharing middleware configuration"),
    #[cfg(feature = "rate-limit")]
    ("rate_limit", rate_limit::config_schema().optional(), "In-memory sliding-window rate limiter middleware configuration"),
    #[cfg(feature = "static-files")]
    ("static_files", static_files::config_schema().optional(), "Static file serving middleware configuration (object or list)"),
    ("tracing", tracing::config_schema().optional(), "Structured HTTP request/response tracing middleware configuration"),
  ] {
    b = b.field(k, ty, false).with_description(desc);
  }
  b
}
