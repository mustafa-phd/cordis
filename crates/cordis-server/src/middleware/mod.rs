//! Server middlewares: built-in `etag`, `tracing` and feature-gated `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`.

#[cfg(all(not(target_arch = "wasm32"), any(feature = "cors", feature = "rate-limit")))]
macro_rules! on_request {
  ($ctx:expr, $f:expr) => {
    $ctx.on_cascade_async::<crate::ServerRequestEvent, _>($f, Default::default())
  };
}
#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "cors")]
pub mod cors;
pub mod etag;
#[cfg(feature = "forwarded")]
pub mod forwarded;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "static-files")]
pub mod static_files;
pub mod tracing;

pub(super) fn schema_str_array() -> cordis_spec::SchemaType {
  cordis_spec::SchemaType::array(cordis_spec::SchemaType::string()).build()
}

pub(super) fn schema_u0() -> cordis_spec::SchemaType {
  cordis_spec::SchemaType::integer_range(Some(0), None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn get_server(ctx: &cordis_core::Context) -> crate::Res<cordis_core::Scoped<crate::Server>> {
  ctx.get_named::<crate::Server>("std:server").ok_or_else(|| crate::ServerError::internal("std:server not registered"))
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn normalize_scope_prefix(prefix: &str) -> Option<String> {
  let norm = crate::RoutePath::new(prefix);
  (norm.as_str() != "/").then(|| norm.as_str().trim_end_matches('/').to_owned())
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(super) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
  path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn resolve_server_prefix(ctx: &cordis_core::Context) -> Option<String> {
  let srv = ctx.get_named::<crate::Server>("std:server")?;
  let path = srv.resolve_intercept().path?;
  normalize_scope_prefix(&path)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn combine_server_prefix(ctx: &cordis_core::Context, prefix: &str) -> Option<String> {
  let base = resolve_server_prefix(ctx);
  let sub = normalize_scope_prefix(prefix);
  match (base, sub) {
    (Some(b), Some(s)) => Some(format!("{b}{s}")),
    (Some(b), None) => Some(b),
    (None, Some(s)) => Some(s),
    (None, None) => None,
  }
}

pub(crate) fn add_config_schema_fields(mut b: cordis_spec::ObjectBuilder) -> cordis_spec::ObjectBuilder {
  #[cfg(feature = "forwarded")]
  {
    b = b.field("trust_proxy", forwarded::trust_proxy_schema(), false).with_description("Trusted reverse proxy configuration");
    b = b.field("forwarded_headers", forwarded::forwarded_header_policy_schema(), false).with_description("Forwarded vs X-Forwarded-* header precedence policy");
  }
  #[cfg(feature = "acl")]
  {
    b = b.field("acl", acl::config_schema().optional(), false).with_description("Host access control list middleware configuration");
  }
  #[cfg(feature = "cors")]
  {
    b = b.field("cors", cors::config_schema().optional(), false).with_description("Cross-Origin Resource Sharing middleware configuration");
  }
  b = b.field("etag", etag::config_schema().optional(), false).with_description("Automatic ETag generation and conditional request middleware configuration");
  #[cfg(feature = "rate-limit")]
  {
    b = b.field("rate_limit", rate_limit::config_schema().optional(), false).with_description("In-memory sliding-window rate limiter middleware configuration");
  }
  #[cfg(feature = "static-files")]
  {
    b = b.field("static_files", static_files::config_schema().optional(), false).with_description("Static file serving middleware configuration (object or list)");
  }
  b.field("tracing", tracing::config_schema().optional(), false).with_description("Structured HTTP request/response tracing middleware configuration")
}
