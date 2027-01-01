pub use cordis_http::mime_type_for_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
  #[default]
  #[serde(alias = "Ignore")]
  Ignore,
  #[serde(alias = "Deny")]
  Deny,
  #[serde(alias = "Allow")]
  Allow,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticConfig {
  pub root: String,
  pub index: Vec<String>,
  pub extensions: Vec<String>,
  pub dotfiles: DotfilesPolicy,
  pub etag: bool,
  pub last_modified: bool,
  pub max_age: u64,
  pub immutable: bool,
  pub cache_control: bool,
  pub redirect: bool,
  pub precompressed: bool,
  pub fallthrough: bool,
  pub accept_ranges: bool,
  pub spa_fallback: Option<String>,
  pub exclude: Vec<String>,
  pub headers: BTreeMap<String, String>,
  pub disposition: Option<crate::DispositionType>,
  pub error_pages: BTreeMap<u16, String>,
}
impl Default for StaticConfig {
  fn default() -> Self {
    Self {
      root: String::new(),
      index: vec!["index.html".into()],
      extensions: vec![],
      dotfiles: DotfilesPolicy::Ignore,
      etag: true,
      last_modified: true,
      max_age: 0,
      immutable: false,
      cache_control: true,
      redirect: true,
      precompressed: false,
      fallthrough: true,
      accept_ranges: true,
      spa_fallback: None,
      exclude: vec![],
      headers: BTreeMap::new(),
      disposition: None,
      error_pages: BTreeMap::new(),
    }
  }
}
impl StaticConfig {
  pub fn new(root: impl Into<String>) -> Self {
    Self { root: root.into(), ..Self::default() }
  }
}
pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  let s = SchemaType::string;
  let b = SchemaType::boolean;
  let u0 = || SchemaType::integer_range(Some(0), None);
  let sa = || SchemaType::array(s()).build();
  let item = SchemaType::object()
    .required_field("root", s().non_empty())
    .field("index", sa(), false)
    .field("extensions", sa(), false)
    .field("dotfiles", SchemaType::one_of(["ignore", "Ignore", "deny", "Deny", "allow", "Allow"]), false)
    .field("etag", b(), false)
    .field("last_modified", b(), false)
    .field("max_age", u0(), false)
    .field("immutable", b(), false)
    .field("cache_control", b(), false)
    .field("redirect", b(), false)
    .field("precompressed", b(), false)
    .field("fallthrough", b(), false)
    .field("accept_ranges", b(), false)
    .field("spa_fallback", s().optional(), false)
    .field("exclude", sa(), false)
    .field("headers", SchemaType::map(s()), false)
    .field("disposition", SchemaType::one_of(["inline", "Inline", "attachment", "Attachment"]).optional(), false)
    .field("error_pages", SchemaType::map(s()), false)
    .build();
  SchemaType::union([item.clone(), SchemaType::array(item).build()])
}
pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
  let trimmed = crate::http::trim_http_ows(hdr);
  bail_if!(!trimmed.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"bytes=")) || trimmed.as_bytes()[6..].contains(&b','), Ok(None));
  let (s, e) = trimmed[6..].split_once('-').filter(|_| total > 0).ok_or("range")?;
  let (s, e) = (crate::http::trim_http_ows(s), crate::http::trim_http_ows(e));
  let (a, b) = if s.is_empty() {
    (total.saturating_sub(cordis_integrity::parse_ascii_u64(e.as_bytes()).filter(|&n| n > 0).ok_or("range")?), total - 1)
  } else {
    (cordis_integrity::parse_ascii_u64(s.as_bytes()).ok_or("range")?, if e.is_empty() { total - 1 } else { cordis_integrity::parse_ascii_u64(e.as_bytes()).ok_or("range")?.min(total - 1) })
  };
  (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::StaticConfig;
  use crate::server::router::prefix_from_path;
  use crate::{HttpRoute, RouteOptions, Server, ServerError};
  use cordis_core::Context;
  use cordis_fs::Fs;
  use std::sync::Arc;

  pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
    let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
    let prefix = srv.resolve_intercept().path.map_or_default(prefix_from_path);
    let st = Arc::new(crate::runtime::response::StaticFileService::new(fs, cfg, prefix)?);
    srv.all(
      ctx,
      "/*path",
      Arc::new(move |req, res, next| {
        let st = Arc::clone(&st);
        Box::pin(async move { st.serve(req, res, next).await })
      }),
      RouteOptions::new(),
    )
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::register;
