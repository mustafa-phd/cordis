use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EtagConfig {
  pub enabled: bool,
  pub weak: bool,
  pub min_size: usize,
  pub max_size: Option<usize>,
}

impl Default for EtagConfig {
  fn default() -> Self {
    Self { enabled: true, weak: true, min_size: 0, max_size: None }
  }
}

impl EtagConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_enabled(mut self, enabled: bool) -> Self {
    (self.enabled = enabled, self).1
  }
  pub fn with_weak(mut self, weak: bool) -> Self {
    (self.weak = weak, self).1
  }
  pub fn with_min_size(mut self, min_size: usize) -> Self {
    (self.min_size = min_size, self).1
  }
  pub fn with_max_size(mut self, max_size: Option<usize>) -> Self {
    (self.max_size = max_size, self).1
  }
}

pub(super) fn config_schema() -> cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  SchemaType::object()
    .field("enabled", SchemaType::boolean(), false)
    .field("weak", SchemaType::boolean(), false)
    .field("min_size", super::schema_u0(), false)
    .field("max_size", super::schema_u0().optional(), false)
    .build()
}

fn format_etag_stack(body: &[u8], weak: bool, buf: &mut [u8; 37]) -> usize {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(body);
  let digest = h.finalize();
  let bytes = &digest.as_bytes()[..16];
  let mut pos = 0usize;
  if weak {
    buf[0] = b'W';
    buf[1] = b'/';
    pos = 2;
  }
  buf[pos] = b'"';
  pos += 1;
  for &b in bytes {
    buf[pos] = HEX[usize::from(b >> 4)];
    buf[pos + 1] = HEX[usize::from(b & 0x0f)];
    pos += 2;
  }
  buf[pos] = b'"';
  pos + 1
}

/// Computes the ETag header value for a response body using BLAKE3 (first 16 bytes, hex-encoded).
pub fn compute_etag(body: &[u8], weak: bool) -> String {
  let mut buf = [0u8; 37];
  let len = format_etag_stack(body, weak, &mut buf);
  String::from_utf8(buf[..len].to_vec()).expect("ETag is valid ASCII")
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{EtagConfig, format_etag_stack};
  use crate::{
    FinalizedBody, Headers, Request, Response,
    http::{PreconditionOutcome, evaluate_preconditions, trim_http_ows},
  };
  use ntex::http::header::{CONTENT_LENGTH, ETAG, HeaderValue};

  fn has_no_store(headers: &Headers) -> bool {
    headers.get_all_iter("cache-control").any(|v| v.split(',').any(|tok| trim_http_ows(tok).eq_ignore_ascii_case("no-store")))
  }

  fn apply_etag(req: &Request, res: &Response, cfg: &EtagConfig) {
    res.with_data(|d, fin| {
      if !*fin || !(200..300).contains(&d.status) || matches!(d.status, 204..=206) {
        return;
      }
      if d.headers.get_ntex_first(&ETAG).is_some() || has_no_store(&d.headers) {
        return;
      }
      let body = match &d.body {
        FinalizedBody::Empty if req.method() == "HEAD" => return,
        FinalizedBody::Empty => &[][..],
        FinalizedBody::Bytes(b) => b.as_ref(),
        FinalizedBody::Head { .. } | FinalizedBody::Stream { .. } | FinalizedBody::NativeStream { .. } => return,
      };
      if body.len() < cfg.min_size || cfg.max_size.is_some_and(|max| body.len() > max) {
        return;
      }
      let mut buf = [0u8; 37];
      let len = format_etag_stack(body, cfg.weak, &mut buf);
      let etag_bytes = &buf[..len];
      let Ok(etag_hv) = HeaderValue::from_bytes(etag_bytes) else { return };
      let Ok(etag_str) = std::str::from_utf8(etag_bytes) else { return };
      d.headers.set_ntex_header(ETAG, etag_hv);
      match evaluate_preconditions(req.headers(), Some(etag_str), None, true) {
        PreconditionOutcome::Proceed => {}
        PreconditionOutcome::NotModified => {
          d.status = 304;
          d.status_text = None;
          d.body = FinalizedBody::Empty;
          d.trailers = None;
          d.headers.remove_ntex(&CONTENT_LENGTH);
        }
        PreconditionOutcome::PreconditionFailed => {
          d.status = 412;
          d.status_text = None;
          d.body = FinalizedBody::Empty;
          d.trailers = None;
          d.headers.remove_ntex(&CONTENT_LENGTH);
        }
      }
    });
  }

  pub fn register(ctx: &cordis_core::Context, cfg: EtagConfig) -> crate::Res<std::sync::Arc<crate::ServerHookHandle>> {
    let srv = ctx.get_named::<crate::Server>("std:server").ok_or_else(|| crate::ServerError::internal("std:server not registered"))?;
    bail_if!(!cfg.enabled, Ok(srv.noop_hook_handle()));
    srv.on_send(ctx, move |req, res| {
      if matches!(req.method(), "GET" | "HEAD") {
        apply_etag(&req, &res, &cfg);
      }
      std::future::ready(Ok(()))
    })
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::register;
