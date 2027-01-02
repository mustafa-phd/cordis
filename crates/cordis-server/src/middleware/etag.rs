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
  #[cfg(feature = "compression")]
  use crate::protocol::CompressionConfig;
  use crate::{
    FinalizedBody, Headers, HttpResponseData, Request, Response,
    http::{PreconditionOutcome, evaluate_preconditions, trim_http_ows},
  };
  use ntex::http::header::{CONTENT_LENGTH, ETAG, HeaderValue};

  fn has_no_store(headers: &Headers) -> bool {
    headers.get_all_iter("cache-control").any(|v| v.split(',').any(|tok| trim_http_ows(tok).eq_ignore_ascii_case("no-store")))
  }

  fn set_empty_precondition_response(d: &mut HttpResponseData, status: u16) {
    d.status = status;
    d.status_text = None;
    d.body = FinalizedBody::Empty;
    d.trailers = None;
    d.headers.remove_ntex(&CONTENT_LENGTH);
  }

  fn apply_etag(req: &Request, res: &Response, cfg: &EtagConfig, #[cfg(feature = "compression")] comp: &CompressionConfig) {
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
      #[cfg(feature = "compression")]
      let will_compress = comp.enabled
        && req
          .headers()
          .get_ntex_joined(&ntex::http::header::ACCEPT_ENCODING)
          .is_some_and(|ae| crate::http::compression::select_compression(comp, d.status, Some(ae.as_ref()), &d.headers, Some(body.len() as u64)).is_some());
      #[cfg(not(feature = "compression"))]
      let will_compress = false;
      let mut buf = [0u8; 37];
      let len = format_etag_stack(body, cfg.weak || will_compress, &mut buf);
      let etag_bytes = &buf[..len];
      let Ok(etag_hv) = HeaderValue::from_bytes(etag_bytes) else { return };
      let Ok(etag_str) = std::str::from_utf8(etag_bytes) else { return };
      d.headers.set_ntex_header(ETAG, etag_hv);
      match evaluate_preconditions(req.headers(), Some(etag_str), None, true) {
        PreconditionOutcome::Proceed => {}
        PreconditionOutcome::NotModified => {
          set_empty_precondition_response(d, 304);
          #[cfg(feature = "compression")]
          if will_compress {
            crate::http::append_vary_accept_encoding(&mut d.headers);
          }
        }
        PreconditionOutcome::PreconditionFailed => set_empty_precondition_response(d, 412),
      }
    });
  }

  pub(crate) fn on_send_with_compression(cfg: EtagConfig, #[cfg(feature = "compression")] comp: CompressionConfig) -> crate::OnSendHook {
    std::sync::Arc::new(move |req, res| {
      if cfg.enabled && matches!(req.method(), "GET" | "HEAD") {
        apply_etag(
          &req, &res, &cfg, #[cfg(feature = "compression")]
          &comp,
        );
      }
      Box::pin(std::future::ready(Ok(())))
    })
  }

  pub fn on_send(cfg: EtagConfig) -> crate::OnSendHook {
    on_send_with_compression(
      cfg,
      #[cfg(feature = "compression")]
      CompressionConfig { enabled: false, ..CompressionConfig::default() },
    )
  }

  fn register_scoped(ctx: &cordis_core::Context, prefix: Option<String>, cfg: EtagConfig) -> crate::Res<std::sync::Arc<crate::ServerHookHandle>> {
    let srv = super::super::get_server(ctx)?;
    bail_if!(!cfg.enabled, Ok(srv.noop_hook_handle()));
    #[cfg(feature = "compression")]
    let comp = srv.compression_config().clone();
    srv.on_send(ctx, move |req, res| {
      let in_scope = prefix.as_deref().is_none_or(|pfx| super::super::path_matches_prefix(req.path(), pfx));
      if in_scope && matches!(req.method(), "GET" | "HEAD") {
        apply_etag(
          &req, &res, &cfg, #[cfg(feature = "compression")]
          &comp,
        );
      }
      std::future::ready(Ok(()))
    })
  }

  pub fn register(ctx: &cordis_core::Context, cfg: EtagConfig) -> crate::Res<std::sync::Arc<crate::ServerHookHandle>> {
    register_scoped(ctx, super::super::resolve_scope_prefix(ctx, None), cfg)
  }

  pub fn register_prefix(ctx: &cordis_core::Context, prefix: impl AsRef<str>, cfg: EtagConfig) -> crate::Res<std::sync::Arc<crate::ServerHookHandle>> {
    register_scoped(ctx, super::super::resolve_scope_prefix(ctx, Some(prefix.as_ref())), cfg)
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::on_send_with_compression;
#[cfg(not(target_arch = "wasm32"))]
pub use native::{on_send, register, register_prefix};
