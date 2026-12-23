//! Outbound HTTP `postcard` RPC adapter delegating SSRF and redirects directly to `cordis-http`.

use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_http::{Http, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig};
use cordis_package_wasm::{HttpRpcRequest, HttpRpcResponse, SERVICE_HTTP, WasmRpcService};
use std::sync::Arc;
use url::Url;

#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub max_redirects: usize,
  pub default_timeout_ms: u64,
  pub max_timeout_ms: u64,
}

impl Default for WasmHttpPolicy {
  fn default() -> Self {
    Self { block_private_ips: true, allow_loopback: false, max_redirects: 5, default_timeout_ms: 10_000, max_timeout_ms: 60_000 }
  }
}

impl WasmHttpPolicy {
  pub fn with_allow_loopback(mut self, allow: bool) -> Self {
    self.allow_loopback = allow;
    self
  }
  pub fn with_block_private_ips(mut self, block: bool) -> Self {
    self.block_private_ips = block;
    self
  }
}

pub fn http_client_rpc_service_with_policy(http: Arc<Http>, policy: WasmHttpPolicy) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
    let http = Arc::clone(&http);
    let policy = policy.clone();
    let caller = caller.clone();
    let method = method.to_owned();
    Box::pin(async move {
      if method != "request" {
        return Err(format!("unknown http method \"{method}\""));
      }
      let req: HttpRpcRequest = decode_rpc(&payload)?;
      let parsed = Url::parse(&req.url).map_err(|e| format!("invalid URL {:?}: {e}", req.url))?;
      if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(format!("unsupported HTTP URL scheme {:?}", parsed.scheme()));
      }
      caller.check_outbound_host(&parsed)?;

      let max_bytes = caller.max_payload_bytes();
      if req.body.len() > max_bytes {
        return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.body.len()));
      }

      let max_timeout_ms = policy.max_timeout_ms.max(1);
      let default_timeout_ms = policy.default_timeout_ms.clamp(1, max_timeout_ms);
      let timeout_ms = req.timeout_ms.unwrap_or(default_timeout_ms).clamp(1, max_timeout_ms);
      let mut cfg = RequestConfig::new()
        .method(req.method)
        .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
        .block_private_ips(policy.block_private_ips)
        .allow_loopback(policy.allow_loopback)
        .timeout(timeout_ms);

      for (k, v) in req.headers {
        cfg.config.headers.push_append(k, v);
      }
      if !req.body.is_empty() {
        cfg.body = RequestBody::from(req.body);
      }

      let redirect_caller = caller.clone();
      let max_redirects = policy.max_redirects;
      cfg.on_redirect = Some(Arc::new(move |hop| {
        let rc = redirect_caller.clone();
        Box::pin(async move {
          if hop.hop > max_redirects {
            return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
          }
          rc.check_outbound_host(&hop.to).map_err(HttpError::config_error)?;
          Ok(RedirectAction::default())
        })
      }));

      let (status, headers, body) = tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), async {
        let resp = http.request(&req.url, cfg).await.map_err(|e| e.to_string())?;
        let status = resp.status;
        let headers: Vec<(String, String)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        let body = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();
        Ok::<_, String>((status, headers, body))
      })
      .await
      .map_err(|_| format!("HTTP request timed out after {timeout_ms}ms"))??;
      if body.len() > max_bytes {
        return Err(format!("HTTP response body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len()));
      }
      encode_rpc(&HttpRpcResponse { status, headers, body })
    })
  })
}
