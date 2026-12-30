use super::*;
#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteSegKind<'a> {
  Wildcard,
  OptionalParam,
  RequiredParam,
  InlineDynamic(&'a str),
  Literal(&'a str),
}
fn segments_match_prefix(path_segs: &[&str], prefix_segs: &[&str], case_insensitive: bool) -> bool {
  if prefix_segs.is_empty() {
    return true;
  }
  if path_segs.len() < prefix_segs.len() {
    return false;
  }
  path_segs.iter().zip(prefix_segs).all(|(a, b)| if case_insensitive { a.eq_ignore_ascii_case(b) } else { a == b })
}
fn classify_route_segment(seg: &str) -> RouteSegKind<'_> {
  if seg.starts_with('*') || seg == "{*}" || (seg.starts_with("{*") && seg.ends_with('}')) {
    return RouteSegKind::Wildcard;
  }
  if seg.starts_with(':') {
    return if seg.ends_with('?') { RouteSegKind::OptionalParam } else { RouteSegKind::RequiredParam };
  }
  if seg.starts_with('{') && seg.ends_with('}') && !seg[1..seg.len() - 1].contains(['{', '}']) {
    return if seg.ends_with("?}") { RouteSegKind::OptionalParam } else { RouteSegKind::RequiredParam };
  }
  if seg.contains(':') || seg.contains('{') {
    return RouteSegKind::InlineDynamic(seg);
  }
  RouteSegKind::Literal(seg)
}
fn inline_dynamic_matches_ascii_ci(pattern: &str, target: &str) -> bool {
  let (bytes, mut parts, mut i, mut lit_start, mut wildcards) = (pattern.as_bytes(), Vec::new(), 0usize, 0usize, 0usize);
  while i < bytes.len() {
    if bytes[i] == b':' || bytes[i] == b'{' {
      if i > lit_start {
        parts.push(Some(&bytes[lit_start..i]));
      }
      wildcards += 1;
      if wildcards > MAX_INLINE_DYNAMIC_WILDCARDS {
        return true;
      }
      if !matches!(parts.last(), Some(None)) {
        parts.push(None);
      }
      if bytes[i] == b'{'
        && let Some(close_rel) = bytes[i + 1..].iter().position(|&b| b == b'}')
      {
        i += close_rel + 2;
        lit_start = i;
        continue;
      }
      lit_start = bytes.len();
      break;
    }
    i += 1;
  }
  if lit_start < bytes.len() {
    parts.push(Some(&bytes[lit_start..]));
  }
  let mut rem = target.as_bytes();
  let mut slice = parts.as_slice();
  if wildcards == 0 {
    return match slice {
      [] => rem.is_empty(),
      [Some(lit)] => rem.eq_ignore_ascii_case(lit),
      _ => false,
    };
  }
  if let Some((Some(prefix), rest)) = slice.split_first() {
    if rem.len() < prefix.len() || !rem[..prefix.len()].eq_ignore_ascii_case(prefix) {
      return false;
    }
    rem = &rem[prefix.len()..];
    slice = rest;
  }
  if let Some((Some(suffix), rest)) = slice.split_last() {
    if rem.len() < suffix.len() || !rem[rem.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
      return false;
    }
    rem = &rem[..rem.len() - suffix.len()];
    slice = rest;
  }
  for part in slice {
    let Some(lit) = part else {
      continue;
    };
    if lit.is_empty() {
      continue;
    }
    if rem.len() < lit.len() {
      return false;
    }
    let Some(pos) = (0..=rem.len() - lit.len()).find(|&idx| rem[idx..idx + lit.len()].eq_ignore_ascii_case(lit)) else {
      return false;
    };
    rem = &rem[pos + lit.len()..];
  }
  true
}
fn route_can_shadow_reserved_prefix(path_segs: &[&str], reserved_segs: &[&str]) -> bool {
  if reserved_segs.is_empty() {
    return true;
  }
  if path_segs.iter().filter(|&&seg| matches!(classify_route_segment(seg), RouteSegKind::OptionalParam)).count() > MAX_OPTIONAL_ROUTE_PARAMS {
    return true;
  }
  let r_len = reserved_segs.len();
  let mut reachable = vec![false; r_len + 1];
  reachable[0] = true;
  let mut next = vec![false; r_len + 1];
  for &seg in path_segs {
    next.fill(false);
    let kind = classify_route_segment(seg);
    let mut any = false;
    for r_idx in 0..r_len {
      if !reachable[r_idx] {
        continue;
      }
      match kind {
        RouteSegKind::Wildcard => return true,
        RouteSegKind::OptionalParam => {
          next[r_idx] = true;
          next[r_idx + 1] = true;
          any = true;
        }
        RouteSegKind::RequiredParam => {
          next[r_idx + 1] = true;
          any = true;
        }
        RouteSegKind::InlineDynamic(pat) => {
          if inline_dynamic_matches_ascii_ci(pat, reserved_segs[r_idx]) {
            next[r_idx + 1] = true;
            any = true;
          }
        }
        RouteSegKind::Literal(lit) => {
          if lit.eq_ignore_ascii_case(reserved_segs[r_idx]) {
            next[r_idx + 1] = true;
            any = true;
          }
        }
      }
    }
    if next[r_len] {
      return true;
    }
    if !any {
      return false;
    }
    std::mem::swap(&mut reachable, &mut next);
  }
  reachable[r_len]
}
fn matches_any_prefix(prefixes: &[String], norm_segs: &[&str], matcher: impl Fn(&[&str], &[&str]) -> bool) -> bool {
  let mut pfx_buf = Vec::new();
  prefixes.iter().any(|pfx| {
    let trimmed = pfx.trim();
    if trimmed.is_empty() {
      return false;
    }
    pfx_buf.clear();
    pfx_buf.extend(trimmed.split('/').filter(|s| !s.is_empty()));
    matcher(norm_segs, &pfx_buf)
  })
}
pub(super) fn validate_plugin_route_path(path: &str, reserved_prefixes: &[String], allowed_prefixes: &[String]) -> Result<String, String> {
  if path.len() > MAX_ROUTE_PATH_BYTES {
    return Err(format!("access denied: route path length {} exceeds maximum allowed ({MAX_ROUTE_PATH_BYTES} bytes)", path.len()));
  }
  if !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\\' | '?' | '#')) {
    return Err(format!("access denied: invalid plugin route path {path:?}"));
  }
  if path
    .as_bytes()
    .windows(3)
    .any(|w| w[0] == b'%' && (w[1..].eq_ignore_ascii_case(b"2e") || w[1..].eq_ignore_ascii_case(b"2f") || w[1..].eq_ignore_ascii_case(b"5c") || w[1..].eq_ignore_ascii_case(b"00")))
  {
    return Err(format!("access denied: route path {path:?} cannot contain percent-encoded traversal or control bytes"));
  }
  let trav_err = || format!("access denied: route path {path:?} cannot contain path traversal segments");
  if path.split('/').any(|s| s == "." || s == "..") {
    return Err(trav_err());
  }
  let canonical = cordis_server::RoutePath::new(path).as_str().to_owned();
  let mut norm_segs = Vec::new();
  for seg in canonical.split('/') {
    if seg == "." || seg == ".." {
      return Err(trav_err());
    }
    if !seg.is_empty() {
      norm_segs.push(seg);
      if norm_segs.len() > MAX_ROUTE_SEGMENTS {
        return Err(format!("access denied: route path segment count exceeds maximum allowed ({MAX_ROUTE_SEGMENTS})"));
      }
    }
  }
  if matches_any_prefix(reserved_prefixes, &norm_segs, route_can_shadow_reserved_prefix) {
    return Err(format!("access denied: route path {path:?} targets or shadows a reserved host prefix"));
  }
  if !allowed_prefixes.is_empty() && !matches_any_prefix(allowed_prefixes, &norm_segs, |n, p| segments_match_prefix(n, p, false)) {
    return Err(format!("access denied: route path {path:?} is outside allowed route prefixes"));
  }
  Ok(canonical)
}
#[derive(Clone)]
pub struct WasmHttpBridge {
  server: Server,
  #[cfg(feature = "wasi-http")]
  trust_forwarded_proto: bool,
}
impl WasmHttpBridge {
  pub fn new(server: Server) -> Self {
    Self {
      server,
      #[cfg(feature = "wasi-http")]
      trust_forwarded_proto: false,
    }
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
    self.trust_forwarded_proto = trust;
    self
  }
  pub fn server(&self) -> &Server {
    &self.server
  }
  #[cfg(feature = "wasi-http")]
  pub fn mount_wasi_http_route(&self, ctx: &Context, method: &str, path: impl Into<String>, handle: WasmPluginHandle, max_body_bytes: usize) -> Result<Arc<HttpRoute>, ServerError> {
    let trust_forwarded_proto = self.trust_forwarded_proto;
    let middleware: HttpMiddleware = Arc::new(move |req, res, _next| {
      let handle = handle.clone();
      Box::pin(async move {
        handle_wasi_http_server_request_inner(&handle, &req, &res, max_body_bytes, trust_forwarded_proto).await?;
        Ok(None)
      })
    });
    self.server.register_route(ctx, method, path.into(), middleware, route_opts(max_body_bytes))
  }
}
#[cfg(feature = "wasi-http")]
fn resolve_wasi_incoming_scheme(req: &cordis_server::Request, trust_forwarded_proto: bool) -> Option<String> {
  if trust_forwarded_proto
    && let Some(raw) = req.header_first("x-forwarded-proto")
    && let Some(first) = raw.split(',').next().map(str::trim)
  {
    if first.eq_ignore_ascii_case("https") {
      return Some("https".to_owned());
    }
    if first.eq_ignore_ascii_case("http") {
      return Some("http".to_owned());
    }
  }
  Some("http".to_owned())
}
#[cfg(feature = "wasi-http")]
pub async fn handle_wasi_http_server_request(handle: &WasmPluginHandle, req: &cordis_server::Request, res: &cordis_server::Response, max_body_bytes: usize) -> Result<(), ServerError> {
  handle_wasi_http_server_request_inner(handle, req, res, max_body_bytes, false).await
}
#[cfg(feature = "wasi-http")]
fn for_each_valid_wasi_field(entries: Vec<(String, Vec<u8>)>, is_forbidden: fn(&str) -> bool, mut f: impl FnMut(String, String)) {
  for (k, v) in entries {
    if is_forbidden(&k) || !crate::wire::services::http::is_valid_http_token(&k) || !crate::wire::services::http::is_valid_http_field_value_bytes(&v) {
      continue;
    }
    if let Ok(v_str) = String::from_utf8(v) {
      f(k, v_str);
    }
  }
}
#[cfg(feature = "wasi-http")]
fn build_wasi_trailers(entries: Vec<(String, Vec<u8>)>) -> cordis_server::Headers {
  let mut hdrs = cordis_server::Headers::new();
  for_each_valid_wasi_field(entries, crate::wire::services::http::is_forbidden_http_trailer, |k, v| hdrs.append(k, v));
  hdrs
}
#[cfg(feature = "wasi-http")]
async fn handle_wasi_http_server_request_inner(
  handle: &WasmPluginHandle, req: &cordis_server::Request, res: &cordis_server::Response, max_body_bytes: usize, trust_forwarded_proto: bool,
) -> Result<(), ServerError> {
  use futures_util::StreamExt;
  let (req_stream, inbound_server_overflow) = (req.stream().await?, Arc::new(AtomicBool::new(false)));
  let overflow_flag = Arc::clone(&inbound_server_overflow);
  let body: cordis_http::BoxByteStream = Box::pin(req_stream.map(move |item| {
    item.map_err(|err| {
      if matches!(&err, ServerError::Http(h) if h.status == 413) {
        overflow_flag.store(true, Ordering::Release);
      }
      cordis_http::HttpError::config_error(err.to_string())
    })
  }));
  let incoming = crate::WasiHttpStreamingIncomingRequest {
    method: req.method().to_owned(),
    scheme: resolve_wasi_incoming_scheme(req, trust_forwarded_proto),
    authority: req.header_first("host").map(str::to_owned),
    path_with_query: Some(req.url().to_owned()),
    headers: req.headers().iter().map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec())).collect(),
    body,
    trailers: None,
    max_body_bytes,
    between_bytes_timeout: Some(Duration::from_millis(DEFAULT_INBOUND_STREAM_TIMEOUT_MS)),
  };
  let resp = match handle.handle_wasi_http_request_streaming(incoming).await {
    Ok(resp) => resp,
    Err(err) if err.is_payload_too_large() || inbound_server_overflow.load(Ordering::Acquire) => return Err(payload_too_large()),
    Err(_) => return Err(HttpError::new(502, Some("Bad Gateway")).with_code("WASI_HTTP_BAD_GATEWAY").into()),
  };
  let mut trailers_rx = resp.take_trailers_receiver();
  res.status(resp.status);
  for_each_valid_wasi_field(resp.headers, crate::wire::services::http::is_forbidden_http_header, |k, v| {
    res.append_header(k, v);
  });
  let map_body = |b: cordis_http::BoxByteStream| -> BoxByteStream { Box::pin(b.map(|item| item.map_err(|e| ServerError::internal(e.to_string())))) };
  match trailers_rx.try_recv() {
    Ok(Ok(None)) | Ok(Err(_)) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
      res.stream(map_body(resp.body));
    }
    Ok(Ok(Some(entries))) => {
      let slot = cordis_server::ResponseTrailers::new();
      slot.set(build_wasi_trailers(entries));
      res.stream_with_trailers(map_body(resp.body), slot);
    }
    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
      let slot = cordis_server::ResponseTrailers::new();
      let wrapped = Box::pin(stream::unfold((resp.body, Some(trailers_rx), slot.clone()), |(mut body, mut rx, slot)| async move {
        if let Some(item) = body.next().await {
          return Some((item.map_err(|e| ServerError::internal(e.to_string())), (body, rx, slot)));
        }
        if let Some(rx) = rx.take()
          && let Ok(Ok(Some(entries))) = rx.await
        {
          slot.set(build_wasi_trailers(entries));
        }
        None
      }));
      res.stream_with_trailers(wrapped, slot);
    }
  }
  Ok(())
}
