use super::*;

impl HmrHttpControl {
  const CLIENT_JS: &str = include_str!("../../assets/hmr_client.js");
  fn random_hex_token_32() -> Result<String, HmrError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| HmrError::Invalid(format!("OS CSPRNG unavailable for HMR token generation: {e}")))?;
    Ok(encode_hex_lower(&bytes))
  }
  pub fn try_new(hmr: WasmHmr) -> Result<Self, HmrError> {
    Self::try_with_token(hmr, Self::random_hex_token_32()?)
  }
  pub fn with_max_sse_subscribers(mut self, max: usize) -> Self {
    self.sse_permits = Arc::new(tokio::sync::Semaphore::new(max));
    self
  }
  fn fail_closed(hmr: WasmHmr) -> Self {
    let d = blake3_hash(b"cordis-hmr-csprng-unavailable");
    Self { hmr, auth_token: Arc::from(""), auth_digest: d, events_cookie_token: Arc::from(""), events_cookie_digest: d, sse_permits: Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)) }
  }
  pub fn new(hmr: WasmHmr) -> Self {
    Self::try_new(hmr.clone()).unwrap_or_else(|_| Self::fail_closed(hmr))
  }
  pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
    Self::try_with_token(hmr.clone(), token).unwrap_or_else(|_| Self::fail_closed(hmr))
  }
  pub fn auth_token(&self) -> &str {
    &self.auth_token
  }
  fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
    expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
  }
  fn apply_cors(res: &Response, req: &Request) {
    Self::single_hdr(req, "origin", 128).map(str::trim).filter(|o| Self::is_loopback(o, false)).into_iter().for_each(|o| {
      res.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
    });
  }
  fn single_hdr<'a>(req: &'a Request, name: &str, max: usize) -> Option<&'a str> {
    let vals = req.headers().get_all(name);
    (vals.len() == 1 && vals[0].len() <= max).then(|| vals[0])
  }
  pub fn try_with_token(hmr: WasmHmr, token: impl Into<String>) -> Result<Self, HmrError> {
    let token = token.into();
    let (auth_digest, ect) = (blake3_hash(token.as_bytes()), if token.is_empty() { String::new() } else { Self::random_hex_token_32()? });
    let (ecd, sem) = (blake3_hash(ect.as_bytes()), Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)));
    Ok(Self { hmr, auth_token: Arc::from(token), auth_digest, events_cookie_token: Arc::from(ect), events_cookie_digest: ecd, sse_permits: sem })
  }
  pub fn mount(&self, ctx: &Context, server: &Server) -> Result<Arc<cordis_server::FallbackHandle>, ServerError> {
    let ctrl = self.clone();
    server.fallback(
      ctx,
      async_middleware(move |req, res, _next| {
        let ctrl = ctrl.clone();
        async move { ctrl.handle_request(&req, &res).await.map(|()| None) }
      }),
    )
  }
  pub fn mount_client_routes(&self, ctx: &Context, server: &Server) -> Result<Vec<Arc<cordis_server::HttpRoute>>, ServerError> {
    let mut routes = Vec::with_capacity(3);
    for (method, path) in [("GET", HMR_CLIENT_ROUTE), ("HEAD", HMR_CLIENT_ROUTE), ("GET", HMR_EVENTS_ROUTE)] {
      let ctrl = self.clone();
      routes.push(server.on(ctx, method, path, move |req, res| {
        let ctrl = ctrl.clone();
        async move { ctrl.handle_request(&req, &res).await }
      })?);
    }
    Ok(routes)
  }
  fn has_bearer(&self, req: &Request) -> bool {
    Self::single_hdr(req, "authorization", 4096).is_some_and(|raw| {
      let s = raw.trim();
      s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
    })
  }
  fn has_cookie(&self, req: &Request) -> bool {
    let (mut bytes, mut pairs, mut cookies) = (0usize, 0usize, HashMap::new());
    for raw in req.headers().get_all("cookie") {
      (bytes, pairs) = (bytes + raw.len(), pairs + raw.split(';').filter(|s| s.contains('=')).count());
      let true = (bytes <= 4096 && pairs <= 64) else { return false };
      parse_cookie_header_into(raw, &mut cookies);
    }
    cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
  }
  fn reply_text(res: &Response, code: u16, msg: impl Into<String>) {
    res.status(code).text(msg);
  }
  pub async fn handle_request(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    res.status(200);
    let true = Self::is_valid_loopback_request(req) else {
      Self::reply_text(res, 403, "forbidden");
      return Ok(());
    };
    match (req.method(), req.path()) {
      ("GET" | "HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js(req, res, req.method() == "HEAD"),
      ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => self.handle_events(req, res),
      ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => return self.handle_reload(req, res).await,
      _ if !self.has_bearer(req) => Self::reply_text(res, 401, "unauthorized"),
      _ => Self::reply_text(res, 404, "not found"),
    }
    Ok(())
  }
  fn handle_client_js(&self, req: &Request, res: &Response, head: bool) {
    let false = (self.auth_token.is_empty() || self.events_cookie_token.is_empty()) else {
      Self::reply_text(res, 401, "unauthorized");
      return;
    };
    let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
    res.set_header("cache-control", "no-store");
    let Ok(()) = res.set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts).map(|_| ()) else {
      Self::reply_text(res, 500, "invalid cookie");
      return;
    };
    if head { _ = (Self::apply_cors(res, req), res.no_content()) } else { _ = res.set_header("content-type", JS_CONTENT_TYPE).bytes(Self::CLIENT_JS.as_bytes()) }
  }
  async fn handle_reload(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    let true = Self::single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)) else {
      Self::reply_text(res, 415, "requires application/x-postcard");
      return Ok(());
    };
    let Ok(body) = req.bytes().await.map_err(|e| Self::reply_text(res, 400, e.to_string())) else { return Ok(()) };
    let parsed = if body.is_empty() {
      HmrReloadRequest::default()
    } else {
      let Ok(v) = decode_postcard::<HmrReloadRequest>(&body).map_err(|e| Self::reply_text(res, 400, e.to_string())) else { return Ok(()) };
      v
    };
    let true = parsed.paths.len() <= MAX_HMR_RELOAD_PATHS else {
      Self::reply_text(res, 400, format!("too many reload paths (max {MAX_HMR_RELOAD_PATHS})"));
      return Ok(());
    };
    let false = parsed.paths.iter().any(|p| p.len() > MAX_HMR_RELOAD_PATH_LEN) else {
      Self::reply_text(res, 400, format!("reload path exceeds maximum length of {MAX_HMR_RELOAD_PATH_LEN} bytes"));
      return Ok(());
    };
    res.postcard(&HmrReloadResponse { results: self.hmr.reload_paths(&parsed.paths).await }).map(|_| ())
  }
  fn handle_events(&self, req: &Request, res: &Response) {
    let Ok(permit) = Arc::clone(&self.sse_permits).try_acquire_owned() else {
      Self::apply_cors(res, req);
      res.status(429).text("too many HMR event subscribers");
      return;
    };
    let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
    let body = stream::unfold((true, rx, seq, permit), |(first, mut rx, mut s, permit)| async move {
      let mk = |seq, event| HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
      let env = if first {
        mk(s, ReloadEvent::Connected { latest_seq: s })
      } else {
        match rx.recv().await {
          Ok(env) => (s = env.seq, env).1,
          Err(RecvError::Lagged(n)) => mk(s, ReloadEvent::FullReload { reason: format!("lagged {n}") }),
          Err(RecvError::Closed) => return None,
        }
      };
      Some((Self::encode_sse(&env), (false, rx, s, permit)))
    });
    Self::apply_cors(res, req);
    res.sse(body);
  }
  fn is_valid_loopback_request(req: &Request) -> bool {
    let true = Self::single_hdr(req, "host", 128).is_some_and(|h| {
      let h = h.trim();
      let false = (h.is_empty() || h.contains(['/', '?', '#', '@', '\\'])) else { return false };
      let (mut buf, end) = ([0u8; 7 + 128], 7 + h.len());
      _ = (buf[..7].copy_from_slice(b"http://"), buf[7..end].copy_from_slice(h.as_bytes()));
      std::str::from_utf8(&buf[..end]).is_ok_and(|url| Self::is_loopback(url, false))
    }) else {
      return false;
    };
    let allow_ss = matches!((req.method(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
    let saw_ss = match req.headers().get_all("sec-fetch-site").as_slice() {
      [] => false,
      [t] if t.len() <= 32 => match t.trim() {
        s if s.eq_ignore_ascii_case("same-origin") || s.eq_ignore_ascii_case("none") => false,
        s if allow_ss && s.eq_ignore_ascii_case("same-site") => true,
        _ => return false,
      },
      _ => return false,
    };
    [("origin", 128, false), ("referer", 2048, true)].into_iter().all(|(n, max, ap)| req.headers().get_all(n).into_iter().all(|s| s.len() <= max && Self::is_loopback(s.trim(), ap)))
      && (!saw_ss || req.headers().contains("origin") || req.headers().contains("referer"))
  }
  fn is_loopback(raw: &str, allow_path: bool) -> bool {
    let Some(url) = (!raw.contains('\\')).then(|| Url::parse(raw).ok()).flatten() else { return false };
    let true = (matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none() && url.port() != Some(0)) else { return false };
    let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
    let false = after.split(['/', '?', '#']).next().unwrap_or("").contains('@') else { return false };
    let ok = match url.host() {
      Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
      Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
      Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
      _ => false,
    };
    ok && (allow_path || (url.path() == "/" && url.query().is_none() && url.fragment().is_none() && !raw.ends_with(['/', ':', '?', '#'])))
  }
  #[doc(hidden)]
  pub fn encode_sse(env: &HmrEventEnvelope) -> Result<SseEvent, ServerError> {
    struct StructAsVariant<T>(T);
    impl<T: serde::ser::SerializeStruct> serde::ser::SerializeStructVariant for StructAsVariant<T> {
      type Ok = T::Ok;
      type Error = T::Error;
      fn serialize_field<V: ?Sized + Serialize>(&mut self, k: &'static str, v: &V) -> Result<(), Self::Error> {
        self.0.serialize_field(k, v)
      }
      fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
      }
    }
    struct UntaggedStructVariant<S>(S);
    impl<S: serde::Serializer> serde::Serializer for UntaggedStructVariant<S> {
      type Ok = S::Ok;
      type Error = S::Error;
      type SerializeSeq = S::SerializeSeq;
      type SerializeTuple = S::SerializeTuple;
      type SerializeTupleStruct = S::SerializeTupleStruct;
      type SerializeTupleVariant = S::SerializeTupleVariant;
      type SerializeMap = S::SerializeMap;
      type SerializeStruct = S::SerializeStruct;
      type SerializeStructVariant = StructAsVariant<S::SerializeStruct>;
      fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_bool(v)
      }
      fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_i8(v)
      }
      fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_i16(v)
      }
      fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_i32(v)
      }
      fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_i64(v)
      }
      fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_u8(v)
      }
      fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_u16(v)
      }
      fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_u32(v)
      }
      fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_u64(v)
      }
      fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_f32(v)
      }
      fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_f64(v)
      }
      fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_char(v)
      }
      fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_str(v)
      }
      fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_bytes(v)
      }
      fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_none()
      }
      fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_some(v)
      }
      fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit()
      }
      fn serialize_unit_struct(self, n: &'static str) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_struct(n)
      }
      fn serialize_unit_variant(self, n: &'static str, i: u32, v: &'static str) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_variant(n, i, v)
      }
      fn serialize_newtype_struct<T: ?Sized + Serialize>(self, n: &'static str, v: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_newtype_struct(n, v)
      }
      fn serialize_newtype_variant<T: ?Sized + Serialize>(self, n: &'static str, i: u32, v: &'static str, val: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_newtype_variant(n, i, v, val)
      }
      fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.0.serialize_seq(len)
      }
      fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.0.serialize_tuple(len)
      }
      fn serialize_tuple_struct(self, n: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.0.serialize_tuple_struct(n, len)
      }
      fn serialize_tuple_variant(self, n: &'static str, i: u32, v: &'static str, len: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.0.serialize_tuple_variant(n, i, v, len)
      }
      fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.0.serialize_map(len)
      }
      fn serialize_struct(self, n: &'static str, len: usize) -> Result<Self::SerializeStruct, Self::Error> {
        self.0.serialize_struct(n, len)
      }
      fn serialize_struct_variant(self, _n: &'static str, _i: u32, variant: &'static str, len: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.0.serialize_struct(variant, len).map(StructAsVariant)
      }
    }
    struct UntaggedEvent<'a>(&'a ReloadEvent);
    impl Serialize for UntaggedEvent<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(UntaggedStructVariant(s))
      }
    }
    #[derive(Serialize)]
    struct SsePayload<'a> {
      seq: u64,
      timestamp_ms: u64,
      #[serde(rename = "type")]
      kind: &'static str,
      event: UntaggedEvent<'a>,
    }
    let data = serde_json::to_string(&SsePayload { seq: env.seq, timestamp_ms: env.timestamp_ms, kind: env.event.event_type(), event: UntaggedEvent(&env.event) })
      .map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(SseEvent::new().id(env.seq.to_string())?.event(env.event.event_type())?.data(data))
  }
}
impl HmrServerHandle {
  pub fn addr(&self) -> SocketAddr {
    self.addr
  }
  pub async fn shutdown(self) {
    self.server.close().await;
    let _ = self.ctx.fiber().dispose().await;
  }
  pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
    Self::start_with_port_fallback(port, true, ctrl).await
  }
  pub async fn start_with_port_fallback(port: u16, strict_port: bool, ctrl: HmrHttpControl) -> Result<Self, String> {
    let ctx = Context::new();
    let max_port = (!strict_port && port > 0).then(|| port.saturating_add(crate::DEFAULT_DEV_PORT_FALLBACK_RANGE));
    let cfg = ServerConfig { host: "127.0.0.1".into(), port, max_port, compression: CompressionConfig::disabled(), workers: Some(1), ..ServerConfig::default() };
    let server = Server::start(&ctx, cfg).await.map_err(|e| format!("bind HMR server on {}: {e}", loopback_bind_addr(port)))?;
    if let Err(e) = ctrl.mount(&ctx, &server) {
      server.close().await;
      let _ = ctx.fiber().dispose().await;
      return Err(format!("mount HMR routes: {e}"));
    }
    Ok(Self { addr: loopback_bind_addr(server.port()), ctx, server })
  }
}
