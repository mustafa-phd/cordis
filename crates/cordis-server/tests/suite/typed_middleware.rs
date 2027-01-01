use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_server::{
  ClientIp, CookieKey, CookieKeyRing, Extension, Headers, HttpMiddleware, HttpResponseData, IntoResponse, MiddlewareHandler, Redirect, Request, RouteHooks, RouteNext, RouteOptions, ServerConfig,
  ServerError, SignedCookieJar, State, StatusCode, typed_middleware,
};

use crate::common::{check_inject, in_mem};

#[derive(Debug)]
struct AuthCfg {
  token: &'static str,
}

#[derive(Debug)]
struct AuthUser(String);

#[derive(Debug)]
struct SeedExt(&'static str);

#[derive(Debug)]
struct MissingState;

#[derive(Debug)]
struct MissingExt;

fn as_mw<M: MiddlewareHandler<T>, T>(m: M) -> HttpMiddleware {
  typed_middleware(m)
}

#[tokio::test]
async fn server_wrap_typed_auth_guard_ext_and_short_circuit() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  srv.with_state(AuthCfg { token: "secret-123" });
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_ref = Arc::clone(&hits);

  srv
    .wrap_typed(&ctx, |State(cfg): State<AuthCfg>, headers: Headers, req: Request, next: RouteNext| async move {
      let auth = headers.get("authorization").unwrap_or("");
      if auth == format!("Bearer {}", cfg.token) {
        let user = headers.get("x-user").unwrap_or("anonymous").to_owned();
        req.insert_ext(AuthUser(user));
        return next.run().await;
      }
      if headers.get("x-login-redirect") == Some("1") {
        return Ok(Some(Redirect::to("/login").to_response_data()?));
      }
      Ok(Some((StatusCode::UNAUTHORIZED, "unauthorized").to_response_data()?))
    })
    .unwrap();

  srv
    .handle(&ctx, "GET", "/me", move |Extension(user): Extension<AuthUser>| {
      let hits = Arc::clone(&hits_ref);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        format!("hello:{}", user.0)
      }
    })
    .unwrap();

  // Authorized request inserts extension and runs downstream handler
  check_inject(&srv, Request::get("/me").with_header("authorization", "Bearer secret-123").with_header("x-user", "alice"), 200, "hello:alice").await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Unauthorized request short-circuits with 401 and skips downstream handler
  check_inject(&srv, Request::get("/me").with_header("authorization", "Bearer wrong"), 401, "unauthorized").await;
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Redirect short-circuit skips downstream handler and sets Location header
  let redir = srv.inject(Request::get("/me").with_header("x-login-redirect", "1")).await;
  assert_eq!(redir.status, 303);
  assert_eq!(redir.headers.get("location"), Some("/login"));
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn wrap_typed_short_circuit_direct_into_response_and_redirect() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_a = Arc::clone(&hits);
  let hits_b = Arc::clone(&hits);

  let gated = srv.group(&ctx, "/gated").wrap_typed(|_next: RouteNext| async move { (StatusCode::UNAUTHORIZED, "denied") });
  gated
    .handle("GET", "/secret", move || {
      let hits = Arc::clone(&hits_a);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        "never"
      }
    })
    .unwrap();

  let login_only = srv.group(&ctx, "/old").wrap_typed(|_next: RouteNext| async move { Redirect::to("/login") });
  login_only
    .handle("GET", "/page", move || {
      let hits = Arc::clone(&hits_b);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        "never"
      }
    })
    .unwrap();

  check_inject(&srv, Request::get("/gated/secret"), 401, "denied").await;
  let redir = srv.inject(Request::get("/old/page")).await;
  assert_eq!(redir.status, 303);
  assert_eq!(redir.headers.get("location"), Some("/login"));
  assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn wrap_typed_zero_to_eight_extractors_group_hooks_and_adapter() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let key = CookieKey::from_bytes([0x42u8; 32]);
  let ring = CookieKeyRing::new(key);
  let signed_val = cordis_server::cookie::sign_cookie_value("sid", "s-99", &ring);
  srv.with_state(AuthCfg { token: "tok" }).with_state(ring);

  // Server middleware using typed_middleware adapter directly (via MiddlewareHandler bound)
  srv
    .middleware(
      &ctx,
      as_mw(|req: Request, next: RouteNext| async move {
        req.insert_ext(SeedExt("seeded"));
        next.run().await
      }),
    )
    .unwrap();

  // RouteGroup with 0-extractor response header enrichment
  let api = srv.group(&ctx, "/api").wrap_typed(|next: RouteNext| async move { Ok::<_, ServerError>(([("x-api-version", "1")], next.run().await?)) });

  // RouteHooks with 8 FromRequestParts extractors + RouteNext
  let hooks = RouteHooks::new().wrap_typed(
    |State(cfg): State<AuthCfg>,
     headers: Headers,
     Extension(seed): Extension<SeedExt>,
     ip: ClientIp,
     jar: SignedCookieJar,
     opt: Option<State<MissingState>>,
     res_ext: Result<Extension<MissingExt>, ServerError>,
     req: Request,
     next: RouteNext| async move {
      let sid = jar.get("sid").unwrap_or_default();
      let summary = format!("{}|{}|{}|{}|{}|{}|{}|{}", cfg.token, headers.get("x-k").unwrap_or("-"), seed.0, ip, sid, opt.is_some(), res_ext.is_err(), req.path());
      Ok::<_, ServerError>(([("x-eight", summary)], next.run().await?))
    },
  );

  api.handle_with_hooks("GET", "/eight", RouteOptions::new(), hooks, || async { (StatusCode::CREATED, "ok-body") }).unwrap();

  // Also test wrapping a raw downstream returning Ok(Some(HttpResponseData))
  api.get("/raw-data", Arc::new(|_req, _res, _next| Box::pin(async { Ok(Some(HttpResponseData::text(202, "from-data").with_header("x-inner", "yes"))) })), RouteOptions::new()).unwrap();

  // Request extracted in non-final position of a typed Handler (FromRequestParts)
  api.handle("POST", "/req-first", |req: Request, body: String| async move { format!("{}:{}", req.method(), body) }).unwrap();

  let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
  let r_eight = srv.inject(Request::get("/api/eight").with_remote_ip(peer).with_header("x-k", "v1").with_header("cookie", format!("sid={signed_val}"))).await;
  assert_eq!(r_eight.status, 201);
  assert_eq!(r_eight.headers.get("x-api-version"), Some("1"));
  assert_eq!(r_eight.headers.get("x-eight"), Some("tok|v1|seeded|192.0.2.10|s-99|false|true|/api/eight"));
  assert_eq!(r_eight.into_text().await.unwrap(), "ok-body");

  let r_raw = srv.inject(Request::get("/api/raw-data")).await;
  assert_eq!(r_raw.status, 202);
  assert_eq!(r_raw.headers.get("x-api-version"), Some("1"));
  assert_eq!(r_raw.headers.get("x-inner"), Some("yes"));
  assert_eq!(r_raw.into_text().await.unwrap(), "from-data");

  let r_req_first = srv.inject(Request::post("/api/req-first").with_text("payload")).await;
  assert_eq!(r_req_first.status, 200);
  assert_eq!(r_req_first.headers.get("x-api-version"), Some("1"));
  assert_eq!(r_req_first.into_text().await.unwrap(), "POST:payload");
}

#[tokio::test]
async fn wrap_typed_extractor_failure_skips_next_and_propagates_to_on_error() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let hits = Arc::new(AtomicUsize::new(0));
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let errors_ref = Arc::clone(&errors);

  srv
    .on_error(&ctx, move |err, _, _| {
      errors_ref.lock().unwrap().push(err.to_string());
      async { Ok(()) }
    })
    .unwrap();

  let hits_a = Arc::clone(&hits);
  let missing_state_hooks = RouteHooks::new().wrap_typed(|State(_): State<MissingState>, next: RouteNext| async move { next.run().await });
  srv
    .handle_with_hooks(&ctx, "GET", "/missing-state", RouteOptions::new(), missing_state_hooks, move || {
      let hits = Arc::clone(&hits_a);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        "ok"
      }
    })
    .unwrap();

  let hits_b = Arc::clone(&hits);
  let ip_group = srv.group(&ctx, "/ip-only").wrap_typed(|_ip: ClientIp, next: RouteNext| async move { next.run().await });
  ip_group
    .handle("GET", "/check", move || {
      let hits = Arc::clone(&hits_b);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        "ok"
      }
    })
    .unwrap();

  assert_eq!(srv.inject(Request::get("/missing-state")).await.status, 500);
  assert_eq!(srv.inject(Request::get("/ip-only/check")).await.status, 400);
  assert_eq!(hits.load(Ordering::SeqCst), 0);
  assert_eq!(errors.lock().unwrap().len(), 2);

  // When ClientIp is present, the route succeeds
  let ok = srv.inject(Request::get("/ip-only/check").with_remote_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.into_text().await.unwrap(), "ok");
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

struct AsyncCustomUser(String);

impl cordis_server::FromRequestParts for AsyncCustomUser {
  async fn from_request_parts(req: &Request) -> Result<Self, ServerError> {
    tokio::task::yield_now().await;
    req.header("x-async-user").map(|v| Self(v.into_owned())).ok_or_else(|| ServerError::unauthorized("missing async user"))
  }
}

#[tokio::test]
async fn typed_handler_and_middleware_async_extractor_fallback_and_sync_short_circuit() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let handler_hits = Arc::new(AtomicUsize::new(0));
  let hits_ref = Arc::clone(&handler_hits);

  // Middleware mixing sync (Headers) and custom async (AsyncCustomUser) extractors
  let grp = srv.group(&ctx, "/mixed").wrap_typed(|hdrs: Headers, user: AsyncCustomUser, next: RouteNext| async move {
    let tag = format!("{}:{}", hdrs.get("x-tag").unwrap_or("-"), user.0);
    Ok::<_, ServerError>(([("x-mixed-mw", tag)], next.run().await?))
  });

  // Handler mixing sync (Method) and custom async (AsyncCustomUser) extractors
  grp
    .handle("GET", "/ok", move |method: cordis_server::Method, user: AsyncCustomUser| {
      let hits = Arc::clone(&hits_ref);
      async move {
        hits.fetch_add(1, Ordering::SeqCst);
        format!("{}:{}", method.as_str(), user.0)
      }
    })
    .unwrap();

  let ok = srv.inject(Request::get("/mixed/ok").with_header("x-tag", "t1").with_header("x-async-user", "bob")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.headers.get("x-mixed-mw"), Some("t1:bob"));
  assert_eq!(ok.into_text().await.unwrap(), "GET:bob");
  assert_eq!(handler_hits.load(Ordering::SeqCst), 1);

  // Missing async header fails with 401 and skips downstream handler
  let unauth = srv.inject(Request::get("/mixed/ok").with_header("x-tag", "t1")).await;
  assert_eq!(unauth.status, 401);
  assert_eq!(handler_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sync_extractors_run_at_most_once_before_async_extractor_in_handler_and_middleware() {
  use cordis_core::Context;
  use cordis_server::{FromRequestParts, Server};
  struct SyncCounter(Arc<AtomicUsize>);
  struct CountingSyncPart(String);
  impl FromRequestParts for CountingSyncPart {
    fn try_from_request_parts_sync(req: &Request) -> Option<Result<Self, ServerError>> {
      if let Some(c) = req.state::<SyncCounter>() {
        c.0.fetch_add(1, Ordering::SeqCst);
      }
      Some(Ok(Self(req.headers().get("x-sync").unwrap_or("none").to_owned())))
    }
    async fn from_request_parts(req: &Request) -> Result<Self, ServerError> {
      Self::try_from_request_parts_sync(req).unwrap()
    }
  }
  struct AsyncOnlyPart(String);
  impl FromRequestParts for AsyncOnlyPart {
    async fn from_request_parts(req: &Request) -> Result<Self, ServerError> {
      tokio::task::yield_now().await;
      Ok(Self(req.headers().get("x-async").unwrap_or("none").to_owned()))
    }
  }

  let mw_count = Arc::new(AtomicUsize::new(0));
  let handler_count = Arc::new(AtomicUsize::new(0));
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  // 1. Typed middleware with leading sync extractor followed by async extractor.
  srv.with_state(SyncCounter(Arc::clone(&mw_count)));
  let mw_grp = srv.group(&ctx, "/mw-once").wrap_typed(|sync_p: CountingSyncPart, async_p: AsyncOnlyPart, next: RouteNext| async move {
    let val = format!("{}:{}", sync_p.0, async_p.0);
    Ok::<_, ServerError>(([("x-mw-seen", val)], next.run().await?))
  });
  mw_grp.handle("GET", "/check", || async { "ok" }).unwrap();

  let r1 = srv.inject(Request::get("/mw-once/check").with_header("x-sync", "s1").with_header("x-async", "a1")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers.get("x-mw-seen"), Some("s1:a1"));
  assert_eq!(mw_count.load(Ordering::SeqCst), 1, "leading sync extractor in typed middleware must run exactly once");

  // 2. Typed handler with leading sync extractor followed by async body extractor (String).
  let ctx2 = Context::new();
  let srv2 = Server::new_in_memory(&ctx2, ServerConfig::default()).unwrap();
  srv2.with_state(SyncCounter(Arc::clone(&handler_count)));
  srv2.handle(&ctx2, "POST", "/h-once", |sync_p: CountingSyncPart, body: String| async move { format!("{}:{}", sync_p.0, body) }).unwrap();

  let r2 = srv2.inject(Request::post("/h-once").with_header("x-sync", "s2").with_body(b"payload".to_vec())).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.into_text().await.unwrap(), "s2:payload");
  assert_eq!(handler_count.load(Ordering::SeqCst), 1, "leading sync extractor in typed handler must run exactly once");
}
