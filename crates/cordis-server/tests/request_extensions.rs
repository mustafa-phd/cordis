#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, RouteOptions, Server, ServerConfig};

#[derive(Debug, PartialEq, Eq)]
struct AuthUser {
  id: u64,
  role: String,
}

// Intentionally non-Clone to verify extensions work without T: Clone.
struct NonCloneToken(String);

#[derive(Debug, PartialEq, Eq)]
struct TraceTag(&'static str);

#[test]
fn request_extensions_insert_replace_remove_and_non_clone() {
  let req = Request::new("GET", "/ext", Headers::new(), None, BodyLimit::default());

  // Unused extensions return None / false without initializing map
  assert!(!req.has_ext::<AuthUser>());
  assert!(req.ext::<AuthUser>().is_none());
  assert!(req.remove_ext::<AuthUser>().is_none());

  // Insert and retrieve
  let prev = req.insert_ext(AuthUser { id: 7, role: "admin".into() });
  assert!(prev.is_none());
  assert!(req.has_ext::<AuthUser>());
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));

  // Overwrite returns previous Arc<T>
  let replaced = req.insert_ext(AuthUser { id: 9, role: "editor".into() });
  assert_eq!(replaced.as_deref(), Some(&AuthUser { id: 7, role: "admin".into() }));
  assert_eq!(req.ext::<AuthUser>().as_deref(), Some(&AuthUser { id: 9, role: "editor".into() }));

  // Non-Clone type works and shares Arc across cloned Requests
  let cloned = req.clone();
  assert!(req.insert_ext(NonCloneToken("secret-tok".into())).is_none());
  assert_eq!(cloned.ext::<NonCloneToken>().map(|t| t.0.clone()).as_deref(), Some("secret-tok"));

  // Remove returns value and clears entry
  let removed = cloned.remove_ext::<NonCloneToken>();
  assert_eq!(removed.as_ref().map(|t| t.0.as_str()), Some("secret-tok"));
  assert!(!req.has_ext::<NonCloneToken>());
  assert!(req.ext::<NonCloneToken>().is_none());
}

#[tokio::test]
async fn request_extensions_propagate_across_hooks_middleware_handler_and_on_send() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  // Route-level middleware attaches TraceTag before calling next()
  server
    .all(
      &ctx,
      "/api/*rest",
      Arc::new(|req, _res, next| {
        Box::pin(async move {
          req.insert_ext(TraceTag("mw-trace"));
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let group = server
    .group(&ctx, "/api")
    .pre_handler(|req, _res| {
      Box::pin(async move {
        req.insert_ext(AuthUser { id: 42, role: "member".into() });
        Ok(None)
      })
    })
    .on_send(|req, res| {
      Box::pin(async move {
        if let Some(user) = req.ext::<AuthUser>() {
          res.set_header("x-ext-user", format!("{}:{}", user.id, user.role));
        }
        if let Some(tag) = req.ext::<TraceTag>() {
          res.set_header("x-ext-trace", tag.0);
        }
        Ok(())
      })
    });

  group
    .get(
      "/profile",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let user = req.ext::<AuthUser>().expect("auth user from pre_handler");
          let tag = req.ext::<TraceTag>().expect("trace tag from middleware");
          res.text(format!("{}|{}|{}", user.id, user.role, tag.0));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = server.inject(Request::new("GET", "/api/profile", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get("x-ext-user").as_deref(), Some("42:member"));
  assert_eq!(resp.headers.get("x-ext-trace").as_deref(), Some("mw-trace"));
  let FinalizedBody::Bytes(body) = resp.body else {
    panic!("expected bytes body");
  };
  assert_eq!(body.as_ref(), b"42|member|mw-trace");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn request_extensions_work_over_live_tcp() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .all(
      &ctx,
      "/live",
      Arc::new(|req, _res, next| {
        Box::pin(async move {
          req.insert_ext(NonCloneToken("tcp-token".into()));
          next().await
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/live",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let tok = req.ext::<NonCloneToken>().expect("token from middleware");
          res.text(tok.0.clone());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = send(&server, TestRequest::get("/live")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.text(), "tcp-token");

  ctx.fiber().dispose().await.unwrap();
}
