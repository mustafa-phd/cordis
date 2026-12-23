use std::sync::Arc;

use crate::common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::{BodyLimit, POSTCARD_CONTENT_TYPE, Request, Response, RouteOptions, ServerConfig, ServerError, async_handler, async_middleware};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SearchQuery {
  q: String,
  #[serde(default = "default_page")]
  page: u32,
  tag: Option<String>,
}

fn default_page() -> u32 {
  1
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OptionalQuery {
  q: Option<String>,
  #[serde(default)]
  limit: u32,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct LoginForm {
  username: String,
  remember: bool,
  note: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct OrgItemParams {
  org: String,
  id: u64,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PostcardEcho {
  id: u64,
  label: String,
  tags: Vec<String>,
}

#[tokio::test]
async fn extractor_json_valid_and_invalid() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post(
      &ctx,
      "/json",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let v: serde_json::Value = req.json().await?;
          res.json(&serde_json::json!({ "echo": v }))?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let ok = send(&server, TestRequest::post("/json").header("content-type", "application/json").body(br#"{"a":1}"#.to_vec())).await;
  assert_eq!(ok.status, 200);
  assert!(ok.text().contains(r#""a":1"#));

  let bad = send(&server, TestRequest::post("/json").body(b"{bad".to_vec())).await;
  assert_eq!(bad.status, 400);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_body_limit_enforced_per_route() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post(
      &ctx,
      "/limited",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let v: serde_json::Value = req.json().await?;
          res.json(&serde_json::json!({ "echo": v }))?;
          Ok(None)
        })
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
    )
    .unwrap();

  let big = send(&server, TestRequest::post("/limited").body(vec![b'x'; 128])).await;
  assert_eq!(big.status, 413);

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_form_urlencoded_and_content_type() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post(
      &ctx,
      "/form",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let pairs = req.form().await?;
          res.json(&pairs)?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let form = send(&server, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").body(b"name=alice&role=admin".to_vec())).await;
  assert_eq!(form.status, 200);
  assert!(form.text().contains("alice"));

  let wrong_ct = send(&server, TestRequest::post("/form").header("content-type", "text/plain").body(b"a=1".to_vec())).await;
  assert_eq!(wrong_ct.status, 415);

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn cookie_format_set_cookie_defaults_and_samesite_validation() {
  let set_hdr = format_set_cookie("sid", "sid-123", &CookieOptions::new()).unwrap();
  assert!(set_hdr.contains("HttpOnly") && set_hdr.contains("SameSite=Lax"));
  assert!(format_set_cookie("sid", "val", &CookieOptions { same_site: Some(SameSite::None), secure: false, ..CookieOptions::default() }).is_err());
}

#[tokio::test]
async fn query_param_and_query_as_extractors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/search", |req, res| async move {
      let first_tag = req.query_param("tag").map(str::to_owned);
      let parsed: SearchQuery = req.query_as()?;
      res.json(&serde_json::json!({ "parsed": parsed, "first_tag": first_tag }))?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/optional", |req, res| async move {
      let parsed: OptionalQuery = req.query_as()?;
      res.json(&parsed)?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/dup", |req, res| async move {
      let first_tag = req.query_param("tag").map(str::to_owned);
      let pairs: Vec<(String, String)> = req.query_as()?;
      res.json(&serde_json::json!({ "first_tag": first_tag, "pairs": pairs }))?;
      Ok(())
    })
    .unwrap();

  // Valid query with percent-decoding and default field
  let resp = send(&server, TestRequest::get("/search?q=hello%20world&tag=rust")).await;
  assert_eq!(resp.status(), 200);
  let body: serde_json::Value = serde_json::from_slice(resp.body()).unwrap();
  assert_eq!(body["parsed"]["q"], "hello world");
  assert_eq!(body["parsed"]["page"], 1);
  assert_eq!(body["parsed"]["tag"], "rust");
  assert_eq!(body["first_tag"], "rust");

  // Duplicate query keys: query_param returns first match; Vec<(String, String)> preserves all;
  // single-field struct rejects duplicate key with 400 INVALID_QUERY.
  let dup = send(&server, TestRequest::get("/dup?tag=rust&tag=web")).await;
  assert_eq!(dup.status(), 200);
  let body: serde_json::Value = serde_json::from_slice(dup.body()).unwrap();
  assert_eq!(body["first_tag"], "rust");
  assert_eq!(body["pairs"], serde_json::json!([["tag", "rust"], ["tag", "web"]]));

  let dup_err = send(&server, TestRequest::get("/search?q=ok&tag=rust&tag=web")).await;
  assert_eq!(dup_err.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(dup_err.body()).unwrap();
  assert_eq!(err["code"], "INVALID_QUERY");

  // Empty query string into optional/defaulted struct succeeds
  let empty_ok = send(&server, TestRequest::get("/optional")).await;
  assert_eq!(empty_ok.status(), 200);
  let opt: OptionalQuery = serde_json::from_slice(empty_ok.body()).unwrap();
  assert_eq!(opt, OptionalQuery { q: None, limit: 0 });

  // Missing required field -> 400 INVALID_QUERY
  let missing = send(&server, TestRequest::get("/search?page=2")).await;
  assert_eq!(missing.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(missing.body()).unwrap();
  assert_eq!(err["code"], "INVALID_QUERY");

  // Unparseable numeric field -> 400 INVALID_QUERY
  let invalid = send(&server, TestRequest::get("/search?q=ok&page=notanumber")).await;
  assert_eq!(invalid.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(invalid.body()).unwrap();
  assert_eq!(err["code"], "INVALID_QUERY");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn param_as_and_params_as_extractors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/orgs/:org/items/:id", |req, res| async move {
      let id: u64 = req.param_as("id")?;
      let all: OrgItemParams = req.params_as()?;
      assert_eq!(id, all.id);
      res.json(&all)?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/missing-param", |req, res| async move {
      let _: u64 = req.param_as("id")?;
      res.text("unreachable");
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/empty-params", |req, res| async move {
      let parsed: OptionalQuery = req.params_as()?;
      res.json(&parsed)?;
      Ok(())
    })
    .unwrap();

  let ok = send(&server, TestRequest::get("/orgs/cordis%20labs/items/42")).await;
  assert_eq!(ok.status(), 200);
  let parsed: OrgItemParams = serde_json::from_slice(ok.body()).unwrap();
  assert_eq!(parsed, OrgItemParams { org: "cordis labs".into(), id: 42 });

  // Invalid numeric param -> 400 INVALID_PARAM
  let bad = send(&server, TestRequest::get("/orgs/cordis/items/abc")).await;
  assert_eq!(bad.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(bad.body()).unwrap();
  assert_eq!(err["code"], "INVALID_PARAM");

  // Missing param -> 400 INVALID_PARAM
  let miss = send(&server, TestRequest::get("/missing-param")).await;
  assert_eq!(miss.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(miss.body()).unwrap();
  assert_eq!(err["code"], "INVALID_PARAM");

  // Empty params into optional struct succeeds
  let empty = send(&server, TestRequest::get("/empty-params")).await;
  assert_eq!(empty.status(), 200);
  let parsed: OptionalQuery = serde_json::from_slice(empty.body()).unwrap();
  assert_eq!(parsed, OptionalQuery { q: None, limit: 0 });

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn form_as_enforces_content_type_body_limit_and_decoding() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .on_with_options(&ctx, "POST", "/login", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      let form: LoginForm = req.form_as().await?;
      res.json(&form)?;
      Ok(())
    })
    .unwrap();

  // Valid form with charset parameter and percent-encoding
  let ok =
    send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded; charset=utf-8").body(b"username=alice%40example.com&remember=true&note=hi+there".to_vec()))
      .await;
  assert_eq!(ok.status(), 200);
  let parsed: LoginForm = serde_json::from_slice(ok.body()).unwrap();
  assert_eq!(parsed, LoginForm { username: "alice@example.com".into(), remember: true, note: Some("hi there".into()) });

  // Wrong content-type -> 415 Unsupported Media Type
  let wrong_ct = send(&server, TestRequest::post("/login").header("content-type", "application/json").body(b"{}".to_vec())).await;
  assert_eq!(wrong_ct.status(), 415);

  // Invalid form payload -> 400 INVALID_FORM
  let bad_form = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(b"username=bob&remember=maybe".to_vec())).await;
  assert_eq!(bad_form.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(bad_form.body()).unwrap();
  assert_eq!(err["code"], "INVALID_FORM");

  // Exceeds route body limit -> 413 PAYLOAD_TOO_LARGE
  let big = format!("username={}&remember=true", "x".repeat(128));
  let too_big = send(&server, TestRequest::post("/login").header("content-type", "application/x-www-form-urlencoded").body(big.into_bytes())).await;
  assert_eq!(too_big.status(), 413);
  let err: serde_json::Value = serde_json::from_slice(too_big.body()).unwrap();
  assert_eq!(err["code"], "PAYLOAD_TOO_LARGE");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn request_and_response_cookie_redirect_and_postcard_helpers() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/cookie-read", |req, res| async move {
      let sid = req.cookie("session").unwrap_or("missing").to_owned();
      let theme = req.cookie("theme").unwrap_or("none").to_owned();
      res.json(&serde_json::json!({ "session": sid, "theme": theme }))?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/cookie-set", |_req, res| async move {
      let sid_opts = CookieOptions::new().with_path("/").with_max_age(3600).with_http_only(true).with_secure(true).with_same_site(SameSite::Strict);
      let theme_opts = CookieOptions::new().with_path("/").with_http_only(false).with_same_site(SameSite::Lax);
      res.set_cookie("session", "tok123", &sid_opts)?.set_cookie("theme", "dark", &theme_opts)?.text("ok");
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/redir-default", |_req, res| async move {
      res.redirect("/dashboard")?;
      Ok(())
    })
    .unwrap();

  server
    .post_async(&ctx, "/redir-temp", |_req, res| async move {
      res.redirect_temporary("/v2/submit")?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/redir-perm", |_req, res| async move {
      res.redirect_permanent("https://example.com/new")?;
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/redir-302", |_req, res| async move {
      res.redirect_with_status(302, "/found")?;
      Ok(())
    })
    .unwrap();

  server
    .post_async(&ctx, "/postcard", |req, res| async move {
      let mut msg: PostcardEcho = req.postcard().await?;
      msg.tags.push("server".into());
      res.postcard(&msg)?;
      Ok(())
    })
    .unwrap();

  // Single-cookie lookup
  let rc = send(&server, TestRequest::get("/cookie-read").header("cookie", "session=abc123; theme=solarized")).await;
  assert_eq!(rc.status(), 200);
  let body: serde_json::Value = serde_json::from_slice(rc.body()).unwrap();
  assert_eq!(body["session"], "abc123");
  assert_eq!(body["theme"], "solarized");

  let rc_miss = send(&server, TestRequest::get("/cookie-read")).await;
  let body: serde_json::Value = serde_json::from_slice(rc_miss.body()).unwrap();
  assert_eq!(body["session"], "missing");

  // Multiple Set-Cookie headers preserved
  let rset = send(&server, TestRequest::get("/cookie-set")).await;
  assert_eq!(rset.status(), 200);
  let set_cookies = rset.headers().get_all("set-cookie");
  assert_eq!(set_cookies.len(), 2);
  assert!(
    set_cookies[0].contains("session=tok123")
      && set_cookies[0].contains("Max-Age=3600")
      && set_cookies[0].contains("HttpOnly")
      && set_cookies[0].contains("Secure")
      && set_cookies[0].contains("SameSite=Strict")
  );
  assert!(set_cookies[1].contains("theme=dark") && !set_cookies[1].contains("HttpOnly") && set_cookies[1].contains("SameSite=Lax"));

  // Redirect helpers
  let r303 = send(&server, TestRequest::get("/redir-default")).await;
  assert_eq!(r303.status(), 303);
  assert_eq!(r303.headers().get("location").as_deref(), Some("/dashboard"));
  assert!(r303.body().is_empty());

  let r307 = send(&server, TestRequest::post("/redir-temp")).await;
  assert_eq!(r307.status(), 307);
  assert_eq!(r307.headers().get("location").as_deref(), Some("/v2/submit"));

  let r308 = send(&server, TestRequest::get("/redir-perm")).await;
  assert_eq!(r308.status(), 308);
  assert_eq!(r308.headers().get("location").as_deref(), Some("https://example.com/new"));

  let r302 = send(&server, TestRequest::get("/redir-302")).await;
  assert_eq!(r302.status(), 302);
  assert_eq!(r302.headers().get("location").as_deref(), Some("/found"));

  // Redirect validation: reject CR/LF, NUL, empty location, and non-3xx status
  let res = Response::new();
  assert!(res.redirect("/ok\r\nSet-Cookie: evil=1").is_err());
  assert!(res.redirect("/ok\nX-Injected: 1").is_err());
  assert!(res.redirect("/ok\r").is_err());
  assert!(res.redirect("/ok\0").is_err());
  assert!(res.redirect("").is_err());
  assert!(res.redirect_with_status(200, "/ok").is_err());
  assert!(res.redirect_with_status(404, "/ok").is_err());

  // Invalid cookie rejected by set_cookie
  assert!(res.set_cookie("bad;name", "val", &CookieOptions::new()).is_err());
  assert!(res.set_cookie("ok", "val", &CookieOptions::new().with_same_site(SameSite::None).with_secure(false)).is_err());

  // Postcard round-trip
  let payload = PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into()] };
  let encoded = postcard::to_allocvec(&payload).unwrap();
  let rpc = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(encoded)).await;
  assert_eq!(rpc.status(), 200);
  assert_eq!(rpc.headers().get("content-type").as_deref(), Some(POSTCARD_CONTENT_TYPE));
  let decoded: PostcardEcho = postcard::from_bytes(rpc.body()).unwrap();
  assert_eq!(decoded, PostcardEcho { id: 7, label: "cordis".into(), tags: vec!["rust".into(), "server".into()] });

  // Invalid postcard body -> 400 INVALID_POSTCARD
  let bad_pc = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(vec![0xff, 0xff])).await;
  assert_eq!(bad_pc.status(), 400);
  let err: serde_json::Value = serde_json::from_slice(bad_pc.body()).unwrap();
  assert_eq!(err["code"], "INVALID_POSTCARD");

  ctx.fiber().dispose().await.unwrap();
}

async fn named_user_handler(req: Request, res: Response) -> Result<(), ServerError> {
  let id: u64 = req.param_as("id")?;
  res.json(&serde_json::json!({ "user_id": id }))?;
  Ok(())
}

#[tokio::test]
async fn ergonomic_async_handlers_on_server_and_route_group() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  // Plain async fn on Server
  server.get_async(&ctx, "/users/:id", named_user_handler).unwrap();
  // Closure on Server via verb and on()
  server
    .post_async(&ctx, "/echo", |req, res| async move {
      let text = req.text().await?;
      res.status(201).text(format!("echo:{text}"));
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "PUT", "/items/:id", |req, res| async move {
      let id: u64 = req.param_as("id")?;
      res.text(format!("put:{id}"));
      Ok(())
    })
    .unwrap();
  // async_middleware + async_handler chaining
  server
    .get(
      &ctx,
      "/chain",
      async_middleware(|_req, res, next| async move {
        res.set_header("x-mw", "ran");
        next().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  server
    .get(
      &ctx,
      "/chain",
      async_handler(|_req, res| async move {
        res.text("chained-ok");
        Ok(())
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // RouteGroup with plain async fn, closures, options, and fallback_async
  let api = server.group(&ctx, "/api/v1");
  api.get_async("/users/:id", named_user_handler).unwrap();
  api
    .delete_async("/users/:id", |req, res| async move {
      let id: u64 = req.param_as("id")?;
      res.status(200).text(format!("deleted:{id}"));
      Ok(())
    })
    .unwrap();
  api
    .fallback_async(|req, res| async move {
      res.status(404).text(format!("api-404:{}", req.path()));
      Ok(())
    })
    .unwrap();

  // Server fallback_async
  server
    .fallback_async(&ctx, |req, res| async move {
      res.status(404).text(format!("root-404:{}", req.path()));
      Ok(())
    })
    .unwrap();

  let r1 = send(&server, TestRequest::get("/users/42")).await;
  assert_eq!(r1.status(), 200);
  let b1: serde_json::Value = serde_json::from_slice(r1.body()).unwrap();
  assert_eq!(b1["user_id"], 42);

  let r2 = send(&server, TestRequest::post("/echo").body(b"hello".to_vec())).await;
  assert_eq!(r2.status(), 201);
  assert_eq!(r2.text(), "echo:hello");

  let r3 = send(&server, TestRequest::new("PUT", "/items/9")).await;
  assert_eq!(r3.status(), 200);
  assert_eq!(r3.text(), "put:9");

  let r4 = send(&server, TestRequest::get("/chain")).await;
  assert_eq!(r4.status(), 200);
  assert_eq!(r4.headers().get("x-mw").as_deref(), Some("ran"));
  assert_eq!(r4.text(), "chained-ok");

  let r5 = send(&server, TestRequest::get("/api/v1/users/99")).await;
  assert_eq!(r5.status(), 200);
  let b5: serde_json::Value = serde_json::from_slice(r5.body()).unwrap();
  assert_eq!(b5["user_id"], 99);

  let r6 = send(&server, TestRequest::new("DELETE", "/api/v1/users/99")).await;
  assert_eq!(r6.status(), 200);
  assert_eq!(r6.text(), "deleted:99");

  let r7 = send(&server, TestRequest::get("/api/v1/unknown")).await;
  assert_eq!(r7.status(), 404);
  assert_eq!(r7.text(), "api-404:/api/v1/unknown");

  let r8 = send(&server, TestRequest::get("/missing")).await;
  assert_eq!(r8.status(), 404);
  assert_eq!(r8.text(), "root-404:/missing");

  ctx.fiber().dispose().await.unwrap();
}
