use std::sync::Arc;

use crate::common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::accept::negotiate_media_type;
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::{BodyLimit, Headers, MultipartLimits, POSTCARD_CONTENT_TYPE, Request, Response, RouteOptions, ServerConfig, ServerError, async_handler, async_middleware};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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

  // Trailing bytes on an otherwise valid postcard payload -> 400 INVALID_POSTCARD
  let mut trailing_pc = postcard::to_allocvec(&payload).unwrap();
  trailing_pc.extend_from_slice(&[0xaa, 0xbb]);
  let trailing_res = send(&server, TestRequest::post("/postcard").header("content-type", POSTCARD_CONTENT_TYPE).body(trailing_pc)).await;
  assert_eq!(trailing_res.status(), 400);
  let trailing_err: serde_json::Value = serde_json::from_slice(trailing_res.body()).unwrap();
  assert_eq!(trailing_err["code"], "INVALID_POSTCARD");

  // Deeply nested postcard payload -> 400 INVALID_POSTCARD, shallow nested payload -> 200
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  enum NestedPostcard {
    Leaf(u32),
    Wrap(Box<NestedPostcard>),
  }
  server
    .post_async(&ctx, "/postcard-nested", |req, res| async move {
      let msg: NestedPostcard = req.postcard().await?;
      res.postcard(&msg)?;
      Ok(())
    })
    .unwrap();

  let shallow = NestedPostcard::Wrap(Box::new(NestedPostcard::Leaf(42)));
  let shallow_res = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(postcard::to_allocvec(&shallow).unwrap())).await;
  assert_eq!(shallow_res.status(), 200);
  assert_eq!(postcard::from_bytes::<NestedPostcard>(shallow_res.body()).unwrap(), shallow);

  let mut deep = vec![1u8; 200];
  deep.extend_from_slice(&[0, 0]);
  let deep_res = send(&server, TestRequest::post("/postcard-nested").header("content-type", POSTCARD_CONTENT_TYPE).body(deep)).await;
  assert_eq!(deep_res.status(), 400);
  let deep_err: serde_json::Value = serde_json::from_slice(deep_res.body()).unwrap();
  assert_eq!(deep_err["code"], "INVALID_POSTCARD");

  // Oversized postcard payload (> 4 MiB) even with BodyLimit::Unlimited -> 413 PAYLOAD_TOO_LARGE
  server
    .on_with_options(&ctx, "POST", "/postcard-big", RouteOptions::new().with_body_limit(BodyLimit::Unlimited), |req, res| async move {
      let _: Vec<u8> = req.postcard().await?;
      res.text("ok");
      Ok(())
    })
    .unwrap();
  let oversized = vec![0u8; 4 * 1024 * 1024 + 1];
  let big_res = send(&server, TestRequest::post("/postcard-big").header("content-type", POSTCARD_CONTENT_TYPE).body(oversized)).await;
  assert_eq!(big_res.status(), 413);
  let big_err: serde_json::Value = serde_json::from_slice(big_res.body()).unwrap();
  assert_eq!(big_err["code"], "PAYLOAD_TOO_LARGE");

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

#[tokio::test]
async fn extractor_multipart_fields_files_streaming_and_skip() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/upload", |req, res| async move {
      let mut mp = req.multipart().await?;
      let mut out = Vec::new();
      while let Some(mut field) = mp.next_field().await? {
        let name = field.name().map(str::to_owned);
        let file_name = field.file_name().map(str::to_owned);
        let ct = field.content_type().map(str::to_owned);
        let tag = field.headers().get_first("x-part-tag").map(str::to_owned);
        if name.as_deref() == Some("skip_me") {
          // Intentionally drop without reading to verify next_field drains cleanly.
          continue;
        }
        let body = if name.as_deref() == Some("after_skip") {
          let mut buf = Vec::new();
          while let Some(chunk) = field.chunk().await? {
            buf.extend_from_slice(&chunk);
          }
          String::from_utf8(buf).unwrap()
        } else if name.as_deref() == Some("upload") {
          let bytes = field.bytes().await?;
          bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
        } else {
          field.text().await?
        };
        out.push(serde_json::json!({ "name": name, "file_name": file_name, "content_type": ct, "tag": tag, "body": body }));
      }
      res.json(&out)?;
      Ok(())
    })
    .unwrap();

  let bnd = "cordis-bnd-42";
  let mut payload = Vec::new();
  payload.extend_from_slice(b"preamble text with inline --cordis-bnd-42 ignored\r\n");
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello 🌍\r\n").as_bytes());
  payload.extend_from_slice(
    format!("--{bnd}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"report \\\"1\\\";final.bin\"\r\nContent-Type: application/octet-stream\r\nX-Part-Tag: v1\r\n\r\n").as_bytes(),
  );
  payload.extend_from_slice(&[0x00, 0x01, 0x0d, 0x0a, 0xff, 0xfe]);
  payload.extend_from_slice(format!("\r\n--{bnd}\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n").as_bytes());
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"skip_me\"\r\n\r\nunread payload bytes\r\n").as_bytes());
  payload.extend_from_slice(format!("--{bnd}\r\nContent-Disposition: form-data; name=\"after_skip\"\r\n\r\nstreamed-ok\r\n--{bnd}--\r\n").as_bytes());

  let resp = send(&server, TestRequest::post("/upload").header("content-type", format!("multipart/form-data; boundary=\"{bnd}\"")).body(payload)).await;
  assert_eq!(resp.status(), 200, "body: {}", resp.text());
  let items: Vec<serde_json::Value> = serde_json::from_slice(resp.body()).unwrap();
  assert_eq!(items.len(), 4);
  assert_eq!(items[0]["name"], "title");
  assert_eq!(items[0]["body"], "hello 🌍");
  assert_eq!(items[1]["name"], "upload");
  assert_eq!(items[1]["file_name"], "report \"1\";final.bin");
  assert_eq!(items[1]["content_type"], "application/octet-stream");
  assert_eq!(items[1]["tag"], "v1");
  assert_eq!(items[1]["body"], "00010d0afffe");
  assert_eq!(items[2]["name"], "empty");
  assert_eq!(items[2]["body"], "");
  assert_eq!(items[3]["name"], "after_skip");
  assert_eq!(items[3]["body"], "streamed-ok");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_multipart_chunk_split_boundaries() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/chunked-mp", |req, res| async move {
      let mut mp = req.multipart().await?;
      let mut pairs = Vec::new();
      while let Some(field) = mp.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        let val = field.text().await?;
        pairs.push((name, val));
      }
      res.json(&pairs)?;
      Ok(())
    })
    .unwrap();

  let bnd = "SplitBoundary99";
  let body = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfirst\r\nline\r\n--{bnd}\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nsecond-value\r\n--{bnd}--\r\n");

  for chunk_size in [1usize, 3] {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
    let header =
      format!("POST /chunked-mp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: multipart/form-data; boundary={bnd}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", server.port());
    stream.write_all(header.as_bytes()).await.unwrap();
    for piece in body.as_bytes().chunks(chunk_size) {
      let frame = format!("{:x}\r\n", piece.len());
      stream.write_all(frame.as_bytes()).await.unwrap();
      stream.write_all(piece).await.unwrap();
      stream.write_all(b"\r\n").await.unwrap();
      stream.flush().await.unwrap();
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "chunk_size={chunk_size} failed: {text}");
    let json_body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let pairs: Vec<(String, String)> = serde_json::from_str(json_body).unwrap();
    assert_eq!(pairs, vec![("a".into(), "first\r\nline".into()), ("b".into(), "second-value".into())]);
  }

  // Exact split points across the 4-byte \r\n\r\n header delimiter: 1+3, 2+2, 3+1, plus large header near max_header_bytes.
  server
    .post_async(&ctx, "/chunked-mp-hdr-limit", |req, res| async move {
      let limits = MultipartLimits::new().with_max_header_bytes(256);
      let mut mp = req.multipart_with_limits(limits).await?;
      let mut pairs = Vec::new();
      while let Some(field) = mp.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        let val = field.text().await?;
        pairs.push((name, val));
      }
      res.json(&pairs)?;
      Ok(())
    })
    .unwrap();

  async fn send_chunked_pieces(port: u16, path: &str, boundary: &str, pieces: Vec<Vec<u8>>) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let header = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    stream.write_all(header.as_bytes()).await.unwrap();
    for piece in pieces {
      let frame = format!("{:x}\r\n", piece.len());
      stream.write_all(frame.as_bytes()).await.unwrap();
      stream.write_all(&piece).await.unwrap();
      stream.write_all(b"\r\n").await.unwrap();
      stream.flush().await.unwrap();
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    String::from_utf8_lossy(&raw).into_owned()
  }

  let hdr_prefix = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"k\"\r\nX-Pad: {}", "p".repeat(160));
  let suffix = format!("ok-val\r\n--{bnd}--\r\n");
  for (split_a, split_b) in [(&b"\r"[..], &b"\n\r\n"[..]), (&b"\r\n"[..], &b"\r\n"[..]), (&b"\r\n\r"[..], &b"\n"[..])] {
    let mut pieces: Vec<Vec<u8>> = hdr_prefix.as_bytes().chunks(17).map(|c| c.to_vec()).collect();
    pieces.push(split_a.to_vec());
    pieces.push(split_b.to_vec());
    pieces.push(suffix.as_bytes().to_vec());
    let resp = send_chunked_pieces(server.port(), "/chunked-mp-hdr-limit", bnd, pieces).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "split ({}, {}) failed: {resp}", split_a.len(), split_b.len());
    let json_body = resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let pairs: Vec<(String, String)> = serde_json::from_str(json_body).unwrap();
    assert_eq!(pairs, vec![("k".into(), "ok-val".into())]);
  }

  // Fragmented header exceeding max_header_bytes (256) must return 413.
  let oversized = format!("--{bnd}\r\nContent-Disposition: form-data; name=\"k\"\r\nX-Big: {}\r\n\r\nval\r\n--{bnd}--\r\n", "z".repeat(260));
  let pieces: Vec<Vec<u8>> = oversized.as_bytes().chunks(16).map(|c| c.to_vec()).collect();
  let resp_413 = send_chunked_pieces(server.port(), "/chunked-mp-hdr-limit", bnd, pieces).await;
  assert!(resp_413.starts_with("HTTP/1.1 413"), "expected 413 for fragmented oversized header, got: {resp_413}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn extractor_multipart_errors_and_limits() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .post_async(&ctx, "/mp", |req, res| async move {
      let mut mp = req.multipart().await?;
      let mut count = 0usize;
      while let Some(field) = mp.next_field().await? {
        let _ = field.bytes().await?;
        count += 1;
      }
      res.text(format!("count={count}"));
      Ok(())
    })
    .unwrap();

  server
    .on_with_options(&ctx, "POST", "/mp-body-limit", RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)), |req, res| async move {
      let mut mp = req.multipart().await?;
      while let Some(field) = mp.next_field().await? {
        let _ = field.bytes().await?;
      }
      res.text("ok");
      Ok(())
    })
    .unwrap();

  server
    .post_async(&ctx, "/mp-limits", |req, res| async move {
      let limits = MultipartLimits::new().with_max_fields(2).with_max_header_bytes(48).with_max_field_bytes(8);
      let mut mp = req.multipart_with_limits(limits).await?;
      while let Some(field) = mp.next_field().await? {
        let _ = field.bytes().await?;
      }
      res.text("ok");
      Ok(())
    })
    .unwrap();

  // 415: missing or non-multipart Content-Type
  let no_ct = send(&server, TestRequest::post("/mp").body(b"--b--\r\n".to_vec())).await;
  assert_eq!(no_ct.status(), 415);
  let wrong_ct = send(&server, TestRequest::post("/mp").header("content-type", "application/json").body(b"{}".to_vec())).await;
  assert_eq!(wrong_ct.status(), 415);

  // 400: missing / invalid boundary
  let no_bnd = send(&server, TestRequest::post("/mp").header("content-type", "multipart/form-data").body(b"--b--\r\n".to_vec())).await;
  assert_eq!(no_bnd.status(), 400);
  let empty_bnd = send(&server, TestRequest::post("/mp").header("content-type", "multipart/form-data; boundary=\"\"").body(b"--\r\n".to_vec())).await;
  assert_eq!(empty_bnd.status(), 400);
  let long_bnd = format!("multipart/form-data; boundary={}", "a".repeat(71));
  let too_long_bnd = send(&server, TestRequest::post("/mp").header("content-type", long_bnd).body(b"--a--\r\n".to_vec())).await;
  assert_eq!(too_long_bnd.status(), 400);
  let trailing_sp = send(&server, TestRequest::post("/mp").header("content-type", "multipart/form-data; boundary=\"abc \"").body(b"--abc --\r\n".to_vec())).await;
  assert_eq!(trailing_sp.status(), 400);

  // 400: truncated stream without closing boundary
  let truncated =
    send(&server, TestRequest::post("/mp").header("content-type", "multipart/form-data; boundary=trunc").body(b"--trunc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\npartial".to_vec())).await;
  assert_eq!(truncated.status(), 400);

  // 400: malformed part header (missing colon)
  let bad_hdr = send(&server, TestRequest::post("/mp").header("content-type", "multipart/form-data; boundary=bh").body(b"--bh\r\nMalformedHeader\r\n\r\nval\r\n--bh--\r\n".to_vec())).await;
  assert_eq!(bad_hdr.status(), 400);

  // 413: BodyLimit exceeded
  let big_body = format!("--lim\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n{}\r\n--lim--\r\n", "x".repeat(128));
  let body_413 = send(&server, TestRequest::post("/mp-body-limit").header("content-type", "multipart/form-data; boundary=lim").body(big_body.into_bytes())).await;
  assert_eq!(body_413.status(), 413);

  // 413: max_fields exceeded (3 > 2)
  let too_many = b"--mf\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--mf\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--mf\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n--mf--\r\n";
  let mf_413 = send(&server, TestRequest::post("/mp-limits").header("content-type", "multipart/form-data; boundary=mf").body(too_many.to_vec())).await;
  assert_eq!(mf_413.status(), 413);

  // 413: max_header_bytes exceeded (> 48)
  let big_hdr = format!("--mh\r\nContent-Disposition: form-data; name=\"a\"\r\nX-Pad: {}\r\n\r\nok\r\n--mh--\r\n", "z".repeat(64));
  let mh_413 = send(&server, TestRequest::post("/mp-limits").header("content-type", "multipart/form-data; boundary=mh").body(big_hdr.into_bytes())).await;
  assert_eq!(mh_413.status(), 413);

  // 413: max_field_bytes exceeded (12 > 8)
  let big_field = b"--mb\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n0123456789ab\r\n--mb--\r\n";
  let mb_413 = send(&server, TestRequest::post("/mp-limits").header("content-type", "multipart/form-data; boundary=mb").body(big_field.to_vec())).await;
  assert_eq!(mb_413.status(), 413);

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn accept_negotiate_media_type_rfc9110() {
  // Missing, empty, whitespace-only headers, and empty offered list
  assert_eq!(negotiate_media_type(None, &["application/json", "text/html"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some(""), &["application/json", "text/html"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("   \t  "), &["text/html", "application/json"]), Some("text/html"));
  assert_eq!(negotiate_media_type(None, &[]), None);
  assert_eq!(negotiate_media_type(Some("*/*"), &[]), None);

  // Exact type/subtype match and ASCII case-insensitivity
  assert_eq!(negotiate_media_type(Some("APPLICATION/JSON"), &["text/html", "application/json"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("text/HTML; CHARSET=\"utf-8\""), &["text/html", "text/html; charset=utf-8"]), Some("text/html; charset=utf-8"));

  // Parameter specificity beats bare type/subtype, which beats type/* and */*
  assert_eq!(negotiate_media_type(Some("text/html; level=1; q=0.9, text/html; q=0.5"), &["text/html", "text/html; level=1"]), Some("text/html; level=1"));
  assert_eq!(negotiate_media_type(Some("text/html; level=1; q=0.2, text/html; q=0.8"), &["text/html; level=1", "text/html"]), Some("text/html"));
  assert_eq!(negotiate_media_type(Some("text/*, text/html"), &["text/plain", "text/html"]), Some("text/html"));
  assert_eq!(negotiate_media_type(Some("*/*, text/*"), &["application/json", "text/plain"]), Some("text/plain"));

  // Wildcards: type/* and */*
  assert_eq!(negotiate_media_type(Some("text/*"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("*/*"), &["application/json", "text/plain"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("image/*"), &["application/json", "text/plain"]), None);

  // q-weight ordering and tie-breaking (specificity then offered order)
  assert_eq!(negotiate_media_type(Some("text/html; q=0.5, application/json; q=0.9"), &["text/html", "application/json"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("text/plain; q=0.8, text/html; q=0.8"), &["text/html", "text/plain"]), Some("text/html"));
  assert_eq!(negotiate_media_type(Some("text/html; level=1; q=0.8, text/html; q=0.8"), &["text/html", "text/html; level=1"]), Some("text/html; level=1"));

  // q=0 exclusions, including specific q=0 overriding */* and all candidates excluded
  assert_eq!(negotiate_media_type(Some("text/html; q=0, */*; q=0.8"), &["text/html", "application/json"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("*/*; q=0.8, text/html; q=0"), &["text/html", "application/json"]), Some("application/json"));
  assert_eq!(negotiate_media_type(Some("text/html; q=0, */*; q=0"), &["text/html", "application/json"]), None);
  assert_eq!(negotiate_media_type(Some("application/json; q=0"), &["application/json"]), None);

  // Invalid q values are ignored rather than treated as q=1.0
  assert_eq!(negotiate_media_type(Some("application/json; q=1.5, text/plain; q=0.5"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("application/json; q=-0.1, text/plain; q=0.5"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("application/json; q=NaN, text/plain; q=0.5"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("application/json; q=inf, text/plain; q=0.5"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("application/json; q=abc, text/plain; q=0.5"), &["application/json", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("application/json; q=0.1234"), &["application/json"]), None);
  assert_eq!(negotiate_media_type(Some("application/json; q=2.0"), &["application/json"]), None);

  // Escaped quotes/backslashes, unterminated quotes, and trailing unescaped backslashes
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="a\"b\\c""#), &["text/html", r#"text/html; note="a\"b\\c""#]), Some(r#"text/html; note="a\"b\\c""#));
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="unterminated"#), &[r#"text/html; note="unterminated""#]), None);
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="bad\", text/plain; q=0.5"#), &["text/html", "text/plain"]), None);
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="a"extra, text/plain; q=0.5"#), &["text/html", "text/plain"]), Some("text/plain"));

  // Invalid parameter name tokens are rejected
  assert_eq!(negotiate_media_type(Some("text/html; bad name=1, text/plain; q=0.5"), &["text/html", "text/plain"]), Some("text/plain"));
  assert_eq!(negotiate_media_type(Some("text/html; a/b=1"), &["text/html"]), None);

  // Duplicate parameter keys (case-insensitive) do not inflate specificity
  assert_eq!(
    negotiate_media_type(Some("text/html; level=1; LEVEL=1; q=0.8, text/html; level=1; charset=utf-8; q=0.8"), &["text/html; level=1", "text/html; level=1; charset=utf-8"]),
    Some("text/html; level=1; charset=utf-8")
  );
  assert_eq!(negotiate_media_type(Some("text/html; level=1; level=1; q=0.8, text/html; charset=utf-8; q=0.8"), &["text/html; charset=utf-8", "text/html; level=1"]), Some("text/html; charset=utf-8"));

  // accept-ext parameters after q are ignored for media-type matching and specificity
  assert_eq!(negotiate_media_type(Some("text/html; q=0.8; ext=1; flag=yes, text/plain; q=0.5"), &["text/plain", "text/html"]), Some("text/html"));
  assert_eq!(negotiate_media_type(Some("text/html; q=0.8; ext1=a; ext2=b, text/html; level=1; q=0.8"), &["text/html", "text/html; level=1"]), Some("text/html; level=1"));

  // Malformed */subtype wildcard is rejected
  assert_eq!(negotiate_media_type(Some("*/html"), &["text/html"]), None);
  assert_eq!(negotiate_media_type(Some("*/html, text/plain; q=0.5"), &["text/html", "text/plain"]), Some("text/plain"));

  // Request::accepts combines multiple Accept headers
  let mut headers = Headers::new();
  headers.append("Accept", "text/html; q=0.4");
  headers.append("Accept", "application/json; q=0.9");
  let req = Request::new("GET", "/items", headers, None, BodyLimit::default());
  assert_eq!(req.accepts(&["text/html", "application/json"]), Some("application/json"));
  assert_eq!(req.accepts(&["application/xml"]), None);
  assert_eq!(req.accepts(&[]), None);
}

#[test]
fn accept_rfc9110_quoted_string_escapes_and_delimiters() {
  // Quoted parameter values containing escaped quotes, backslashes, commas, and semicolons
  assert_eq!(
    negotiate_media_type(Some(r#"application/vnd.test; profile="a,b;c\"d\\e"; q=0.9, text/plain; q=0.5"#), &["text/plain", r#"application/vnd.test; profile="a,b;c\"d\\e""#]),
    Some(r#"application/vnd.test; profile="a,b;c\"d\\e""#)
  );
  // Quoted delimiter does not prematurely split media-range list
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="x, application/json; q=1"; q=0.2, text/plain; q=0.8"#), &["application/json", "text/plain"]), Some("text/plain"));
  // Unterminated quoted-string or trailing backslash fails parameter parsing cleanly
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="unterminated"#), &["text/html; note=unterminated"]), None);
  assert_eq!(negotiate_media_type(Some(r#"text/html; note="bad\"#), &["text/html; note=bad"]), None);
}

#[tokio::test]
async fn request_accepts_handler_negotiation_and_406() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get_async(&ctx, "/negotiate", |req, res| async move {
      match req.accepts(&["application/json", "text/plain"]) {
        Some("application/json") => {
          res.json(&serde_json::json!({ "ok": true }))?;
        }
        Some("text/plain") => {
          res.text("ok");
        }
        _ => {
          res.status(406).text("Not Acceptable");
        }
      }
      Ok(())
    })
    .unwrap();

  // Missing Accept -> defaults to first offered (application/json)
  let missing = send(&server, TestRequest::get("/negotiate")).await;
  assert_eq!(missing.status(), 200);
  assert!(missing.text().contains(r#""ok":true"#));

  // Multiple Accept headers on the wire -> higher q wins
  let multi = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0.2").header("accept", "text/plain; q=0.8")).await;
  assert_eq!(multi.status(), 200);
  assert_eq!(multi.text(), "ok");

  // Unacceptable media type -> 406 Not Acceptable
  let not_acc = send(&server, TestRequest::get("/negotiate").header("accept", "application/xml")).await;
  assert_eq!(not_acc.status(), 406);

  // Specific q=0 overriding */* for all offered types -> 406 Not Acceptable
  let excluded = send(&server, TestRequest::get("/negotiate").header("accept", "application/json; q=0, text/plain; q=0, */*; q=0.5")).await;
  assert_eq!(excluded.status(), 406);

  ctx.fiber().dispose().await.unwrap();
}
