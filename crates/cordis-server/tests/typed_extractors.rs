#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::{BodyLimit, RouteOptions, ServerConfig};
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

#[tokio::test]
async fn query_param_and_query_as_extractors() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;

  server
    .get(
      &ctx,
      "/search",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let first_tag = req.query_param("tag").map(str::to_owned);
          let parsed: SearchQuery = req.query_as()?;
          res.json(&serde_json::json!({ "parsed": parsed, "first_tag": first_tag }))?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/optional",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let parsed: OptionalQuery = req.query_as()?;
          res.json(&parsed)?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/dup",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let first_tag = req.query_param("tag").map(str::to_owned);
          let pairs: Vec<(String, String)> = req.query_as()?;
          res.json(&serde_json::json!({ "first_tag": first_tag, "pairs": pairs }))?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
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
    .get(
      &ctx,
      "/orgs/:org/items/:id",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let id: u64 = req.param_as("id")?;
          let all: OrgItemParams = req.params_as()?;
          assert_eq!(id, all.id);
          res.json(&all)?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/missing-param",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let _: u64 = req.param_as("id")?;
          res.text("unreachable");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/empty-params",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let parsed: OptionalQuery = req.params_as()?;
          res.json(&parsed)?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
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
    .post(
      &ctx,
      "/login",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let form: LoginForm = req.form_as().await?;
          res.json(&form)?;
          Ok(None)
        })
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(64)),
    )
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
