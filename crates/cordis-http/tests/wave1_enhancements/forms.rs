use std::collections::BTreeMap;

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, RequestBody, RequestConfig};
use serde::Serialize;

use crate::harness::spawn_http_server;

// ============================================================================
// 2. URL-Encoded RequestBody::form Builders
// ============================================================================

#[derive(Serialize)]
struct LoginForm {
  username: String,
  count: u32,
  remember: bool,
  optional_none: Option<String>,
  optional_some: Option<String>,
}

#[test]
fn request_body_form_encodes_structs_maps_and_pairs() {
  let body = RequestBody::form(&LoginForm { username: "alice smith".into(), count: 42, remember: true, optional_none: None, optional_some: Some("a&b=c".into()) }).unwrap();
  assert_eq!(body.default_content_type(), Some("application/x-www-form-urlencoded"));
  let extract_form = |b: RequestBody| match b {
    RequestBody::Bytes { data, .. } => String::from_utf8(data.to_vec()).unwrap(),
    other => panic!("expected RequestBody::Bytes, got {other:?}"),
  };

  assert_eq!(extract_form(body), "username=alice+smith&count=42&remember=true&optional_some=a%26b%3Dc");

  let mut map = BTreeMap::new();
  map.insert("alpha", "1");
  map.insert("beta", "two words");
  let map_body = RequestBody::form(&map).unwrap();
  assert_eq!(extract_form(map_body), "alpha=1&beta=two+words");

  let pairs_body = RequestBody::form(&[("k", "v1"), ("k", "v2")]).unwrap();
  assert_eq!(extract_form(pairs_body), "k=v1&k=v2");

  let pairs_helper = RequestBody::form_pairs([("x", "hello world"), ("y", "1+2")]);
  assert_eq!(extract_form(pairs_helper), "x=hello+world&y=1%2B2");
}

#[tokio::test]
async fn form_preserves_explicit_content_type_header() {
  let (base, server) = spawn_http_server(|_method, _path, headers, body| async move {
    let ct = headers.get("content-type").cloned().unwrap_or_default();
    let resp = serde_json::json!({
        "content_type": ct,
        "body_text": String::from_utf8_lossy(&body),
    });
    (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(&resp).unwrap())
  })
  .await;

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig { base_url: Some(base), ..Default::default() }).unwrap();

  let resp: serde_json::Value =
    http.request("/form", RequestConfig::new().method("POST").header("Content-Type", "application/x-custom-form").form(&[("a", "1")]).unwrap()).await.unwrap().json().await.unwrap();
  assert_eq!(resp["content_type"].as_str().unwrap(), "application/x-custom-form");
  assert_eq!(resp["body_text"].as_str().unwrap(), "a=1");

  server.abort();
}
