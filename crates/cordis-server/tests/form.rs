#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use cordis_core::Context;
use cordis_server::{
    BodyLimit, HttpResponseData, InjectRequest, RouteOptions, Server, ServerConfig,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OAuthGrant {
    AuthorizationCode,
    RefreshToken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TokenRequest {
    grant_type: OAuthGrant,
    client_id: String,
    code: String,
    scope: Option<String>,
    remember: bool,
    expires_in: u64,
}

#[tokio::test]
async fn form_endpoints_handle_typed_structs_pairs_maps_and_error_status_codes() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    server
        .post(
            &ctx,
            "/oauth/token",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let payload: TokenRequest = req.form().await?;
                    let body = serde_json::to_vec(&payload).expect("json serialize");
                    let mut resp = HttpResponseData::new(200, body);
                    resp.headers.set("content-type", "application/json");
                    Ok(Some(resp))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/webhook/pairs",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let pairs = req.form_pairs().await?;
                    let body = serde_json::to_vec(&pairs).expect("json serialize");
                    let mut resp = HttpResponseData::new(200, body);
                    resp.headers.set("content-type", "application/json");
                    Ok(Some(resp))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/webhook/map",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let map = req.form_map().await?;
                    let body = serde_json::to_vec(&map).expect("json serialize");
                    let mut resp = HttpResponseData::new(200, body);
                    resp.headers.set("content-type", "application/json");
                    Ok(Some(resp))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/limited",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let _ = req.form_pairs().await?;
                    Ok(Some(HttpResponseData::text(200, "ok")))
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(16)),
        )
        .unwrap();

    // 1. Round-trip with cordis-http RequestBody::form -> cordis-server Request::form<T>.
    let expected = TokenRequest {
        grant_type: OAuthGrant::AuthorizationCode,
        client_id: "client+1 & 2".to_owned(),
        code: "abc=def%20xyz".to_owned(),
        scope: Some("read write".to_owned()),
        remember: true,
        expires_in: 3600,
    };
    let encoded_body =
        match cordis_http::RequestBody::form(&expected).expect("cordis-http form encode") {
            cordis_http::RequestBody::Bytes { data, .. } => data,
            other => panic!("expected buffered form bytes, got {other:?}"),
        };

    let token_res = server
        .inject(
            InjectRequest::new("POST", "/oauth/token")
                .header(
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                )
                .body(encoded_body.to_vec()),
        )
        .await;
    assert_eq!(token_res.status(), 200);
    let actual: TokenRequest =
        serde_json::from_slice(token_res.body()).expect("valid token json response");
    assert_eq!(actual, expected);

    // 2. Round-trip with cordis-http RequestBody::form_pairs -> form_pairs & form_map.
    let raw_pairs = match cordis_http::RequestBody::form_pairs([
        ("tag", "alpha"),
        ("tag", "beta gamma"),
        ("env", "prod"),
    ]) {
        cordis_http::RequestBody::Bytes { data, .. } => data,
        other => panic!("expected buffered pair bytes, got {other:?}"),
    };

    let pairs_res = server
        .inject(
            InjectRequest::new("POST", "/webhook/pairs")
                .header("Content-Type", "APPLICATION/X-WWW-FORM-URLENCODED")
                .body(raw_pairs.to_vec()),
        )
        .await;
    assert_eq!(pairs_res.status(), 200);
    let decoded_pairs: Vec<(String, String)> =
        serde_json::from_slice(pairs_res.body()).expect("valid pairs json");
    assert_eq!(
        decoded_pairs,
        vec![
            ("tag".to_owned(), "alpha".to_owned()),
            ("tag".to_owned(), "beta gamma".to_owned()),
            ("env".to_owned(), "prod".to_owned()),
        ]
    );

    let map_res = server
        .inject(
            InjectRequest::new("POST", "/webhook/map")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(raw_pairs.to_vec()),
        )
        .await;
    assert_eq!(map_res.status(), 200);
    let decoded_map: serde_json::Value =
        serde_json::from_slice(map_res.body()).expect("valid map json");
    assert_eq!(decoded_map["tag"], "beta gamma");
    assert_eq!(decoded_map["env"], "prod");

    // 3. Wrong Content-Type -> 415 UNSUPPORTED_MEDIA_TYPE.
    let wrong_ct = server
        .inject(
            InjectRequest::new("POST", "/oauth/token")
                .header("content-type", "application/json")
                .body(br#"{"grant_type":"authorization_code"}"#.to_vec()),
        )
        .await;
    assert_eq!(wrong_ct.status(), 415);
    let wrong_ct_json: serde_json::Value =
        serde_json::from_slice(wrong_ct.body()).expect("valid error json");
    assert_eq!(wrong_ct_json["code"], "UNSUPPORTED_MEDIA_TYPE");

    // 4. Invalid form field type -> 400 INVALID_FORM.
    let bad_form = server
        .inject(
            InjectRequest::new("POST", "/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(
                    b"grant_type=unknown&client_id=a&code=b&remember=true&expires_in=10".to_vec(),
                ),
        )
        .await;
    assert_eq!(bad_form.status(), 400);
    let bad_form_json: serde_json::Value =
        serde_json::from_slice(bad_form.body()).expect("valid error json");
    assert_eq!(bad_form_json["code"], "INVALID_FORM");

    // 5. Oversized payload -> 413 PAYLOAD_TOO_LARGE.
    let oversized = server
        .inject(
            InjectRequest::new("POST", "/limited")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(b"field=this_exceeds_sixteen_bytes".to_vec()),
        )
        .await;
    assert_eq!(oversized.status(), 413);
    let oversized_json: serde_json::Value =
        serde_json::from_slice(oversized.body()).expect("valid error json");
    assert_eq!(oversized_json["code"], "PAYLOAD_TOO_LARGE");
}
