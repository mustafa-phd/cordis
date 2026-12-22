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
                    let body = sonic_rs::to_vec(&payload).expect("json serialize");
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
                    let body = sonic_rs::to_vec(&pairs).expect("json serialize");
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
                    let body = sonic_rs::to_vec(&map).expect("json serialize");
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
        sonic_rs::from_slice(token_res.body()).expect("valid token json response");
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
        sonic_rs::from_slice(pairs_res.body()).expect("valid pairs json");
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
    let decoded_map: sonic_rs::Value =
        sonic_rs::from_slice(map_res.body()).expect("valid map json");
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
    let wrong_ct_json: sonic_rs::Value =
        sonic_rs::from_slice(wrong_ct.body()).expect("valid error json");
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
    let bad_form_json: sonic_rs::Value =
        sonic_rs::from_slice(bad_form.body()).expect("valid error json");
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
    let oversized_json: sonic_rs::Value =
        sonic_rs::from_slice(oversized.body()).expect("valid error json");
    assert_eq!(oversized_json["code"], "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn form_extractors_expose_structured_utf8_deserialization_and_capped_details() {
    use cordis_server::error::MAX_ERROR_REASON_BYTES;
    use sonic_rs::JsonValueTrait;

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    server
        .post(
            &ctx,
            "/oauth/token",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let payload: TokenRequest = req.form().await?;
                    let body = sonic_rs::to_vec(&payload).expect("json serialize");
                    Ok(Some(HttpResponseData::new(200, body)))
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
                    let body = sonic_rs::to_vec(&pairs).expect("json serialize");
                    Ok(Some(HttpResponseData::new(200, body)))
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
                    let body = sonic_rs::to_vec(&map).expect("json serialize");
                    Ok(Some(HttpResponseData::new(200, body)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 1. Invalid UTF-8 bytes across form, form_pairs, and form_map -> kind = "utf8".
    for path in ["/oauth/token", "/webhook/pairs", "/webhook/map"] {
        let resp = server
            .inject(
                InjectRequest::new("POST", path)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(vec![b'k', b'=', 0xff, 0xfe]),
            )
            .await;
        assert_eq!(resp.status(), 400);
        let json: sonic_rs::Value = sonic_rs::from_slice(resp.body()).expect("valid error json");
        assert_eq!(json["status"], 400);
        assert_eq!(json["message"], "Invalid form body");
        assert_eq!(json["code"], "INVALID_FORM");
        assert_eq!(json["details"]["kind"], "utf8");
        let reason = json["details"]["reason"].as_str().expect("reason string");
        assert!(
            reason.contains("utf-8"),
            "expected utf-8 cause for {path}, got: {reason}"
        );
    }

    // 2. Deserialization type/variant mismatch -> kind = "data" with parser reason.
    let bad_enum = server
        .inject(
            InjectRequest::new("POST", "/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(
                    b"grant_type=unknown_grant&client_id=a&code=b&remember=true&expires_in=10"
                        .to_vec(),
                ),
        )
        .await;
    assert_eq!(bad_enum.status(), 400);
    let bad_enum_json: sonic_rs::Value =
        sonic_rs::from_slice(bad_enum.body()).expect("valid error json");
    assert_eq!(bad_enum_json["status"], 400);
    assert_eq!(bad_enum_json["message"], "Invalid form body");
    assert_eq!(bad_enum_json["code"], "INVALID_FORM");
    assert_eq!(bad_enum_json["details"]["kind"], "data");
    let enum_reason = bad_enum_json["details"]["reason"]
        .as_str()
        .expect("reason string");
    assert!(
        enum_reason.contains("unknown_grant"),
        "expected variant cause in reason, got: {enum_reason}"
    );

    // 3. Long malformed enum variant is capped and does not echo huge raw payload.
    let huge_variant = "x".repeat(1024);
    let long_body =
        format!("grant_type={huge_variant}&client_id=a&code=b&remember=true&expires_in=10");
    let capped = server
        .inject(
            InjectRequest::new("POST", "/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(long_body.into_bytes()),
        )
        .await;
    assert_eq!(capped.status(), 400);
    let capped_json: sonic_rs::Value =
        sonic_rs::from_slice(capped.body()).expect("valid error json");
    assert_eq!(capped_json["details"]["kind"], "data");
    let capped_reason = capped_json["details"]["reason"]
        .as_str()
        .expect("reason string");
    assert!(
        capped_reason.len() <= MAX_ERROR_REASON_BYTES,
        "expected reason len <= {MAX_ERROR_REASON_BYTES}, got {}",
        capped_reason.len()
    );
    assert!(
        capped_reason.ends_with("..."),
        "expected truncated ellipsis, got: {capped_reason}"
    );
}
