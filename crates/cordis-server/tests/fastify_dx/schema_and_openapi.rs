use sonic_rs::{JsonContainerTrait, JsonValueTrait};

use super::harness::*;

#[tokio::test]
async fn route_schema_validation_coercion_body_caching_and_limits() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let schema = RouteSchema::new()
        .with_params(
            SchemaType::object().required_property("id", SchemaType::integer().with_min_int(1)),
        )
        .with_query(
            SchemaType::object()
                .required_property("verbose", SchemaType::boolean())
                .property(
                    "limit",
                    SchemaType::integer().with_min_int(1).with_max_int(50),
                ),
        )
        .with_headers(
            SchemaType::object()
                .required_property("x-api-key", SchemaType::string().with_min_length(4)),
        )
        .with_body(
            SchemaType::object()
                .required_property("name", SchemaType::string().with_min_length(2))
                .property("count", SchemaType::integer().with_min_int(0))
                .with_additional_properties(false),
        );

    #[derive(serde::Deserialize, serde::Serialize)]
    struct ItemBody {
        name: String,
        #[serde(default)]
        count: i64,
    }

    server
        .post(
            &ctx,
            "/items/:id",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    // Handler can still call req.json() even though schema validation already read the body!
                    let parsed: ItemBody = req.json().await?;
                    res.json(&sonic_rs::json!({
                        "id": req.params().get("id"),
                        "name": parsed.name,
                        "count": parsed.count,
                    }))?;
                    Ok(None)
                })
            }),
            RouteOptions::new()
                .with_body_limit(BodyLimit::Bytes(64))
                .with_schema(schema),
        )
        .unwrap();

    // 1. Valid request succeeds and handler reads cached body via req.json()
    let valid_body = br#"{"name":"widget","count":5}"#;
    let r_ok = http_request(
        port,
        "POST",
        "/items/42?verbose=true&limit=10",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(valid_body),
    )
    .await;
    assert_eq!(r_ok.status, 200);
    let j_ok = r_ok.json();
    assert_eq!(j_ok["id"], "42");
    assert_eq!(j_ok["name"], "widget");
    assert_eq!(j_ok["count"], 5);

    // 2. 413 Payload Too Large enforced BEFORE JSON parse
    let huge_not_json = b"not-even-json-".repeat(10);
    let r_413 = http_request(
        port,
        "POST",
        "/items/42?verbose=true",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(&huge_not_json),
    )
    .await;
    assert_eq!(r_413.status, 413);
    assert_eq!(r_413.json()["code"], "PAYLOAD_TOO_LARGE");

    // 3. 400 INVALID_JSON on malformed JSON body
    let r_400 = http_request(
        port,
        "POST",
        "/items/42?verbose=true",
        &[("X-Api-Key", "abcd"), ("Content-Type", "application/json")],
        Some(b"{bad json"),
    )
    .await;
    assert_eq!(r_400.status, 400);
    assert_eq!(r_400.json()["code"], "INVALID_JSON");

    // 4. 422 ValidationError with { "issues": [...] } on schema mismatch
    let r_422 = http_request(
        port,
        "POST",
        "/items/not-int?verbose=nope&limit=999",
        &[("Content-Type", "application/json")], // missing x-api-key
        Some(br#"{"name":"a","extra":1}"#),
    )
    .await;
    assert_eq!(r_422.status, 422);
    let issues = r_422.json()["issues"].as_array().cloned().unwrap();
    assert!(
        issues.len() >= 5,
        "expected multiple issues, got {issues:?}"
    );

    server.close().await;
}

#[tokio::test]
async fn openapi_31_generation_mounting_and_cache_invalidation() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let info = OpenApiInfo::new("Cordis Demo API", "1.2.3").with_description("Batch 3 DX API");
    server
        .mount_openapi(&ctx, "/openapi.json", info.clone())
        .unwrap();

    let api = server.group(&ctx, "/api/v1");
    let user_route = api
        .get(
            "/users/:user_id",
            ok_text("user"),
            RouteOptions::new().with_schema(
                RouteSchema::new()
                    .with_summary("Get user by ID")
                    .with_operation_id("getUser")
                    .with_tag("users")
                    .with_params(
                        SchemaType::object().required_property("user_id", SchemaType::integer()),
                    )
                    .with_response(
                        200,
                        ResponseSchema::json(
                            "User record",
                            SchemaType::object()
                                .required_property("id", SchemaType::integer())
                                .property("bio", SchemaType::nullable(SchemaType::string())),
                        ),
                    ),
            ),
        )
        .unwrap();

    api.get(
        "/secret",
        ok_text("secret"),
        RouteOptions::new().with_schema(RouteSchema::new().hidden(true)),
    )
    .unwrap();

    // Fetch mounted OpenAPI 3.1 endpoint
    let r1 = http_request(port, "GET", "/openapi.json", &[], None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.header("content-type").as_deref(),
        Some("application/json")
    );
    let doc1 = r1.json();
    assert_eq!(doc1["openapi"], "3.1.0");
    assert_eq!(doc1["info"]["title"], "Cordis Demo API");
    assert_eq!(doc1["info"]["version"], "1.2.3");
    // Hidden routes (including /openapi.json itself) are excluded
    assert!(doc1["paths"].get("/openapi.json").is_none());
    assert!(doc1["paths"].get("/api/v1/secret").is_none());
    assert_eq!(
        doc1["paths"]["/api/v1/users/{user_id}"]["get"]["operationId"],
        "getUser"
    );

    // Direct cached call returns identical bytes
    let direct_bytes = server.openapi_document(&info).unwrap();
    assert_eq!(direct_bytes, r1.body);

    // Adding a new route invalidates the cache automatically
    api.post("/users", ok_text("created"), RouteOptions::new())
        .unwrap();
    let r2 = http_request(port, "GET", "/openapi.json", &[], None).await;
    let doc2 = r2.json();
    assert!(doc2["paths"]["/api/v1/users"].get("post").is_some());

    // Disposing a route invalidates the cache automatically
    user_route.dispose();
    let r3 = http_request(port, "GET", "/openapi.json", &[], None).await;
    let doc3 = r3.json();
    assert!(doc3["paths"].get("/api/v1/users/{user_id}").is_none());
    assert!(doc3["paths"]["/api/v1/users"].get("post").is_some());

    server.close().await;
}
