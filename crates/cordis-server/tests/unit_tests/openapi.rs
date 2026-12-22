use cordis_server::http_util::{JsonValue, from_json_slice};
use cordis_server::openapi::{OpenApiInfo, build_openapi_document_bytes, translate_route_pattern};
use cordis_server::protocol::{RouteDescriptor, RouteKind, RouteOptions, RoutePatternDescriptor};
use cordis_server::schema::{ResponseSchema, RouteSchema, SchemaType};
#[cfg(target_arch = "wasm32")]
use serde_json::json;
#[cfg(not(target_arch = "wasm32"))]
use sonic_rs::{JsonValueTrait, json};

#[test]
fn translates_route_patterns_without_regex() {
    let (path, params) = translate_route_pattern("/api/v1/users/:id/posts/:post_id");
    assert_eq!(path, "/api/v1/users/{id}/posts/{post_id}");
    assert_eq!(params, vec!["id", "post_id"]);

    let (wild_path, wild_params) = translate_route_pattern("/files/*filepath");
    assert_eq!(wild_path, "/files/{filepath}");
    assert_eq!(wild_params, vec!["filepath"]);

    let (opt_path, opt_params) = translate_route_pattern("/items{/:item_id}");
    assert_eq!(opt_path, "/items/{item_id}");
    assert_eq!(opt_params, vec!["item_id"]);
}

#[test]
fn builds_openapi_31_document_with_nullable_and_hidden_routes() {
    let visible = RouteDescriptor {
        id: 1,
        kind: RouteKind::Http {
            method: "post".to_owned(),
        },
        pattern: RoutePatternDescriptor::Pattern {
            prefix: "/api".to_owned(),
            pattern: "/users/:id".to_owned(),
            full_pattern: "/api/users/:id".to_owned(),
        },
        options: RouteOptions::new().with_schema(
            RouteSchema::new()
                .with_summary("Update user")
                .with_operation_id("updateUser")
                .with_tag("users")
                .with_params(SchemaType::object().required_property("id", SchemaType::integer()))
                .with_body(
                    SchemaType::object()
                        .required_property("name", SchemaType::string())
                        .property("bio", SchemaType::nullable(SchemaType::string())),
                )
                .with_response(
                    200,
                    ResponseSchema::json(
                        "Updated",
                        SchemaType::object().required_property("ok", SchemaType::boolean()),
                    ),
                ),
        ),
    };
    let hidden = RouteDescriptor {
        id: 2,
        kind: RouteKind::Http {
            method: "get".to_owned(),
        },
        pattern: RoutePatternDescriptor::Pattern {
            prefix: String::new(),
            pattern: "/internal".to_owned(),
            full_pattern: "/internal".to_owned(),
        },
        options: RouteOptions::new().with_schema(RouteSchema::new().hidden(true)),
    };

    let info = OpenApiInfo::new("Cordis API", "1.0.0").with_description("Test API");
    let bytes = build_openapi_document_bytes(&info, &[visible, hidden]).expect("json encode");
    let doc: JsonValue = from_json_slice(&bytes).expect("valid json");

    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "Cordis API");
    assert_eq!(doc["info"]["version"], "1.0.0");
    assert!(doc["paths"].get("/internal").is_none());
    let post_op = &doc["paths"]["/api/users/{id}"]["post"];
    assert_eq!(post_op["summary"], "Update user");
    assert_eq!(post_op["operationId"], "updateUser");
    assert_eq!(
        post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]["bio"]["type"],
        json!(["string", "null"])
    );
}
