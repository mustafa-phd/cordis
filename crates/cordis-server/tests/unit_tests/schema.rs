use cordis_server::body::{Headers, Request};
use cordis_server::error::ServerError;
use cordis_server::protocol::BodyLimit;
use cordis_server::route::RouteParams;
use cordis_server::schema::*;

#[test]
fn route_schema_postcard_round_trip() {
    let schema = RouteSchema::new()
        .with_summary("Create user")
        .with_description("Creates a new user account")
        .with_operation_id("createUser")
        .with_tag("users")
        .with_params(
            SchemaType::object()
                .required_property("org_id", SchemaType::string().with_format("uuid")),
        )
        .with_query(
            SchemaType::object()
                .property("dry_run", SchemaType::boolean())
                .property(
                    "limit",
                    SchemaType::integer().with_min_int(1).with_max_int(100),
                ),
        )
        .with_headers(
            SchemaType::object()
                .required_property("x-api-key", SchemaType::string().with_min_length(4)),
        )
        .with_body(
            SchemaType::object()
                .required_property("email", SchemaType::string().with_format("email"))
                .property("nickname", SchemaType::nullable(SchemaType::string()))
                .property("scores", SchemaType::array(SchemaType::number()))
                .with_additional_properties(false),
        )
        .with_response(
            201,
            ResponseSchema::json(
                "Created",
                SchemaType::object().required_property("id", SchemaType::string()),
            ),
        );

    let bytes = schema.to_postcard().expect("postcard encode");
    let decoded = RouteSchema::from_postcard(&bytes).expect("postcard decode");
    assert_eq!(decoded, schema);
}

#[test]
fn validates_and_coerces_params_query_headers_without_regex() {
    let schema = RouteSchema::new()
        .with_params(
            SchemaType::object().required_property("id", SchemaType::integer().with_min_int(1)),
        )
        .with_query(
            SchemaType::object()
                .required_property("active", SchemaType::boolean())
                .property(
                    "tag",
                    SchemaType::array(SchemaType::string().with_min_length(2)),
                ),
        )
        .with_headers(
            SchemaType::object()
                .required_property("X-Tenant-Id", SchemaType::string().with_format("uuid")),
        );
    let compiled = schema.compile();

    let mut hdrs = Headers::new();
    hdrs.set("x-tenant-id", "550e8400-e29b-41d4-a716-446655440000");
    let mut params = RouteParams::default();
    params.named.insert("id".to_owned(), "42".to_owned());

    let req = Request::new(
        "GET",
        "/users/42?active=true&tag=ab&tag=cd",
        hdrs,
        None,
        BodyLimit::default(),
    )
    .with_match(params, None);
    assert!(compiled.validate_non_body(&req).is_ok());

    // Invalid param + missing header + bad boolean query
    let mut bad_params = RouteParams::default();
    bad_params
        .named
        .insert("id".to_owned(), "not-a-number".to_owned());
    let bad_req = Request::new(
        "GET",
        "/users/not-a-number?active=maybe",
        Headers::new(),
        None,
        BodyLimit::default(),
    )
    .with_match(bad_params, None);
    let err = compiled.validate_non_body(&bad_req).unwrap_err();
    assert_eq!(err.issues.len(), 3);
}

#[test]
fn validates_json_body_constraints() {
    let schema = RouteSchema::new().with_body(
        SchemaType::object()
            .required_property("role", SchemaType::string().with_enum(["admin", "member"]))
            .property(
                "age",
                SchemaType::integer().with_min_int(0).with_max_int(150),
            )
            .property("bio", SchemaType::nullable(SchemaType::string()))
            .with_additional_properties(false),
    );
    let compiled = schema.compile();

    let valid_bytes = br#"{ "role": "admin", "age": 30, "bio": null }"#;
    assert!(compiled.validate_body_bytes(valid_bytes).is_ok());

    let invalid_bytes = br#"{ "role": "guest", "age": -5, "extra": true }"#;
    let stream_err = compiled.validate_body_bytes(invalid_bytes).unwrap_err();
    match stream_err {
        ServerError::Validation(v_err) => assert_eq!(v_err.issues.len(), 3),
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn streaming_body_validation_handles_nested_arrays_overflow_and_invalid_json() {
    let mut big_obj = SchemaType::object().with_additional_properties(false);
    for i in 0..70 {
        big_obj = big_obj.required_property(format!("k{i}"), SchemaType::integer());
    }
    big_obj = big_obj.property(
        "items",
        SchemaType::array(
            SchemaType::object()
                .required_property("name", SchemaType::string().with_min_length(2))
                .property("opt", SchemaType::nullable(SchemaType::boolean())),
        )
        .with_min_items(1)
        .with_max_items(2),
    );
    let compiled = RouteSchema::new().with_body(big_obj).compile();

    // Build valid JSON with 70 required keys + nested array.
    let mut valid_json = String::from("{");
    for i in 0..70 {
        valid_json.push_str(&format!("\"k{i}\":{i},"));
    }
    valid_json.push_str("\"items\":[{\"name\":\"ok\",\"opt\":null}]}");
    assert!(compiled.validate_body_bytes(valid_json.as_bytes()).is_ok());

    // Missing key > 64 (k69) + array min_items violation + unexpected property.
    let mut bad_json = String::from("{");
    for i in 0..69 {
        bad_json.push_str(&format!("\"k{i}\":{i},"));
    }
    bad_json.push_str("\"items\":[],\"extra\":1}");
    let err = compiled
        .validate_body_bytes(bad_json.as_bytes())
        .unwrap_err();
    match err {
        ServerError::Validation(v_err) => {
            assert_eq!(v_err.issues.len(), 3);
            assert!(
                v_err
                    .issues
                    .iter()
                    .any(|i| i.path == vec!["body".to_owned(), "k69".to_owned()])
            );
            assert!(
                v_err
                    .issues
                    .iter()
                    .any(|i| i.path == vec!["body".to_owned(), "items".to_owned()])
            );
            assert!(
                v_err
                    .issues
                    .iter()
                    .any(|i| i.path == vec!["body".to_owned(), "extra".to_owned()])
            );
        }
        other => panic!("expected validation error, got {other:?}"),
    }

    // Syntax error -> 400 INVALID_JSON.
    let syntax_err = compiled.validate_body_bytes(b"{invalid").unwrap_err();
    assert!(
        matches!(syntax_err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
    );

    // Trailing garbage -> 400 INVALID_JSON.
    let mut trailing = valid_json;
    trailing.push_str(" trailing");
    let trailing_err = compiled
        .validate_body_bytes(trailing.as_bytes())
        .unwrap_err();
    assert!(
        matches!(trailing_err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
    );
}

#[test]
fn single_pass_query_validation_handles_repeated_missing_enum_and_unexpected() {
    let schema = RouteSchema::new().with_query(
        SchemaType::object()
            .required_property("role", SchemaType::string().with_enum(["admin", "user"]))
            .property(
                "tag",
                SchemaType::array(SchemaType::string().with_min_length(2))
                    .with_min_items(1)
                    .with_max_items(2),
            )
            .with_additional_properties(false),
    );
    let compiled = schema.compile();

    let ok_req = Request::new(
        "GET",
        "/search?role=admin&tag=rs&tag=go",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    assert!(compiled.validate_non_body(&ok_req).is_ok());

    // Invalid enum + too many array items + unexpected key.
    let bad_req = Request::new(
        "GET",
        "/search?role=guest&tag=a&tag=bc&tag=de&rogue=1",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    let err = compiled.validate_non_body(&bad_req).unwrap_err();
    assert!(err.issues.iter().any(|i| i.path == vec!["query", "role"]));
    assert!(err.issues.iter().any(|i| i.path == vec!["query", "rogue"]));
    assert!(err.issues.iter().any(|i| i.path == vec!["query", "tag"]));
    assert!(
        err.issues
            .iter()
            .any(|i| i.path == vec!["query", "tag", "0"])
    );
}

#[test]
fn lazy_path_stack_preserves_nested_body_and_query_error_paths() {
    let schema = RouteSchema::new()
        .with_query(
            SchemaType::object()
                .property("tag", SchemaType::array(SchemaType::integer()))
                .with_additional_properties(false),
        )
        .with_body(
            SchemaType::object()
                .required_property(
                    "groups",
                    SchemaType::array(
                        SchemaType::object()
                            .required_property("name", SchemaType::string().with_min_length(3))
                            .property("scores", SchemaType::array(SchemaType::integer()))
                            .with_additional_properties(false),
                    ),
                )
                .with_additional_properties(false),
        );
    let compiled = schema.compile();

    // Repeated query array preserves duplicate key order and reports index 1.
    let req = Request::new(
        "POST",
        "/items?tag=10&tag=bad&tag=20&extra=yes",
        Headers::new(),
        None,
        BodyLimit::default(),
    );
    let q_err = compiled.validate_non_body(&req).unwrap_err();
    assert!(
        q_err
            .issues
            .iter()
            .any(|i| i.path == vec!["query", "tag", "1"])
    );
    assert!(
        q_err
            .issues
            .iter()
            .any(|i| i.path == vec!["query", "extra"])
    );

    // Nested body validation errors report exact deep paths.
    let body_bytes = br#"{"groups":[{"name":"ok","scores":[1,"bad"]},{"name":"ab","extra":true}]}"#;
    let stream_err = match compiled.validate_body_bytes(body_bytes).unwrap_err() {
        ServerError::Validation(v) => v,
        other => panic!("expected validation error, got {other:?}"),
    };

    assert!(
        stream_err
            .issues
            .iter()
            .any(|i| i.path == vec!["body", "groups", "0", "name"])
    );
    assert!(
        stream_err
            .issues
            .iter()
            .any(|i| i.path == vec!["body", "groups", "0", "scores", "1"])
    );
    assert!(
        stream_err
            .issues
            .iter()
            .any(|i| i.path == vec!["body", "groups", "1", "name"])
    );
    assert!(
        stream_err
            .issues
            .iter()
            .any(|i| i.path == vec!["body", "groups", "1", "extra"])
    );
}
