use {{crate_name}}::{HttpRequest, handle_http_request};

#[test]
fn serves_root_route() {
    let res = handle_http_request(&HttpRequest {
        method: "GET".to_string(),
        path: "/".to_string(),
    });
    assert_eq!(res.status, 200);
    assert_eq!(res.content_type, "text/plain; charset=utf-8");
    assert!(res.body.contains("{{project_name}}"));
}

#[test]
fn serves_health_route_with_query_string() {
    let res = handle_http_request(&HttpRequest {
        method: "GET".to_string(),
        path: "/health?verbose=1".to_string(),
    });
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "ok\n");
}

#[test]
fn returns_404_for_unknown_route() {
    let res = handle_http_request(&HttpRequest {
        method: "POST".to_string(),
        path: "/missing".to_string(),
    });
    assert_eq!(res.status, 404);
    assert!(res.body.contains("POST /missing"));
}
