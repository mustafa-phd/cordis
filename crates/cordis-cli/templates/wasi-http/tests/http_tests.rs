#![forbid(unsafe_code)]
use cordis_package_sdk::wasi_http::Request;
use {{crate_name}}::handle_http_request;

#[test]
fn serves_root_route() {
    let res = handle_http_request(&Request::get("/"));
    assert_eq!(res.status_code(), 200);
    assert_eq!(res.header_value("content-type"), Some("text/plain; charset=utf-8"));
    assert!(res.body_text().unwrap().contains("{{project_name}}"));
}

#[test]
fn serves_health_route_with_query_string() {
    let res = handle_http_request(&Request::get("/health?verbose=1"));
    assert_eq!(res.status_code(), 200);
    assert_eq!(res.body_text().unwrap(), "ok\n");
}

#[test]
fn returns_404_for_unknown_route() {
    let res = handle_http_request(&Request::post("/missing"));
    assert_eq!(res.status_code(), 404);
    assert!(res.body_text().unwrap().contains("POST /missing"));
}
