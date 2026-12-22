use sonic_rs::JsonValueTrait;

use super::harness::*;

#[test]
fn problem_details_postcard_and_json_round_trip() {
    let problem = ProblemDetails::new(422, "Unprocessable Entity")
        .with_type("https://example.com/probs/validation")
        .with_detail("One or more fields failed validation")
        .with_instance("/api/users")
        .with_code("VALIDATION_ERROR")
        .with_issues(vec![ValidationIssue::with_path(
            "invalid email",
            vec!["body".to_owned(), "email".to_owned()],
        )]);

    let pc = problem.to_postcard().expect("postcard encode");
    assert_eq!(ProblemDetails::from_postcard(&pc).unwrap(), problem);

    let json_bytes = problem.to_json_bytes().expect("json encode");
    let val: sonic_rs::Value = sonic_rs::from_slice(&json_bytes).expect("valid json");
    assert_eq!(val["type"], "https://example.com/probs/validation");
    assert_eq!(val["title"], "Unprocessable Entity");
    assert_eq!(val["status"], 422);
    assert_eq!(val["detail"], "One or more fields failed validation");
    assert_eq!(val["instance"], "/api/users");
    assert_eq!(val["code"], "VALIDATION_ERROR");
    assert_eq!(val["issues"][0]["message"], "invalid email");

    // Minimal ProblemDetails omits None optional fields in JSON while round-tripping in postcard.
    let minimal = ProblemDetails::new(500, "Internal Server Error");
    let min_pc = minimal.to_postcard().expect("minimal postcard");
    assert_eq!(ProblemDetails::from_postcard(&min_pc).unwrap(), minimal);

    let resp = HttpResponseData::problem_json(&minimal).expect("problem_json");
    assert_eq!(resp.status, 500);
    assert_eq!(
        resp.headers.get("content-type").as_deref(),
        Some("application/problem+json")
    );
    let min_val: sonic_rs::Value = sonic_rs::from_slice(&resp.body).expect("valid json");
    assert_eq!(min_val["type"], "about:blank");
    assert!(min_val.get("detail").is_none());
    assert!(min_val.get("instance").is_none());
    assert!(min_val.get("code").is_none());
    assert!(min_val.get("issues").is_none());
}

#[tokio::test]
async fn rfc9457_problem_details_mode_and_no_500_leak() {
    let ctx = Context::new();
    let cfg = ServerConfig::new(0).with_error_format(ErrorFormat::ProblemDetails);
    let server = Server::start(&ctx, cfg).await.expect("start server");
    let port = server.port();

    server
        .get(&ctx, "/only-get", ok_text("ok"), RouteOptions::new())
        .unwrap();
    server
        .get(
            &ctx,
            "/bad-request",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(HttpError::new(400, Some("Missing token"))
                        .with_code("MISSING_TOKEN")
                        .into())
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/validation-err",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(ServerError::Validation(ValidationError::new(vec![
                        ValidationIssue::with_path("must be positive", vec!["count".to_owned()]),
                    ])))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/internal-err",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Err(ServerError::internal(
                        "postgres://admin:supersecret@db/prod",
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    server
        .get(
            &ctx,
            "/http-500",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Err(HttpError::new(500, Some("sensitive stack trace")).into()) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // 404 ProblemDetails
    let r404 = http_request(port, "GET", "/missing", &[], None).await;
    assert_eq!(r404.status, 404);
    assert_eq!(
        r404.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j404 = r404.json();
    assert_eq!(j404["type"], "about:blank");
    assert_eq!(j404["title"], "Not Found");
    assert_eq!(j404["status"], 404);
    assert_eq!(j404["instance"], "/missing");

    // 405 ProblemDetails preserves Allow header
    let r405 = http_request(port, "POST", "/only-get", &[], None).await;
    assert_eq!(r405.status, 405);
    assert_eq!(r405.header("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(
        r405.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(r405.json()["status"], 405);

    // OPTIONS still returns 204 + Allow with empty body
    let ropt = http_request(port, "OPTIONS", "/only-get", &[], None).await;
    assert_eq!(ropt.status, 204);
    assert_eq!(ropt.header("allow").as_deref(), Some("GET, HEAD"));
    assert!(ropt.body.is_empty());

    // 400 HttpError -> ProblemDetails with detail & code
    let r400 = http_request(port, "GET", "/bad-request", &[], None).await;
    assert_eq!(r400.status, 400);
    assert_eq!(
        r400.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j400 = r400.json();
    assert_eq!(j400["title"], "Bad Request");
    assert_eq!(j400["detail"], "Missing token");
    assert_eq!(j400["code"], "MISSING_TOKEN");
    assert_eq!(j400["instance"], "/bad-request");

    // 422 ValidationError -> ProblemDetails with issues
    let r422 = http_request(port, "GET", "/validation-err", &[], None).await;
    assert_eq!(r422.status, 422);
    assert_eq!(
        r422.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j422 = r422.json();
    assert_eq!(j422["code"], "VALIDATION_ERROR");
    assert_eq!(j422["issues"][0]["message"], "must be positive");

    // 500 Internal error -> never leaks internal details
    let r500 = http_request(port, "GET", "/internal-err", &[], None).await;
    assert_eq!(r500.status, 500);
    assert_eq!(
        r500.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    let j500 = r500.json();
    assert_eq!(j500["title"], "Internal Server Error");
    assert!(j500.get("detail").is_none());
    assert!(!r500.text().contains("supersecret"));

    // 500 HttpError -> never leaks internal details
    let r500_http = http_request(port, "GET", "/http-500", &[], None).await;
    assert_eq!(r500_http.status, 500);
    assert!(r500_http.json().get("detail").is_none());
    assert!(!r500_http.text().contains("sensitive"));

    server.close().await;
}

#[tokio::test]
async fn custom_fallback_and_error_handlers_with_disposal_and_forwarding() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    server
        .get(&ctx, "/exists", ok_text("exists"), RouteOptions::new())
        .unwrap();

    // Custom error handler wrapping ServerErrorEvent (prepended)
    let err_disposable = server
        .set_error_handler(&ctx, |err, req, res| {
            Box::pin(async move {
                if let ServerError::Http(ref http_err) = err
                    && http_err.status == 418
                {
                    let problem = ProblemDetails::new(418, "Custom Teapot")
                        .with_detail(http_err.message.clone())
                        .with_instance(req.path());
                    res.problem_json(&problem)?;
                    return Ok(());
                }
                // Leave unclaimed to delegate to default error mapper
                Ok(())
            })
        })
        .unwrap();

    // Custom 404 handler: handles /custom-404, throws on /throw-404, leaves /unclaimed-404 unclaimed
    let nf_disposable = server
        .set_not_found_handler(&ctx, |req, res| {
            Box::pin(async move {
                match req.path() {
                    "/custom-404" => {
                        res.set_status(404).text("custom missing");
                        Ok(None)
                    }
                    "/throw-404" => Err(HttpError::new(418, Some("from 404 handler")).into()),
                    _ => Ok(None), // unclaimed -> falls back to default 404
                }
            })
        })
        .unwrap();

    // Custom 405 handler: handles DELETE, throws on PATCH, leaves PUT unclaimed
    let mna_disposable = server
        .set_method_not_allowed_handler(&ctx, |req, res, allowed| {
            Box::pin(async move {
                match req.method() {
                    "DELETE" => {
                        res.set_status(405)
                            .text(format!("allowed: {}", allowed.join("|")));
                        Ok(None)
                    }
                    "PATCH" => Err(HttpError::new(418, Some("from 405 handler")).into()),
                    _ => Ok(None), // unclaimed -> falls back to default 405 + Allow
                }
            })
        })
        .unwrap();

    let r1 = http_request(port, "GET", "/custom-404", &[], None).await;
    assert_eq!(r1.status, 404);
    assert_eq!(r1.text(), "custom missing");

    let r2 = http_request(port, "GET", "/unclaimed-404", &[], None).await;
    assert_eq!(r2.status, 404);
    assert!(r2.body.is_empty());

    // Error from custom 404 handler forwarded to ServerErrorEvent -> caught by set_error_handler
    let r3 = http_request(port, "GET", "/throw-404", &[], None).await;
    assert_eq!(r3.status, 418);
    assert_eq!(
        r3.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(r3.json()["detail"], "from 404 handler");

    // Custom 405 handler preserves Allow header
    let r4 = http_request(port, "DELETE", "/exists", &[], None).await;
    assert_eq!(r4.status, 405);
    assert_eq!(r4.header("allow").as_deref(), Some("GET, HEAD"));
    assert_eq!(r4.text(), "allowed: GET|HEAD");

    // Unclaimed 405 falls back to default 405 + Allow
    let r5 = http_request(port, "PUT", "/exists", &[], None).await;
    assert_eq!(r5.status, 405);
    assert_eq!(r5.header("allow").as_deref(), Some("GET, HEAD"));

    // Error from custom 405 handler forwarded to ServerErrorEvent
    let r6 = http_request(port, "PATCH", "/exists", &[], None).await;
    assert_eq!(r6.status, 418);
    assert_eq!(r6.json()["detail"], "from 405 handler");

    // OPTIONS still returns 204 + Allow
    let ropt = http_request(port, "OPTIONS", "/exists", &[], None).await;
    assert_eq!(ropt.status, 204);
    assert_eq!(ropt.header("allow").as_deref(), Some("GET, HEAD"));

    // Disposing custom handlers restores default behavior
    nf_disposable.dispose_sync().unwrap();
    mna_disposable.dispose_sync().unwrap();
    err_disposable.dispose_sync().unwrap();

    let r7 = http_request(port, "GET", "/custom-404", &[], None).await;
    assert_eq!(r7.status, 404);
    assert!(r7.body.is_empty());

    let r8 = http_request(port, "DELETE", "/exists", &[], None).await;
    assert_eq!(r8.status, 405);
    assert_eq!(r8.header("allow").as_deref(), Some("GET, HEAD"));
    assert!(r8.body.is_empty());

    server.close().await;
}

#[tokio::test]
async fn not_found_handler_runs_on_all_method_prefix_fallthrough() {
    for error_format in [ErrorFormat::Legacy, ErrorFormat::ProblemDetails] {
        let ctx = Context::new();
        let server = Server::start(&ctx, ServerConfig::new(0).with_error_format(error_format))
            .await
            .expect("start server");
        let port = server.port();

        server
            .all(
                &ctx,
                "/api{/*rest}",
                Arc::new(|_req, _res, next| Box::pin(async move { next().await })),
                RouteOptions::new(),
            )
            .unwrap();

        server
            .set_not_found_handler(&ctx, |req, res| {
                Box::pin(async move {
                    if req.path() == "/api/handled" {
                        res.set_status(404).text("custom all-fallthrough 404");
                    }
                    Ok(None)
                })
            })
            .unwrap();

        let handled = http_request(port, "GET", "/api/handled", &[], None).await;
        assert_eq!(handled.status, 404);
        assert_eq!(handled.header("allow"), None);
        assert_eq!(handled.text(), "custom all-fallthrough 404");

        let unclaimed = http_request(port, "POST", "/api/unclaimed", &[], None).await;
        assert_eq!(unclaimed.status, 404);
        assert_eq!(unclaimed.header("allow"), None);
        if error_format == ErrorFormat::ProblemDetails {
            assert_eq!(
                unclaimed.header("content-type").as_deref(),
                Some("application/problem+json")
            );
            let body = unclaimed.json();
            assert_eq!(body["status"], 404);
            assert_eq!(body["title"], "Not Found");
            assert_eq!(body["instance"], "/api/unclaimed");
        } else {
            assert!(unclaimed.body.is_empty());
        }

        let opt = http_request(port, "OPTIONS", "/api/unclaimed", &[], None).await;
        assert_eq!(opt.status, 204);
        assert_eq!(opt.header("allow").as_deref(), Some("*"));

        server.close().await;
    }
}

// ============================================================================
// 2. Scoped Route Groups, Nested Groups, Lifecycle Hooks & Fiber Disposal
// ============================================================================
