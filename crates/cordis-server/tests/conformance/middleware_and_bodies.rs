use super::harness::*;

#[tokio::test]
async fn middleware_order_short_circuit_and_next_propagation() {
    let (ctx, server) = setup_default().await;
    let order = Arc::new(Mutex::new(Vec::<String>::new()));

    let order_mw = Arc::clone(&order);
    let mw_disp = server
        .use_middleware(&ctx, move |_req, _res, next| {
            let order = Arc::clone(&order_mw);
            Box::pin(async move {
                order.lock().unwrap().push("middleware".to_owned());

                next().await.map_err(ServerError::from)?
            })
        })
        .unwrap();

    let order_route = Arc::clone(&order);
    server
        .get(
            &ctx,
            "/test",
            Arc::new(move |_req, res, _next| {
                let order = Arc::clone(&order_route);
                Box::pin(async move {
                    order.lock().unwrap().push("route".to_owned());
                    res.text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();
    let r = http_request(p, "GET", "/test", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(*order.lock().unwrap(), vec!["middleware", "route"]);

    mw_disp.dispose_sync().unwrap();

    // Short-circuit
    let sc_disp = server
        .use_middleware(&ctx, |_req, res, _next| {
            Box::pin(async move {
                res.set_status(403).text("forbidden");
                Ok(())
            })
        })
        .unwrap();
    let r = http_request(p, "GET", "/test", &[], None).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text(), "forbidden");
    sc_disp.dispose_sync().unwrap();

    // Catch-all propagating Response returned via next()
    server
        .get(
            &ctx,
            "{/*path}",
            Arc::new(|_req, res, next| {
                Box::pin(async move {
                    let response = next().await?;
                    if response.is_some() || res.claimed() {
                        return Ok(response);
                    }
                    res.set_status(200)
                        .set_header("content-type", "text/html; charset=utf-8")
                        .text("<fallback/>");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/api/thing",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    Ok(Some(HttpResponseData::json(
                        200,
                        &serde_json::json!({ "ok": true }),
                    )?))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let r = http_request(p, "GET", "/api/thing", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    assert_eq!(r.json(), serde_json::json!({ "ok": true }));

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 5 & 6. Request body parsing & validation (sync + async)
// ============================================================================

#[tokio::test]
async fn request_body_parsing_and_validation() {
    let (ctx, server) = setup_default().await;

    server
        .post(
            &ctx,
            "/json",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let data = req.json_value().await?;
                    res.json(&data)?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/text",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let text = req.text().await?;
                    res.text(text.to_uppercase());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Sync string validator
    server
        .post(
            &ctx,
            "/v",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let s: String = req
                        .json_validated(|val| {
                            Box::pin(async move {
                                match val.as_str() {
                                    Some(s) => Ok(s.to_owned()),
                                    None => Err(ValidationError::new(vec![ValidationIssue::new(
                                        "expected string",
                                    )])),
                                }
                            })
                        })
                        .await?;
                    res.text(s.to_uppercase());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    // Async number validator
    server
        .post(
            &ctx,
            "/a",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let n: i64 = req
                        .json_validated(|val| {
                            Box::pin(async move {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                match val.as_i64() {
                                    Some(n) => Ok(n),
                                    None => Err(ValidationError::new(vec![ValidationIssue::new(
                                        "expected number",
                                    )])),
                                }
                            })
                        })
                        .await?;
                    res.text((n * 2).to_string());
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(
        p,
        "POST",
        "/json",
        &[("content-type", "application/json")],
        Some(br#"{"foo":"bar"}"#),
    )
    .await;
    assert_eq!(r.json(), serde_json::json!({ "foo": "bar" }));

    let r = http_request(p, "POST", "/text", &[], Some(b"hello")).await;
    assert_eq!(r.text(), "HELLO");

    let r = http_request(
        p,
        "POST",
        "/v",
        &[("content-type", "application/json")],
        Some(br#""hello""#),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "HELLO");

    let r = http_request(
        p,
        "POST",
        "/v",
        &[("content-type", "application/json")],
        Some(br#"{"not":"a string"}"#),
    )
    .await;
    assert_eq!(r.status, 422);
    assert!(
        r.header("content-type")
            .unwrap_or_default()
            .contains("application/json")
    );
    let body = r.json();
    assert_eq!(body["issues"][0]["message"], "expected string");

    let ok = http_request(
        p,
        "POST",
        "/a",
        &[("content-type", "application/json")],
        Some(b"21"),
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "42");

    let bad = http_request(
        p,
        "POST",
        "/a",
        &[("content-type", "application/json")],
        Some(br#""nope""#),
    )
    .await;
    assert_eq!(bad.status, 422);

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 7. Response FormData (boundary, read-back, overwrite, bytes rewrite, empty filename)
// ============================================================================

#[tokio::test]
async fn response_form_data_all_cases() {
    let (ctx, server) = setup_default().await;
    let read_back_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));

    server
        .get(
            &ctx,
            "/form-basic",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let rb = Arc::clone(&read_back_bytes);
    server
        .get(
            &ctx,
            "/form-readback",
            Arc::new(move |_req, res, _next| {
                let rb = Arc::clone(&rb);
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    *rb.lock().unwrap() = res.read_bytes().await?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-second",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut first = FormData::new();
                    first.append_text("name", "first");
                    res.form_data(&first);
                    let mut second = FormData::new();
                    second.append_text("name", "second");
                    res.form_data(&second);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-bytes-rewrite",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_text("name", "value");
                    res.form_data(&fd);
                    let b = res.read_bytes().await?;
                    res.bytes(b);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/form-empty-filename",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    let mut fd = FormData::new();
                    fd.append_file("file", "", "application/octet-stream", vec![0xff]);
                    res.form_data(&fd);
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    let r = http_request(p, "GET", "/form-basic", &[], None).await;
    assert_eq!(r.status, 200);
    let ct = r.header("content-type").unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="));
    let parsed = parse_form_data(&ct, &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("value".to_owned()))
    );

    let r = http_request(p, "GET", "/form-readback", &[], None).await;
    assert_eq!(r.body, *read_back_bytes.lock().unwrap());

    let r = http_request(p, "GET", "/form-second", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("second".to_owned()))
    );

    let r = http_request(p, "GET", "/form-bytes-rewrite", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("name"),
        Some(&FormEntry::Text("value".to_owned()))
    );

    let r = http_request(p, "GET", "/form-empty-filename", &[], None).await;
    let parsed = parse_form_data(&r.header("content-type").unwrap(), &r.body).unwrap();
    assert_eq!(
        parsed.get("file"),
        Some(&FormEntry::File {
            filename: String::new(),
            content_type: "application/octet-stream".to_owned(),
            bytes: vec![0xff],
        })
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 8. Response headers & multiple Set-Cookie headers
// ============================================================================

#[tokio::test]
async fn response_headers_and_multiple_set_cookie() {
    let (ctx, server) = setup_default().await;

    server
        .get(
            &ctx,
            "/headers",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-custom", "value").text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/t",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("hi");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/j",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.json(&serde_json::json!({ "a": 1 }))?;
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ct-before",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("content-type", "text/html")
                        .text("<p>hi</p>");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ct-after",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("<p>hi</p>")
                        .set_header("content-type", "text/html");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/overwrite",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.text("first").text("second");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cookies",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.append_header("set-cookie", "session=abc; Path=/; HttpOnly")
                        .append_header("set-cookie", "csrf=xyz; Path=/; SameSite=Strict")
                        .text("ok");
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/cookies-response",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let resp = HttpResponseData::text(200, "ok")
                        .with_header("set-cookie", "a=1; Path=/")
                        .with_header("set-cookie", "b=2; Path=/");
                    Ok(Some(resp))
                })
            }),
            RouteOptions::default(),
        )
        .unwrap();

    let p = server.port();

    assert_eq!(
        http_request(p, "GET", "/headers", &[], None)
            .await
            .header("x-custom")
            .as_deref(),
        Some("value")
    );

    let r = http_request(p, "GET", "/t", &[], None).await;
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));
    assert_eq!(r.text(), "hi");

    let r = http_request(p, "GET", "/j", &[], None).await;
    assert!(
        r.header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(r.json(), serde_json::json!({ "a": 1 }));

    let r = http_request(p, "GET", "/ct-before", &[], None).await;
    assert_eq!(r.header("content-type").as_deref(), Some("text/html"));
    assert_eq!(r.text(), "<p>hi</p>");

    let r = http_request(p, "GET", "/ct-after", &[], None).await;
    assert_eq!(r.header("content-type").as_deref(), Some("text/html"));
    assert_eq!(r.text(), "<p>hi</p>");

    assert_eq!(
        http_request(p, "GET", "/overwrite", &[], None).await.text(),
        "second"
    );

    let r = http_request(p, "GET", "/cookies", &[], None).await;
    assert_eq!(
        r.headers_all("set-cookie"),
        vec![
            "session=abc; Path=/; HttpOnly",
            "csrf=xyz; Path=/; SameSite=Strict",
        ]
    );

    let r = http_request(p, "GET", "/cookies-response", &[], None).await;
    assert_eq!(
        r.headers_all("set-cookie"),
        vec!["a=1; Path=/", "b=2; Path=/"]
    );

    ctx.fiber().dispose().await.unwrap();
}

// ============================================================================
// 9. Stream body concurrent reads (tee)
// ============================================================================
