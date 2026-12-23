#![forbid(unsafe_code)]
#![cfg(feature = "ssr")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{TestRequest, send, start_server};
use cordis_core::Context;
use cordis_server::{BodyLimit, CompressionConfig, FinalizedBody, Headers, Request, RouteOptions, Server, ServerConfig};
use cordis_ssr::{ErrorMode, PageInfo, RenderHead, RenderOptions, ResponseMeta, SsrError, document, h, suspense, try_suspense};
use futures_util::StreamExt;

#[tokio::test]
async fn set_html_stream_with_options_defaults_and_streamed_chunks() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  server
    .get(
      &ctx,
      "/stream",
      Arc::new(|_req, res, _| {
        Box::pin(async move {
          let page = document("en", h("head").child(h("title").text("Stream Page")), h("body").child(h("main").child(suspense(h("p").text("loading"), async { h("p").text("loaded-chunk") }))));
          res.set_html_stream_with_options(page, RenderOptions::default());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let resp = send(&server, TestRequest::get("/stream")).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.headers().get("content-type").as_deref(), Some("text/html; charset=utf-8"));
  assert_eq!(resp.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
  assert_eq!(resp.headers().get("cache-control").as_deref(), Some("no-store"));

  let html = resp.text();
  assert!(html.contains("<!doctype html>"), "html: {html}");
  assert!(html.contains("loading"), "html: {html}");
  assert!(html.contains("loaded-chunk"), "html: {html}");

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn set_html_stream_with_options_propagates_response_meta_status_headers_and_seals() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  let late_write_succeeded = Arc::new(AtomicBool::new(true));
  let late_flag = Arc::clone(&late_write_succeeded);

  // 404 page with cache-control override, multiple set-cookie headers, CRLF sanitization, and post-seal check
  server
    .get(
      &ctx,
      "/not-found",
      Arc::new(move |_req, res, _| {
        let late_flag = Arc::clone(&late_flag);
        Box::pin(async move {
          let meta = ResponseMeta::new();
          assert!(meta.set_status(404));
          assert!(meta.insert_header("cache-control", "public, max-age=60"));
          assert!(meta.append_header("set-cookie", "a=1; Path=/"));
          assert!(meta.append_header("set-cookie", "b=2; HttpOnly"));
          assert!(meta.insert_header("x-clean", "ok\r\nX-Injected: evil"));

          let late_meta = meta.clone();
          let page = document(
            "en",
            h("head").child(h("title").text("404")),
            h("body").child(suspense(h("p").text("loading"), async move {
              let wrote = late_meta.set_status(200) || late_meta.insert_header("x-late", "bad");
              late_flag.store(wrote, Ordering::SeqCst);
              h("h1").text("Resource Missing")
            })),
          );
          let opts = RenderOptions::new().with_response_meta(meta.clone());
          res.set_html_stream_with_options(page, opts);
          assert!(meta.is_sealed());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // 302 redirect via async RenderHead hook sharing PageInfo.response
  server
    .get(
      &ctx,
      "/protected",
      Arc::new(|req, res, _| {
        Box::pin(async move {
          let meta = ResponseMeta::new();
          let opts = RenderOptions::new().with_response_meta(meta.clone());
          let info = PageInfo::new(req.path().to_owned(), "Protected").with_response_meta(meta.clone());

          let mut head = RenderHead::new();
          head.register_async_fn(|page| {
            let response = page.response.clone();
            async move {
              response.redirect(302, "/login");
              vec![h("meta").attr("name", "robots").attr("content", "noindex")]
            }
          });

          let doc = head.document_async_with_options("en", &info, h("body").child(h("p").text("Redirecting")), &opts).await.unwrap();
          res.set_html_stream_with_options(doc, opts);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let nf = send(&server, TestRequest::get("/not-found")).await;
  assert_eq!(nf.status(), 404);
  assert_eq!(nf.headers().get("cache-control").as_deref(), Some("public, max-age=60"));
  assert_eq!(nf.headers().get("content-type").as_deref(), Some("text/html; charset=utf-8"));
  assert_eq!(nf.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
  assert_eq!(nf.headers().get_all("set-cookie"), vec!["a=1; Path=/", "b=2; HttpOnly"]);
  assert_eq!(nf.headers().get("x-clean").as_deref(), Some("okX-Injected: evil"));
  assert!(nf.headers().get("x-injected").is_none());
  assert!(nf.text().contains("Resource Missing"));
  assert!(!late_write_succeeded.load(Ordering::SeqCst), "late mutation inside Suspense must return false");

  let redir = send(&server, TestRequest::get("/protected")).await;
  assert_eq!(redir.status(), 302);
  assert_eq!(redir.headers().get("location").as_deref(), Some("/login"));
  assert!(redir.text().contains("Redirecting"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn set_html_stream_with_options_propagates_strict_and_fallback_errors() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

  server
    .get(
      &ctx,
      "/strict-err",
      Arc::new(|_req, res, _| {
        Box::pin(async move {
          let page = document(
            "en",
            h("head").child(h("title").text("Strict")),
            h("body").child(try_suspense(h("p").text("loading"), async { Err::<cordis_ssr::Html, SsrError>(SsrError::Deferred("boom".into())) })),
          );
          res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(ErrorMode::Strict));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/fallback-err",
      Arc::new(|_req, res, _| {
        Box::pin(async move {
          let page = document(
            "en",
            h("head").child(h("title").text("Fallback")),
            h("body").child(try_suspense(h("p").text("loading"), async { Err::<cordis_ssr::Html, SsrError>(SsrError::Deferred("boom".into())) })),
          );
          res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(ErrorMode::Fallback));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Strict mode propagates stream error item
  let strict_resp = server.inject(Request::new("GET", "/strict-err", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(strict_resp.status, 200);
  let FinalizedBody::Stream { stream, .. } = strict_resp.body else {
    panic!("expected streaming body");
  };
  let mut s = stream.into_inner().unwrap();
  let mut saw_err = false;
  while let Some(item) = s.next().await {
    if let Err(e) = item {
      assert!(e.to_string().contains("boom"), "unexpected error: {e}");
      saw_err = true;
    }
  }
  assert!(saw_err, "strict mode must propagate SSR error in stream");

  // Fallback mode completes without error and emits fallback markup
  let fb_resp = server.inject(Request::new("GET", "/fallback-err", Headers::new(), None, BodyLimit::default())).await;
  let FinalizedBody::Stream { stream, .. } = fb_resp.body else {
    panic!("expected streaming body");
  };
  let mut s = stream.into_inner().unwrap();
  let mut body = Vec::new();
  while let Some(item) = s.next().await {
    body.extend_from_slice(&item.expect("fallback mode should not error"));
  }
  let html = String::from_utf8(body).unwrap();
  assert!(html.contains("temporarily unavailable"), "html: {html}");

  ctx.fiber().dispose().await.unwrap();
}
