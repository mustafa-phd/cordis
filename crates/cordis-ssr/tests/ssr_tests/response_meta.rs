use cordis_ssr::{PageInfo, RenderHead, RenderOptions, ResponseMeta, h};

#[test]
fn response_meta_status_headers_redirect_and_seal() {
  let meta = ResponseMeta::new();
  assert_eq!(meta.status(), None);
  assert!(meta.headers().is_empty());
  assert!(!meta.is_sealed());

  // Status validation: 100..=599 allowed, outside rejected
  assert!(!meta.set_status(99));
  assert!(!meta.set_status(600));
  assert_eq!(meta.status(), None);
  assert!(meta.set_status(404));
  assert_eq!(meta.status(), Some(404));

  // Header insert replaces case-insensitively, append preserves duplicates
  assert!(!meta.insert_header("", "bad"));
  assert!(!meta.append_header("", "bad"));
  assert!(meta.insert_header("Cache-Control", "no-cache"));
  assert!(meta.insert_header("cache-control", "public, max-age=60"));
  assert!(meta.append_header("set-cookie", "a=1; Path=/"));
  assert!(meta.append_header("set-cookie", "b=2; HttpOnly"));
  assert_eq!(meta.headers(), vec![("cache-control".into(), "public, max-age=60".into()), ("set-cookie".into(), "a=1; Path=/".into()), ("set-cookie".into(), "b=2; HttpOnly".into()),]);

  // Redirect validation: 300..=399 only
  assert!(!meta.redirect(200, "/nope"));
  assert!(!meta.redirect(400, "/nope"));
  assert!(meta.redirect(302, "/login"));
  assert_eq!(meta.status(), Some(302));
  assert!(meta.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "/login"));

  // Cloned handle shares state and observes seal
  let cloned = meta.clone();
  assert_eq!(cloned, meta);
  meta.seal();
  assert!(cloned.is_sealed());

  // Post-seal mutations return false and leave committed metadata unchanged
  assert!(!cloned.set_status(200));
  assert!(!cloned.insert_header("x-late", "1"));
  assert!(!cloned.append_header("set-cookie", "c=3"));
  assert!(!cloned.redirect(301, "/other"));
  assert_eq!(meta.status(), Some(302));
  assert!(!meta.headers().iter().any(|(k, _)| k == "x-late"));
}

#[test]
fn render_options_and_page_info_share_response_meta_in_sync_head_hooks() {
  let meta = ResponseMeta::new();
  let opts = RenderOptions::new().with_response_meta(meta.clone());
  let info = PageInfo::new("/missing", "Not Found").with_response_meta(opts.response.clone());

  let mut head = RenderHead::new();
  head.register_fn(|page| {
    page.response.set_status(404);
    page.response.insert_header("cache-control", "private, max-age=10");
    vec![h("meta").attr("name", "robots").attr("content", "noindex")]
  });

  let nodes = head.collect(&info);
  assert_eq!(nodes.len(), 1);
  assert_eq!(meta.status(), Some(404));
  assert_eq!(meta.headers(), vec![("cache-control".into(), "private, max-age=10".into())]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn page_info_response_meta_works_in_async_head_hooks() {
  let meta = ResponseMeta::new();
  let opts = RenderOptions::new().with_response_meta(meta.clone());
  let info = PageInfo::new("/private", "Private").with_response_meta(meta.clone());

  let mut head = RenderHead::new();
  head.register_async_fn(|page| {
    let response = page.response.clone();
    async move {
      response.redirect(302, "/signin");
      response.append_header("set-cookie", "flash=login; Path=/");
      vec![h("meta").attr("name", "auth").attr("content", "required")]
    }
  });

  let nodes = head.collect_async_with_options(&info, &opts).await.unwrap();
  assert_eq!(nodes.len(), 1);
  assert_eq!(meta.status(), Some(302));
  assert_eq!(meta.headers(), vec![("location".into(), "/signin".into()), ("set-cookie".into(), "flash=login; Path=/".into()),]);
}

#[test]
fn render_options_for_request_copies_config_and_isolates_response_meta() {
  use cordis_ssr::{ErrorMode, StreamingMode};
  use std::time::Duration;

  let mut base = RenderOptions::new().with_nonce("req-nonce").with_error_mode(ErrorMode::Strict).with_error_fallback(|e| format!("<p>{e}</p>"));
  base.streaming_mode = StreamingMode::InOrder;
  base.boundary_timeout = Some(Duration::from_secs(7));
  base.render_timeout = Some(Duration::from_secs(21));
  assert!(base.response.set_status(418));
  assert!(base.response.insert_header("x-base", "1"));
  base.response.seal();
  assert!(base.response.is_sealed());

  let req_a = base.for_request();
  let req_b = base.for_request();

  // Immutable config fields are preserved.
  assert_eq!(req_a.nonce.as_deref(), Some("req-nonce"));
  assert_eq!(req_a.error_mode, ErrorMode::Strict);
  assert_eq!(req_a.streaming_mode, StreamingMode::InOrder);
  assert_eq!(req_a.boundary_timeout, Some(Duration::from_secs(7)));
  assert_eq!(req_a.render_timeout, Some(Duration::from_secs(21)));
  assert!(req_a.error_fallback.is_some());

  // ResponseMeta is fresh, unsealed, and isolated from base and other requests.
  assert!(!req_a.response.is_sealed());
  assert_eq!(req_a.response.status(), None);
  assert!(req_a.response.headers().is_empty());

  assert!(req_a.response.set_status(201));
  assert!(req_a.response.insert_header("x-req", "a"));
  req_a.response.seal();

  assert!(!req_b.response.is_sealed());
  assert_eq!(req_b.response.status(), None);
  assert!(req_b.response.headers().is_empty());
  assert!(req_b.response.set_status(202));
  assert_eq!(req_a.response.status(), Some(201));
  assert_eq!(req_b.response.status(), Some(202));

  // Existing Clone continues to share ResponseMeta within a single request.
  let intra_request = req_b.clone();
  assert!(intra_request.response.insert_header("x-shared", "yes"));
  assert_eq!(req_b.response.headers(), vec![("x-shared".into(), "yes".into())]);
}
