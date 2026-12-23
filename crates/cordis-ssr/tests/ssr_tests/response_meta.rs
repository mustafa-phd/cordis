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
