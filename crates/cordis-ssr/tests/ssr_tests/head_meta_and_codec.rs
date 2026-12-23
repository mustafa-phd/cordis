use std::borrow::Cow;
use std::time::Duration;

use base64::Engine as _;

use super::render_sync;
use cordis_ssr::*;

const MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;

#[test]
fn render_head_hook_ordering_escaping_and_keyed_deduplication() {
  let mut head = RenderHead::new();
  head
    .register_fn(|info| vec![h("meta").attr("name", "x-path").attr("content", info.path.clone())])
    .register_fn(|_| vec![style("body{margin:0}</style>")])
    .register_fn(|_| vec![h("link").attr("rel", "canonical").attr("href", "/home")]);

  let info = PageInfo::new("/a?x=1&y=\"2\"", "Cordis <SSR> & More");
  let rendered = render_sync(head.document("en", &info, h("body").child(h("main").text("ok"))));
  assert!(rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
  assert!(rendered.contains("<title>Cordis &lt;SSR&gt; &amp; More</title>"));
  let pos_meta = rendered.find("<meta name=\"x-path\" content=\"/a?x=1&amp;y=&quot;2&quot;\">").expect("meta hook missing");
  let pos_style = rendered.find(r"<style>body{margin:0}<\/style></style>").expect("style hook missing");
  let pos_link = rendered.find("<link rel=\"canonical\" href=\"/home\">").expect("link hook missing");
  assert!(pos_meta < pos_style && pos_style < pos_link);

  // Keyed deduplication across hooks, shell, and FragmentResponse
  let mut dedupe_head = RenderHead::new();
  dedupe_head
    .register_fn(|_| {
      vec![
        h("title").text("Hook 1 Title"),
        h("meta").attr("name", "description").attr("content", "first"),
        h("meta").attr("property", "og:title").attr("content", "OG 1"),
        h("link").attr("rel", "canonical").attr("href", "/v1"),
        h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
      ]
    })
    .register_fn(|_| {
      vec![
        h("title").text("Hook 2 Title"),
        h("meta").attr("charset", "utf-8"),
        h("meta").attr("name", "DESCRIPTION").attr("content", "second"),
        h("meta").attr("property", "OG:TITLE").attr("content", "OG 2"),
        h("link").attr("rel", "canonical").attr("href", "/v2"),
        h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
        h("link").attr("rel", "stylesheet").attr("href", "/theme.css"),
      ]
    });
  let frag = FragmentResponse {
    slot_id: 1,
    head: vec![
      HeadElement::Meta { name: "description".to_owned(), content: "from-wasm".to_owned() },
      HeadElement::Link { rel: "stylesheet".to_owned(), href: "/base.css".to_owned() },
      HeadElement::Link { rel: "stylesheet".to_owned(), href: "/wasm.css".to_owned() },
      HeadElement::Link { rel: "stylesheet".to_owned(), href: "/wasm.css".to_owned() },
    ],
    body: FragmentBody::Text("hello".to_owned()),
  };
  let doc = render_sync(dedupe_head.document("en", &PageInfo::new("/home", "Default Title"), h("body").child(frag.into_html().expect("frag html"))));
  assert_eq!(doc.matches("<title>").count(), 1);
  assert!(doc.contains("<title>Hook 2 Title</title>"));
  assert_eq!(doc.matches("charset=\"utf-8\"").count(), 1);
  assert_eq!(doc.matches("description").count() + doc.matches("DESCRIPTION").count(), 1);
  assert!(doc.contains("<meta name=\"description\" content=\"from-wasm\">"));
  assert_eq!(doc.matches("OG:TITLE").count(), 1);
  assert!(doc.contains("<meta property=\"OG:TITLE\" content=\"OG 2\">"));
  assert_eq!(doc.matches("rel=\"canonical\"").count(), 1);
  assert!(doc.contains("<link rel=\"canonical\" href=\"/v2\">"));
  assert_eq!(doc.matches("/base.css").count(), 1);
  assert_eq!(doc.matches("/theme.css").count(), 1);
  assert_eq!(doc.matches("/wasm.css").count(), 1);
}

#[test]
fn dedupe_head_elements_head_collector_and_link_sanitization() {
  let deduped = dedupe_head_elements([
    HeadElement::Meta { name: "viewport".to_owned(), content: "v1".to_owned() },
    HeadElement::Link { rel: "STYLESHEET".to_owned(), href: "/a.css".to_owned() },
    HeadElement::Link { rel: "modulepreload".to_owned(), href: "/entry.js".to_owned() },
    HeadElement::Link { rel: "preload".to_owned(), href: "/font.woff2".to_owned() },
    HeadElement::Link { rel: "canonical".to_owned(), href: "https://example.com/1".to_owned() },
    HeadElement::Style("body{margin:0}".to_owned()),
    HeadElement::Link { rel: "icon".to_owned(), href: "/icon-1.png".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() },
    HeadElement::Meta { name: "VIEWPORT".to_owned(), content: "v2".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "  /a.css".to_owned() },
    HeadElement::Link { rel: "MODULEPRELOAD".to_owned(), href: "/entry.js".to_owned() },
    HeadElement::Link { rel: "PRELOAD".to_owned(), href: "/font.woff2".to_owned() },
    HeadElement::Link { rel: "CANONICAL".to_owned(), href: "https://example.com/2".to_owned() },
    HeadElement::Style("body{margin:0}".to_owned()),
    HeadElement::Link { rel: "icon".to_owned(), href: "/icon-2.png".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "data:text/css,evil".to_owned() },
  ]);
  assert_eq!(
    deduped,
    vec![
      HeadElement::Meta { name: "VIEWPORT".to_owned(), content: "v2".to_owned() },
      HeadElement::Link { rel: "STYLESHEET".to_owned(), href: "/a.css".to_owned() },
      HeadElement::Link { rel: "modulepreload".to_owned(), href: "/entry.js".to_owned() },
      HeadElement::Link { rel: "preload".to_owned(), href: "/font.woff2".to_owned() },
      HeadElement::Link { rel: "CANONICAL".to_owned(), href: "https://example.com/2".to_owned() },
      HeadElement::Style("body{margin:0}".to_owned()),
      HeadElement::Link { rel: "icon".to_owned(), href: "/icon-1.png".to_owned() },
      HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() },
      HeadElement::Style("body{margin:0}".to_owned()),
      HeadElement::Link { rel: "icon".to_owned(), href: "/icon-2.png".to_owned() },
    ]
  );

  // HeadCollector via <head> + Html::Head across all keyed and unkeyed variants
  let doc = document(
    "en",
    h("head").children([
      h("TITLE").text("Title 1"),
      h("META").attr("CHARSET", "latin1"),
      h("meta").attr("name", "description").attr("content", "desc-1"),
      h("meta").attr("property", "og:type").attr("content", "website"),
      h("link").attr("rel", "canonical").attr("href", "/v1"),
      h("link").attr("rel", "stylesheet").attr("href", "/main.css"),
      h("link").attr("rel", "modulepreload").attr("href", "/app.js"),
      h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
      h("link").attr("rel", "preload").attr("href", "/f.woff2"),
      style("a{color:red}"),
      h("script").attr("src", "/s1.js"),
      raw("<!-- raw-1 -->"),
    ]),
    h("body").child(Html::Head(vec![
      h("title").text("Title 2"),
      h("meta").attr("charset", "utf-8"),
      h("meta").attr("NAME", "DESCRIPTION").attr("content", "desc-2"),
      h("meta").attr("PROPERTY", "OG:TYPE").attr("content", "article"),
      h("LINK").attr("REL", "CANONICAL").attr("href", "/v2"),
      h("link").attr("rel", "STYLESHEET").attr("href", "/main.css"),
      h("link").attr("rel", "MODULEPRELOAD").attr("href", "/app.js"),
      h("link").attr("rel", "PRELOAD").attr("AS", "FONT").attr("href", "/f.woff2"),
      h("link").attr("rel", "preload").attr("as", "script").attr("href", "/f.woff2"),
      style("b{color:blue}"),
      h("script").attr("src", "/s2.js"),
      raw("<!-- raw-2 -->"),
    ])),
  );
  assert_eq!(
    render_sync(doc),
    concat!(
      "<!doctype html><html lang=\"en\"><head>", "<title>Title 2</title><meta charset=\"utf-8\"><meta NAME=\"DESCRIPTION\" content=\"desc-2\">",
      "<meta PROPERTY=\"OG:TYPE\" content=\"article\"><LINK REL=\"CANONICAL\" href=\"/v2\"><link rel=\"stylesheet\" href=\"/main.css\"><link rel=\"modulepreload\" href=\"/app.js\">",
      "<link rel=\"preload\" as=\"font\" href=\"/f.woff2\"><link rel=\"preload\" href=\"/f.woff2\"><style>a{color:red}</style><script src=\"/s1.js\"></script><!-- raw-1 -->",
      "<link rel=\"preload\" as=\"script\" href=\"/f.woff2\"><style>b{color:blue}</style><script src=\"/s2.js\"></script><!-- raw-2 --></head><body></body></html>",
    )
  );

  // HeadElement::Link URL sanitization + deduplication
  let links = [
    (HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() }, r#"<link rel="stylesheet" href="about:blank">"#),
    (HeadElement::Link { rel: "canonical".to_owned(), href: "vbscript:msgbox(1)".to_owned() }, r#"<link rel="canonical" href="about:blank">"#),
    (HeadElement::Link { rel: "stylesheet".to_owned(), href: "data:text/css,body{background:red}".to_owned() }, r#"<link rel="stylesheet" href="about:blank">"#),
    (HeadElement::Link { rel: "stylesheet".to_owned(), href: "https://cdn.example.com/app.css".to_owned() }, r#"<link rel="stylesheet" href="https://cdn.example.com/app.css">"#),
    (HeadElement::Link { rel: "stylesheet".to_owned(), href: "/static/theme.css".to_owned() }, r#"<link rel="stylesheet" href="/static/theme.css">"#),
  ];
  for (el, expected) in &links {
    assert_eq!(render_sync(el.clone().into_html()), *expected);
  }
  let head_rendered = render_sync(h("head").children([
    links[0].0.clone().into_html(),
    links[2].0.clone().into_html(),
    links[3].0.clone().into_html(),
    links[4].0.clone().into_html(),
    links[4].0.clone().into_html(),
    links[1].0.clone().into_html(),
  ]));
  assert_eq!(
    head_rendered,
    r#"<head><link rel="stylesheet" href="about:blank"><link rel="stylesheet" href="https://cdn.example.com/app.css"><link rel="stylesheet" href="/static/theme.css"><link rel="canonical" href="about:blank"></head>"#
  );
}

#[test]
fn splice_head_handles_present_raw_case_insensitive_missing_and_large_bodies() {
  let frag = FragmentResponse {
    slot_id: 9,
    head: vec![HeadElement::Meta { name: "robots".to_owned(), content: "noindex".to_owned() }, HeadElement::Link { rel: "stylesheet".to_owned(), href: "/plugin.css".to_owned() }],
    body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("plugin")]),
  };
  let frag_doc = render_sync(document("en", h("head").child(h("title").text("App")), h("body").child(frag.into_html().expect("frag html"))));
  let pos_meta = frag_doc.find("<meta name=\"robots\" content=\"noindex\">").expect("meta injected");
  let pos_link = frag_doc.find("<link rel=\"stylesheet\" href=\"/plugin.css\">").expect("link injected");
  let pos_close_head = frag_doc.find("</head>").expect("</head> present");
  let pos_body = frag_doc.find("<p>plugin</p>").expect("body present");
  assert!(pos_meta < pos_close_head && pos_link < pos_close_head && pos_close_head < pos_body);

  for (tree, expected) in [
    (
      document("en", h("head").child(h("title").text("Base")), h("body").child(fragment([Html::Head(vec![h("meta").attr("name", "description").attr("content", "A&B")]), h("p").text("body")]))),
      r#"<!doctype html><html lang="en"><head><title>Base</title><meta name="description" content="A&amp;B"></head><body><p>body</p></body></html>"#,
    ),
    (
      fragment([raw("<html><head><title>Raw</title></head><body>"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/a.css")]), raw("</body></html>")]),
      r#"<html><head><title>Raw</title><link rel="stylesheet" href="/a.css"></head><body></body></html>"#,
    ),
    (fragment([h("main").text("content"), Html::Head(vec![h("title").text("Prepended")])]), "<title>Prepended</title><main>content</main>"),
    (fragment([Html::Head(vec![]), h("p").text("plain")]), "<p>plain</p>"),
    (
      fragment([
        raw("<!doctype html><html><HEAD><title>Upper</title></HEAD><body><header>H</header>"),
        Html::Head(vec![h("meta").attr("name", "theme-color").attr("content", "#fff")]),
        raw("</body></html>"),
      ]),
      "<!doctype html><html><HEAD><title>Upper</title><meta name=\"theme-color\" content=\"#fff\"></HEAD><body><header>H</header></body></html>",
    ),
    (
      fragment([raw("<html><header>not-head</header><head></HeAd ><body>ok</body></html>"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/m.css")])]),
      "<html><header>not-head</header><head><link rel=\"stylesheet\" href=\"/m.css\"></HeAd ><body>ok</body></html>",
    ),
    (
      document("en", h("HEAD").child(h("title").text("ElemUpper")), h("body").child(Html::Head(vec![h("meta").attr("name", "x").attr("content", "1")]))),
      "<!doctype html><html lang=\"en\"><HEAD><title>ElemUpper</title><meta name=\"x\" content=\"1\"></HEAD><body></body></html>",
    ),
  ] {
    assert_eq!(render_sync(tree), expected);
  }

  let large_text = "x".repeat(256 * 1024);
  let rendered_large = render_sync(document(
    "en",
    h("head").child(h("title").text("Large")),
    h("body").child(h("div").text(large_text.clone())).child(Html::Head(vec![h("meta").attr("name", "size").attr("content", "256k")])),
  ));
  let expected_prefix = "<!doctype html><html lang=\"en\"><head><title>Large</title><meta name=\"size\" content=\"256k\"></head><body><div>";
  assert!(rendered_large.starts_with(expected_prefix));
  assert!(rendered_large.ends_with("</div></body></html>"));
  assert_eq!(rendered_large.len(), expected_prefix.len() + large_text.len() + "</div></body></html>".len());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_head_async_order_concurrency_and_timeout_isolation() {
  use futures_util::future::BoxFuture;

  struct CustomAsyncHook {
    tag_value: &'static str,
  }
  impl AsyncRenderHeadHook for CustomAsyncHook {
    fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>> {
      let tag_value = self.tag_value;
      Box::pin(async move {
        tokio::task::yield_now().await;
        vec![
          h("meta").attr("name", "description").attr("content", format!("{tag_value}:{}", info.path)),
          h("meta").attr("name", "x-step-2").attr("content", "async-trait"),
          h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
          h("link").attr("rel", "canonical").attr("href", "/async-canonical"),
        ]
      })
    }
  }

  // 1. Mixed sync + async registration order & O(1) deduplication
  let mut head = RenderHead::new();
  head
    .register_fn(|_| {
      vec![
        h("meta").attr("name", "description").attr("content", "sync-initial"),
        h("meta").attr("name", "x-step-1").attr("content", "sync-first"),
        h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
        h("link").attr("rel", "canonical").attr("href", "/sync-canonical"),
      ]
    })
    .register_async(CustomAsyncHook { tag_value: "async-hook" })
    .register_fn(|_| vec![h("meta").attr("name", "x-step-3").attr("content", "sync-middle"), h("link").attr("rel", "modulepreload").attr("href", "/entry.js")])
    .register_async_fn(|info| {
      let title = info.title.clone();
      async move {
        tokio::task::yield_now().await;
        vec![h("title").text(format!("Async {title}")), h("meta").attr("name", "x-step-4").attr("content", "async-fn"), h("link").attr("rel", "modulepreload").attr("href", "/entry.js")]
      }
    });

  let info = PageInfo::new("/orders", "Orders");
  let sync_rendered = render_sync(fragment(head.collect(&info)));
  assert!(sync_rendered.contains("<meta name=\"description\" content=\"sync-initial\">"));
  assert!(sync_rendered.contains("x-step-1") && sync_rendered.contains("x-step-3"));
  assert!(!sync_rendered.contains("x-step-2") && !sync_rendered.contains("x-step-4"));

  let async_rendered = render_sync(fragment(head.collect_async(&info).await));
  assert!(async_rendered.contains("<meta name=\"description\" content=\"async-hook:/orders\">"));
  assert!(!async_rendered.contains("sync-initial"));
  assert!(async_rendered.contains("<link rel=\"canonical\" href=\"/async-canonical\">"));
  assert!(!async_rendered.contains("/sync-canonical"));
  assert_eq!(async_rendered.matches("/app.css").count(), 1);
  assert_eq!(async_rendered.matches("/entry.js").count(), 1);
  let positions: Vec<usize> = ["x-step-1", "x-step-2", "x-step-3", "x-step-4"].iter().map(|k| async_rendered.find(k).expect(k)).collect();
  assert!(positions.windows(2).all(|w| w[0] < w[1]));

  let doc_rendered = render_to_string(head.document_async("en", &info, h("body").child(h("main").text("body"))).await).await;
  assert!(doc_rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
  assert_eq!(doc_rendered.matches("<title>").count(), 1);
  assert!(doc_rendered.contains("<title>Async Orders</title>"));
  assert!(doc_rendered.contains("<meta name=\"description\" content=\"async-hook:/orders\">"));
  assert!(doc_rendered.contains("<main>body</main>"));

  // 2. Concurrent execution with Gate barrier preserving registration order
  let hook3_started = super::Gate::new();
  let hook2_done = super::Gate::new();
  let (h1_wait, h2_wait, h2_done, h3_start) = (hook2_done.clone(), hook3_started.clone(), hook2_done.clone(), hook3_started.clone());
  let mut conc_head = RenderHead::new();
  conc_head
    .register_fn(|_| vec![h("meta").attr("name", "x-order-0").attr("content", "sync"), h("meta").attr("name", "description").attr("content", "from-sync")])
    .register_async_fn(move |_| {
      let wait = h1_wait.wait();
      async move {
        wait.await;
        vec![h("meta").attr("name", "x-order-1").attr("content", "slow-async-1"), h("meta").attr("name", "description").attr("content", "from-async-1")]
      }
    })
    .register_async_fn(move |_| {
      let wait = h2_wait.wait();
      let done = h2_done.clone();
      async move {
        wait.await;
        done.open();
        vec![h("meta").attr("name", "x-order-2").attr("content", "fast-async-2"), h("meta").attr("name", "description").attr("content", "from-async-2")]
      }
    })
    .register_async_fn(move |_| {
      let started = h3_start.clone();
      async move {
        started.open();
        vec![h("meta").attr("name", "x-order-3").attr("content", "slow-async-3")]
      }
    });
  let conc_opts = RenderOptions { boundary_timeout: Some(Duration::from_secs(2)), render_timeout: Some(Duration::from_secs(2)), ..RenderOptions::default() };
  let conc_html = render_sync(fragment(conc_head.collect_async_with_options(&PageInfo::new("/concurrent", "Concurrent"), &conc_opts).await.expect("concurrent ok")));
  assert!(conc_html.contains("<meta name=\"description\" content=\"from-async-2\">"));
  assert!(!conc_html.contains("from-async-1") && !conc_html.contains("from-sync"));
  let ord: Vec<usize> = ["x-order-0", "x-order-1", "x-order-2", "x-order-3"].iter().map(|k| conc_html.find(k).expect(k)).collect();
  assert!(ord.windows(2).all(|w| w[0] < w[1]));

  // 3. Timeout isolation in Fallback vs error propagation in Strict
  let mut to_head = RenderHead::new();
  to_head
    .register_fn(|_| vec![h("meta").attr("name", "x-sync").attr("content", "ok")])
    .register_async_fn(|_| async { std::future::pending::<Vec<Html>>().await })
    .register_async_fn(|_| async { vec![h("meta").attr("name", "x-healthy").attr("content", "ok")] });
  let to_info = PageInfo::new("/timeout", "Timeout");

  let fb_opts = RenderOptions { error_mode: ErrorMode::Fallback, boundary_timeout: Some(Duration::from_millis(25)), render_timeout: Some(Duration::from_secs(5)), ..RenderOptions::default() };
  let fb_rendered = render_to_string(to_head.document_async_with_options("en", &to_info, h("body").child(h("p").text("ok")), &fb_opts).await.expect("fallback ok")).await;
  assert!(fb_rendered.contains("<meta name=\"x-sync\" content=\"ok\">"));
  assert!(fb_rendered.contains("<meta name=\"x-healthy\" content=\"ok\">"));
  assert!(fb_rendered.contains("<p>ok</p>"));

  let strict_opts = RenderOptions { error_mode: ErrorMode::Strict, boundary_timeout: Some(Duration::from_secs(5)), render_timeout: Some(Duration::from_millis(25)), ..RenderOptions::default() };
  assert!(matches!(to_head.collect_async_with_options(&to_info, &strict_opts).await.err(), Some(SsrError::Timeout(_))));
  assert!(matches!(to_head.document_async_with_options("en", &to_info, h("body"), &strict_opts).await.err(), Some(SsrError::Timeout(_))));
}

#[test]
fn render_head_async_with_options_works_outside_tokio_runtime() {
  use std::future::Future;
  use std::pin::pin;
  use std::task::{Context, Poll, Waker};

  let mut head = RenderHead::new();
  head.register_async_fn(|_| async { vec![h("meta").attr("name", "x-no-rt").attr("content", "ok")] });
  let opts = RenderOptions { boundary_timeout: Some(Duration::from_millis(20)), render_timeout: Some(Duration::from_millis(50)), ..RenderOptions::default() };
  let info = PageInfo::new("/no-rt", "NoRt");
  let mut fut = pin!(head.collect_async_with_options(&info, &opts));
  let mut cx = Context::from_waker(Waker::noop());
  let nodes = match fut.as_mut().poll(&mut cx) {
    Poll::Ready(Ok(v)) => v,
    other => panic!("expected Ready(Ok(_)) outside Tokio, got {:?}", other.is_ready()),
  };
  assert!(render_sync(fragment(nodes)).contains("<meta name=\"x-no-rt\" content=\"ok\">"));
}

#[test]
fn response_meta_lifecycle_hook_sharing_and_for_request_isolation() {
  let meta = ResponseMeta::new();
  assert_eq!(meta.status(), None);
  assert!(meta.headers().is_empty());
  assert!(!meta.is_sealed());

  assert!(!meta.set_status(99) && !meta.set_status(600) && meta.status().is_none());
  assert!(meta.set_status(404) && meta.status() == Some(404));

  assert!(!meta.insert_header("", "bad") && !meta.append_header("", "bad"));
  assert!(meta.insert_header("Cache-Control", "no-cache"));
  assert!(meta.insert_header("cache-control", "public, max-age=60"));
  assert!(meta.append_header("set-cookie", "a=1; Path=/"));
  assert!(meta.append_header("set-cookie", "b=2; HttpOnly"));
  assert_eq!(meta.headers(), vec![("cache-control".into(), "public, max-age=60".into()), ("set-cookie".into(), "a=1; Path=/".into()), ("set-cookie".into(), "b=2; HttpOnly".into())]);

  assert!(!meta.redirect(200, "/nope") && !meta.redirect(400, "/nope"));
  assert!(meta.redirect(302, "/login") && meta.status() == Some(302));
  assert!(meta.headers().iter().any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "/login"));

  let cloned = meta.clone();
  assert_eq!(cloned, meta);
  meta.seal();
  assert!(cloned.is_sealed());
  assert!(!cloned.set_status(200) && !cloned.insert_header("x-late", "1") && !cloned.append_header("set-cookie", "c=3") && !cloned.redirect(301, "/other"));
  assert_eq!(meta.status(), Some(302));
  assert!(!meta.headers().iter().any(|(k, _)| k == "x-late"));

  // Sync head hook sharing ResponseMeta
  let sync_meta = ResponseMeta::new();
  let sync_opts = RenderOptions::new().with_response_meta(sync_meta.clone());
  let sync_info = PageInfo::new("/missing", "Not Found").with_response_meta(sync_opts.response.clone());
  let mut head = RenderHead::new();
  head.register_fn(|page| {
    page.response.set_status(404);
    page.response.insert_header("cache-control", "private, max-age=10");
    vec![h("meta").attr("name", "robots").attr("content", "noindex")]
  });
  assert_eq!(head.collect(&sync_info).len(), 1);
  assert_eq!(sync_meta.status(), Some(404));
  assert_eq!(sync_meta.headers(), vec![("cache-control".into(), "private, max-age=10".into())]);

  // RenderOptions::for_request config preservation, per-request CSP nonce rotation & ResponseMeta isolation
  let mut base = RenderOptions::new().with_nonce("req-nonce").with_error_mode(ErrorMode::Strict).with_error_fallback(|e| format!("<p>{e}</p>"));
  base.streaming_mode = StreamingMode::InOrder;
  base.boundary_timeout = Some(Duration::from_secs(7));
  base.render_timeout = Some(Duration::from_secs(21));
  assert_eq!(base.nonce.as_deref(), Some("req-nonce"));
  assert_eq!(base.nonce_policy, NoncePolicy::PerRequest);
  assert!(base.response.set_status(418) && base.response.insert_header("x-base", "1"));
  base.response.seal();

  let req_a = base.for_request();
  let req_b = base.for_request();
  #[cfg(not(target_arch = "wasm32"))]
  {
    let na = req_a.nonce.as_deref().expect("fresh nonce for req_a");
    let nb = req_b.nonce.as_deref().expect("fresh nonce for req_b");
    assert_ne!(na, "req-nonce");
    assert_ne!(nb, "req-nonce");
    assert_ne!(na, nb);
    assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(na).unwrap().len(), 16);
    assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(nb).unwrap().len(), 16);
  }
  let explicit_single = base.for_request().with_nonce("single-render-nonce");
  assert_eq!(explicit_single.nonce.as_deref(), Some("single-render-nonce"));
  let disabled = base.clone().with_nonce_policy(NoncePolicy::Disabled).for_request();
  assert_eq!(disabled.nonce, None);
  assert_eq!(req_a.error_mode, ErrorMode::Strict);
  assert_eq!(req_a.streaming_mode, StreamingMode::InOrder);
  assert_eq!(req_a.boundary_timeout, Some(Duration::from_secs(7)));
  assert_eq!(req_a.render_timeout, Some(Duration::from_secs(21)));
  assert!(req_a.error_fallback.is_some());
  assert!(!req_a.response.is_sealed() && req_a.response.status().is_none() && req_a.response.headers().is_empty());

  assert!(req_a.response.set_status(201) && req_a.response.insert_header("x-req", "a"));
  req_a.response.seal();
  assert!(!req_b.response.is_sealed() && req_b.response.status().is_none() && req_b.response.headers().is_empty());
  assert!(req_b.response.set_status(202));
  assert_eq!(req_a.response.status(), Some(201));
  assert_eq!(req_b.response.status(), Some(202));

  let intra_request = req_b.clone();
  assert!(intra_request.response.insert_header("x-shared", "yes"));
  assert_eq!(req_b.response.headers(), vec![("x-shared".into(), "yes".into())]);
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
  assert_eq!(head.collect_async_with_options(&info, &opts).await.unwrap().len(), 1);
  assert_eq!(meta.status(), Some(302));
  assert_eq!(meta.headers(), vec![("location".into(), "/signin".into()), ("set-cookie".into(), "flash=login; Path=/".into())]);
}

#[test]
fn postcard_fragment_envelope_round_trip_and_4mib_bounds() {
  let req = FragmentRequest { slot_id: 42, plugin: "dashboard-plugin".to_owned(), fragment: "stats-card".to_owned(), path: "/dashboard".to_owned(), props: vec![1, 2, 3, 4] };
  let req_bytes = postcard::to_allocvec(&req).expect("encode request");
  assert!(!req_bytes.is_empty());
  assert_eq!(decode_postcard::<FragmentRequest>(&req_bytes, MAX_FRAGMENT_BYTES).expect("decode request"), req);

  let res = FragmentResponse {
    slot_id: 42,
    head: vec![HeadElement::Meta { name: "description".to_owned(), content: "A & B".to_owned() }, HeadElement::Style("p{}</style>".to_owned())],
    body: FragmentBody::Text("<script>alert(1)</script>".to_owned()),
  };
  let res_bytes = postcard::to_allocvec(&res).expect("encode response");
  let decoded_res: FragmentResponse = decode_postcard(&res_bytes, MAX_FRAGMENT_BYTES).expect("decode response");
  assert_eq!(decoded_res, res);
  assert_eq!(render_sync(decoded_res.into_html().expect("text body into_html")), r#"<meta name="description" content="A &amp; B"><style>p{}<\/style></style>&lt;script&gt;alert(1)&lt;/script&gt;"#);

  let err_res = FragmentResponse { slot_id: 7, head: Vec::new(), body: FragmentBody::Error("plugin trap".to_owned()) };
  assert_eq!(err_res.into_html().err(), Some(SsrError::Deferred("plugin trap".to_owned())));

  let nodes_res =
    FragmentResponse { slot_id: 8, head: Vec::new(), body: FragmentBody::Nodes(vec![HtmlNode::element("article").attr("data-id", "42").child(HtmlNode::element("p").child("a & b <c>"))]) };
  let nodes_bytes = postcard::to_allocvec(&nodes_res).expect("encode nodes response");
  let decoded_nodes: FragmentResponse = decode_postcard(&nodes_bytes, MAX_FRAGMENT_BYTES).expect("decode nodes response");
  assert_eq!(decoded_nodes, nodes_res);
  assert_eq!(render_sync(decoded_nodes.into_html().expect("nodes into_html")), r#"<article data-id="42"><p>a &amp; b &lt;c&gt;</p></article>"#);

  // FragmentRequest exact 4 MiB boundary, +1 overflow, and trailing bytes
  let base_req = FragmentRequest { slot_id: 1, plugin: "p".to_owned(), fragment: "f".to_owned(), path: "/".to_owned(), props: Vec::new() };
  let target_props_len = MAX_FRAGMENT_BYTES - postcard::to_allocvec(&base_req).expect("base req").len() - 3;
  let exact_req_bytes = postcard::to_allocvec(&FragmentRequest { props: vec![0x11u8; target_props_len], ..base_req.clone() }).expect("exact req");
  assert_eq!(exact_req_bytes.len(), MAX_FRAGMENT_BYTES);
  assert_eq!(decode_postcard::<FragmentRequest>(&exact_req_bytes, MAX_FRAGMENT_BYTES).expect("exact req ok").props.len(), target_props_len);

  let over_req_bytes = postcard::to_allocvec(&FragmentRequest { props: vec![0x11u8; target_props_len + 1], ..base_req.clone() }).expect("over req");
  assert_eq!(over_req_bytes.len(), MAX_FRAGMENT_BYTES + 1);
  assert!(matches!(decode_postcard::<FragmentRequest>(&over_req_bytes, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(_))));

  let mut trailing_req = postcard::to_allocvec(&base_req).expect("base req");
  trailing_req.push(0x00);
  assert!(matches!(decode_postcard::<FragmentRequest>(&trailing_req, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(ref msg)) if msg.contains("trailing")));

  // FragmentResponse exact 4 MiB boundary, +1 overflow, and trailing bytes
  let base_res = FragmentResponse { slot_id: 2, head: Vec::new(), body: FragmentBody::Text(String::new()) };
  let target_text_len = MAX_FRAGMENT_BYTES - postcard::to_allocvec(&base_res).expect("base res").len() - 3;
  let exact_res = FragmentResponse { body: FragmentBody::Text("x".repeat(target_text_len)), ..base_res.clone() };
  let exact_res_bytes = postcard::to_allocvec(&exact_res).expect("exact res");
  assert_eq!(exact_res_bytes.len(), MAX_FRAGMENT_BYTES);
  assert_eq!(decode_postcard::<FragmentResponse>(&exact_res_bytes, MAX_FRAGMENT_BYTES).expect("exact res ok"), exact_res);

  let over_res_bytes = postcard::to_allocvec(&FragmentResponse { body: FragmentBody::Text("x".repeat(target_text_len + 1)), ..base_res.clone() }).expect("over res");
  assert_eq!(over_res_bytes.len(), MAX_FRAGMENT_BYTES + 1);
  assert!(matches!(decode_postcard::<FragmentResponse>(&over_res_bytes, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(_))));

  let mut trailing_res = postcard::to_allocvec(&base_res).expect("base res");
  trailing_res.push(0x42);
  assert!(matches!(decode_postcard::<FragmentResponse>(&trailing_res, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(ref msg)) if msg.contains("trailing")));
}

#[test]
fn island_hydration_markers_and_encoded_props_escaping() {
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct CounterProps {
    initial: i32,
    label: String,
    flags: Vec<u8>,
  }

  let props = CounterProps { initial: 7, label: "Clicks & <count>".to_owned(), flags: vec![0, 1, 255] };
  let encoded = encode_island_props(&props).expect("encode island props");
  assert_eq!(decode_island_props::<CounterProps>(&encoded).expect("decode island props"), props);
  assert!(matches!(decode_island_props::<CounterProps>("not-valid-b64!"), Err(SsrError::Codec(_))));

  let props_bytes = postcard::to_allocvec(&props).expect("postcard props");
  let rendered = render_sync(Html::Island(Cow::Borrowed("counter\"<1>"), props_bytes.clone(), None, Box::new(h("button").text("7"))));
  let (island_html, runtime_script) = rendered.split_once("<script>").expect("island hydration runtime script");
  assert_eq!(island_html, format!("<cordis-island data-cordis-island=\"counter&quot;&lt;1&gt;\" data-cordis-props=\"{encoded}\"><button>7</button></cordis-island>"));
  assert!(runtime_script.contains("customElements.define('cordis-island'") && runtime_script.ends_with("</script>"));
  assert!(!rendered.contains("\"initial\""));

  for (name, directive, child, expected) in [
    (
      "Counter",
      Some(ClientDirective::Load),
      h("span").text("7"),
      format!("<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"{encoded}\"><span>7</span></cordis-island>"),
    ),
    (
      "Sidebar",
      Some(ClientDirective::Media(Cow::Borrowed("(max-width: 50em) & \"print\""))),
      Html::Empty,
      format!(
        "<cordis-island data-cordis-island=\"Sidebar\" data-cordis-client=\"media\" data-cordis-media=\"(max-width: 50em) &amp; &quot;print&quot;\" data-cordis-props=\"{encoded}\"></cordis-island>"
      ),
    ),
    (
      "Chart",
      Some(ClientDirective::Only(Some(Cow::Borrowed("wasm<1>")))),
      Html::Empty,
      format!("<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&lt;1&gt;\" data-cordis-props=\"{encoded}\"></cordis-island>"),
    ),
    ("Chart", Some(ClientDirective::Only(None)), Html::Empty, format!("<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-props=\"{encoded}\"></cordis-island>")),
  ] {
    let out = render_sync(Html::Island(Cow::Borrowed(name), props_bytes.clone(), directive, Box::new(child)));
    let (markup, script) = out.split_once("<script>").expect("island hydration runtime script");
    assert_eq!(markup, expected);
    assert!(script.contains("customElements.define('cordis-island'") && script.ends_with("</script>"));
  }

  for (name, raw_props, directive, expected) in [
    (
      "Widget", "\" onclick=\"alert(1)\" data-x='a&b'><script>alert(1)</script>", None,
      "<cordis-island data-cordis-island=\"Widget\" data-cordis-props=\"&quot; onclick=&quot;alert(1)&quot; data-x=&#39;a&amp;b&#39;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\">",
    ),
    (
      "Panel",
      "x'&\"<script>evil()</script>",
      Some(ClientDirective::Visible),
      "<cordis-island data-cordis-island=\"Panel\" data-cordis-client=\"visible\" data-cordis-props=\"x&#39;&amp;&quot;&lt;script&gt;evil()&lt;/script&gt;\">",
    ),
    ("Counter", "AQID+/==", Some(ClientDirective::Load), "<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"AQID+/==\">"),
    (
      "Nav<\"&'>",
      "props<\"&'>",
      Some(ClientDirective::Media("(min-width: 1px) & 'a'<\"b\">".into())),
      "<cordis-island data-cordis-island=\"Nav&lt;&quot;&amp;&#39;&gt;\" data-cordis-client=\"media\" data-cordis-media=\"(min-width: 1px) &amp; &#39;a&#39;&lt;&quot;b&quot;&gt;\" data-cordis-props=\"props&lt;&quot;&amp;&#39;&gt;\">",
    ),
    (
      "Chart",
      "AQID",
      Some(ClientDirective::Only(Some("wasm'&\"<>".into()))),
      "<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&#39;&amp;&quot;&lt;&gt;\" data-cordis-props=\"AQID\">",
    ),
  ] {
    let mut out = String::new();
    write_island_open_with_encoded_props(name, raw_props, directive.as_ref(), &mut out);
    assert_eq!(out, expected);
  }
}

#[test]
fn island_props_codec_bounds_malformed_base64_and_trailing_bytes() {
  // Empty base64 preserves existing behavior
  assert_eq!(decode_island_props::<()>("").expect("empty unit props"), ());
  assert!(matches!(decode_island_props::<u32>(""), Err(SsrError::Codec(_))));

  // Exact boundary, +1 (`=` padded), +2 (unpadded), and > max_encoded_len
  let max_encoded_len = DEFAULT_MAX_ISLAND_PROPS_BYTES.div_ceil(3) * 4;
  let exact_payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 3];
  assert_eq!(postcard::to_allocvec(&exact_payload).expect("exact").len(), DEFAULT_MAX_ISLAND_PROPS_BYTES);
  let exact_b64 = encode_island_props(&exact_payload).expect("exact b64");
  assert_eq!(exact_b64.len(), max_encoded_len);
  assert!(exact_b64.ends_with("=="));
  assert_eq!(decode_island_props::<Vec<u8>>(&exact_b64).expect("exact ok").len(), exact_payload.len());

  for (delta, expect_single_eq) in [(1usize, true), (2usize, false)] {
    let payload = vec![0x5Au8; DEFAULT_MAX_ISLAND_PROPS_BYTES - 3 + delta];
    assert_eq!(postcard::to_allocvec(&payload).expect("over").len(), DEFAULT_MAX_ISLAND_PROPS_BYTES + delta);
    let b64 = encode_island_props(&payload).expect("over b64");
    assert_eq!(b64.len(), max_encoded_len);
    assert_eq!(b64.ends_with('=') && !b64.ends_with("=="), expect_single_eq);
    assert!(matches!(decode_island_props::<Vec<u8>>(&b64), Err(SsrError::Codec(_))));
  }

  let oversized_b64 = "A".repeat(max_encoded_len + 4);
  assert!(matches!(decode_island_props::<Vec<u8>>(&oversized_b64), Err(SsrError::Codec(ref msg)) if msg.contains("invalid base64 length")));

  // Malformed base64 padding, length, and characters
  for (cases, substr) in [
    (&["AA==AAAA", "AAA=AAAA", "AAAAAA==AAAA", "AAAAAAA=AAAA"][..], "padding"),
    (&["AA=A", "AA=!", "AAAAAB=C", "Zg=A"][..], "padding"),
    (&["=AAA", "A=AA", "====", "===A", "==AA", "AAAA==AA", "AAAA===A"][..], "base64"),
    (&["A", "AA", "AAA", "AA=", "AAAAA", "AAAAAA", "AAAAAAA"][..], "length"),
    (&["AA-A", "AA_A", "AA A", "AA\nA", "AA\tA", "AA!A", "AA.A", "éé", "AAAA$AAA"][..], "invalid base64"),
  ] {
    for &input in cases {
      let err = decode_island_props::<Vec<u8>>(input).expect_err("malformed base64 must fail");
      assert!(matches!(err, SsrError::Codec(ref msg) if msg.contains(substr)), "expected {substr:?} for {input:?}, got {err:?}");
    }
  }

  // Trailing postcard bytes
  let mut raw = postcard::to_allocvec(&42u32).expect("encode u32");
  raw.push(0x99);
  let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
  assert!(matches!(decode_island_props::<u32>(&encoded), Err(SsrError::Codec(ref msg)) if msg.contains("trailing")));
}

#[test]
fn in_place_head_local_dedupe_hoisting_and_raw_fallback() {
  // 1. In-place <head> emission and local deduplication without body Html::Head
  let local_doc = document(
    "en",
    h("head").children([
      h("title").text("First Title"),
      h("meta").attr("charset", "latin1"),
      h("meta").attr("name", "description").attr("content", "d1"),
      h("meta").attr("property", "og:title").attr("content", "og1"),
      h("link").attr("rel", "canonical").attr("href", "/v1"),
      h("link").attr("rel", "stylesheet").attr("href", "/a.css"),
      h("link").attr("rel", "modulepreload").attr("href", "/m.js"),
      h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
      fragment([
        h("title").text("Second Title"),
        h("meta").attr("charset", "utf-8"),
        h("meta").attr("NAME", "DESCRIPTION").attr("content", "d2"),
        h("meta").attr("PROPERTY", "OG:TITLE").attr("content", "og2"),
        h("link").attr("rel", "CANONICAL").attr("href", "/v2"),
        h("link").attr("rel", "STYLESHEET").attr("href", "/a.css"),
        h("link").attr("rel", "MODULEPRELOAD").attr("href", "/m.js"),
        h("link").attr("rel", "PRELOAD").attr("AS", "FONT").attr("href", "/f.woff2"),
        style("body{margin:0}"),
      ]),
      raw("<!-- tail -->"),
    ]),
    h("body").child(h("main").text("in-place")),
  );
  assert_eq!(
    render_sync(local_doc),
    concat!(
      "<!doctype html><html lang=\"en\"><head>", "<title>Second Title</title><meta charset=\"utf-8\"><meta NAME=\"DESCRIPTION\" content=\"d2\">",
      "<meta PROPERTY=\"OG:TITLE\" content=\"og2\"><link rel=\"CANONICAL\" href=\"/v2\">", "<link rel=\"stylesheet\" href=\"/a.css\"><link rel=\"modulepreload\" href=\"/m.js\">",
      "<link rel=\"preload\" as=\"font\" href=\"/f.woff2\"><style>body{margin:0}</style><!-- tail -->", "</head><body><main>in-place</main></body></html>",
    )
  );

  // 2. Duplicate-only emit-once body Html::Head is a no-op on recorded <head>
  let dup_only = document(
    "en",
    h("head").children([h("title").text("Keep"), h("link").attr("rel", "stylesheet").attr("href", "/app.css"), h("link").attr("rel", "modulepreload").attr("href", "/entry.js")]),
    h("body").child(Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/app.css"), h("link").attr("rel", "modulepreload").attr("href", "/entry.js")])).child(h("p").text("body")),
  );
  assert_eq!(
    render_sync(dup_only),
    "<!doctype html><html lang=\"en\"><head><title>Keep</title><link rel=\"stylesheet\" href=\"/app.css\"><link rel=\"modulepreload\" href=\"/entry.js\"></head><body><p>body</p></body></html>"
  );

  // 3. Multiple body Html::Head blocks override recorded <head> keys in place and append new tags
  let hoisted = document(
    "en",
    h("head").children([h("title").text("Initial"), h("meta").attr("name", "description").attr("content", "v1"), h("link").attr("rel", "stylesheet").attr("href", "/base.css"), style("a{color:red}")]),
    h("body")
      .child(Html::Head(vec![h("title").text("Mid"), h("link").attr("rel", "stylesheet").attr("href", "/base.css"), h("link").attr("rel", "stylesheet").attr("href", "/extra.css")]))
      .child(h("p").text("content"))
      .child(Html::Head(vec![
        h("title").text("Final"),
        h("meta").attr("name", "DESCRIPTION").attr("content", "v2"),
        h("link").attr("rel", "stylesheet").attr("href", "/extra.css"),
        h("meta").attr("name", "robots").attr("content", "noindex"),
      ])),
  );
  assert_eq!(
    render_sync(hoisted),
    concat!(
      "<!doctype html><html lang=\"en\"><head>", "<title>Final</title><meta name=\"DESCRIPTION\" content=\"v2\">", "<link rel=\"stylesheet\" href=\"/base.css\"><style>a{color:red}</style>",
      "<link rel=\"stylesheet\" href=\"/extra.css\"><meta name=\"robots\" content=\"noindex\">", "</head><body><p>content</p></body></html>",
    )
  );

  // 4. Html::Head appearing before <head> merges in document order
  let before_head = fragment([
    Html::Head(vec![h("title").text("Early"), h("link").attr("rel", "stylesheet").attr("href", "/x.css")]),
    h("p").text("mid"),
    h("head").children([h("title").text("Late"), h("link").attr("rel", "stylesheet").attr("href", "/x.css"), h("link").attr("rel", "stylesheet").attr("href", "/y.css")]),
  ]);
  assert_eq!(render_sync(before_head), "<p>mid</p><head><title>Late</title><link rel=\"stylesheet\" href=\"/x.css\"><link rel=\"stylesheet\" href=\"/y.css\"></head>");

  // 5. Raw <head> fallback (deduplicating hoisted nodes before insertion) and missing <head> prepend
  let raw_fallback = fragment([
    raw("<!doctype html><html><head><title>Raw</title></HeAd ><body>"),
    Html::Head(vec![
      h("meta").attr("name", "k").attr("content", "v1"),
      h("meta").attr("NAME", "K").attr("content", "v2"),
      h("link").attr("rel", "stylesheet").attr("href", "/r.css"),
      h("link").attr("rel", "stylesheet").attr("href", "/r.css"),
    ]),
    h("p").text("ok"),
    raw("</body></html>"),
  ]);
  assert_eq!(render_sync(raw_fallback), "<!doctype html><html><head><title>Raw</title><meta NAME=\"K\" content=\"v2\"><link rel=\"stylesheet\" href=\"/r.css\"></HeAd ><body><p>ok</p></body></html>");
  let no_head = fragment([h("main").text("m"), Html::Head(vec![h("title").text("T")])]);
  assert_eq!(render_sync(no_head), "<title>T</title><main>m</main>");
}

#[test]
fn response_meta_rejects_invalid_header_names_values_and_redirect_locations() {
  let meta = ResponseMeta::new();
  assert!(meta.set_status(200));
  assert!(meta.insert_header("X-Valid", "initial"));
  assert!(meta.append_header("Set-Cookie", "a=1; Path=/"));
  let baseline_headers = meta.headers();

  // Invalid header names: empty, whitespace, delimiters, non-ASCII, CR/LF/NUL/control chars.
  for bad_name in ["", "Bad Name", "X-Test:evil", "X-Test\r\nInjected", "X-Test\n", "X-Test\r", "X-Test\0", "X-Test\t", "X-Test\x1f", "X-Test\x7f", "X-Test(1)", "X-Test/1", "X-Test=1", "X-Tést"] {
    assert!(!meta.insert_header(bad_name, "value"), "insert_header must reject name {bad_name:?}");
    assert!(!meta.append_header(bad_name, "value"), "append_header must reject name {bad_name:?}");
  }

  // Invalid header values & redirect locations: CR, LF, CRLF, NUL, DEL, and other ASCII control chars.
  for bad_val in ["ok\r\nX-Injected: evil", "line1\nline2", "line1\rline2", "has\0nul", "has\ttab", "has\x01soh", "has\x0bvtab", "has\x0cff", "has\x1fus", "has\x7fdel"] {
    // Rejecting on both new and existing header names must not mutate existing headers.
    assert!(!meta.insert_header("X-Valid", bad_val), "insert_header must reject value {bad_val:?}");
    assert!(!meta.insert_header("X-New", bad_val), "insert_header must reject value {bad_val:?}");
    assert!(!meta.append_header("Set-Cookie", bad_val), "append_header must reject value {bad_val:?}");
    assert!(!meta.redirect(302, bad_val), "redirect must reject location {bad_val:?}");
  }

  // State must remain completely unmutated after all rejected calls.
  assert_eq!(meta.status(), Some(200));
  assert_eq!(meta.headers(), baseline_headers);

  // Valid RFC 9110 token punctuation and printable ASCII values are accepted.
  assert!(meta.insert_header("!#$%&'*+-.^_`|~09azAZ", "valid value; key=1"));
  assert!(meta.redirect(307, "/target?a=1&b=2#frag"));
  assert_eq!(meta.status(), Some(307));
  assert!(meta.headers().iter().any(|(k, v)| k == "location" && v == "/target?a=1&b=2#frag"));
}

#[test]
fn response_meta_apply_headers_behavior() {
  let meta = ResponseMeta::new();
  assert!(meta.insert_header("Cache-Control", "no-store"));
  assert!(meta.insert_header("cache-control", "public, max-age=300"));
  assert!(meta.append_header("Set-Cookie", "sid=abc; HttpOnly"));
  assert!(meta.append_header("Set-Cookie", "prefs=dark; Path=/"));
  assert!(meta.redirect(302, "/dashboard"));

  // Rejected operations must not affect subsequent apply_headers output.
  assert!(!meta.insert_header("Bad Header", "1"));
  assert!(!meta.insert_header("cache-control", "private\r\nX-Injected: 1"));
  assert!(!meta.append_header("Set-Cookie", "evil=1\0"));
  assert!(!meta.redirect(301, "/evil\nSet-Cookie: x=1"));

  let ops = std::cell::RefCell::new(Vec::new());
  meta.apply_headers(|k, v| ops.borrow_mut().push(("set", k.to_owned(), v.to_owned())), |k, v| ops.borrow_mut().push(("append", k.to_owned(), v.to_owned())));
  assert_eq!(
    ops.into_inner(),
    vec![
      ("set", "cache-control".to_owned(), "public, max-age=300".to_owned()),
      ("append", "Set-Cookie".to_owned(), "sid=abc; HttpOnly".to_owned()),
      ("append", "Set-Cookie".to_owned(), "prefs=dark; Path=/".to_owned()),
      ("set", "location".to_owned(), "/dashboard".to_owned()),
    ]
  );
  assert_eq!(meta.status(), Some(302));
}

#[test]
fn head_collector_handles_deeply_nested_fragment_and_head_trees() {
  fn wrap_fragments(depth: usize, leaf: Html) -> Html {
    let mut node = leaf;
    for _ in 0..depth {
      node = Html::Fragment(vec![node]);
    }
    node
  }

  fn wrap_heads(depth: usize, leaf: Html) -> Html {
    let mut node = leaf;
    for _ in 0..depth {
      node = Html::Head(vec![node]);
    }
    node
  }

  fn wrap_alternating(depth: usize, leaf: Html) -> Html {
    let mut node = leaf;
    for i in 0..depth {
      node = if i % 2 == 0 { Html::Fragment(vec![node]) } else { Html::Head(vec![node]) };
    }
    node
  }

  let info = PageInfo::new("/deep", "Deep");

  // Exact depth boundary: MAX_HEAD_COLLECT_DEPTH nested containers collect the leaf.
  let mut at_limit = RenderHead::new();
  at_limit.register_fn(|_| {
    vec![wrap_fragments(MAX_HEAD_COLLECT_DEPTH, h("meta").attr("name", "at-frag").attr("content", "ok")), wrap_heads(MAX_HEAD_COLLECT_DEPTH, h("meta").attr("name", "at-head").attr("content", "ok"))]
  });
  let at_limit_html = render_sync(fragment(at_limit.collect(&info)));
  assert!(at_limit_html.contains("<meta name=\"at-frag\" content=\"ok\">"));
  assert!(at_limit_html.contains("<meta name=\"at-head\" content=\"ok\">"));

  // One level past MAX_HEAD_COLLECT_DEPTH: over-depth leaf is dropped while siblings remain intact.
  let mut over_limit = RenderHead::new();
  over_limit.register_fn(|_| {
    vec![
      wrap_fragments(MAX_HEAD_COLLECT_DEPTH + 1, h("meta").attr("name", "over-frag").attr("content", "drop")),
      wrap_heads(MAX_HEAD_COLLECT_DEPTH + 1, h("meta").attr("name", "over-head").attr("content", "drop")),
      h("meta").attr("name", "sibling").attr("content", "kept"),
    ]
  });
  let over_limit_html = render_sync(fragment(over_limit.collect(&info)));
  assert!(!over_limit_html.contains("over-frag"));
  assert!(!over_limit_html.contains("over-head"));
  assert!(over_limit_html.contains("<meta name=\"sibling\" content=\"kept\">"));

  // Deeply nested (20,000 levels) Fragment, Head, and alternating trees must not stack overflow.
  const DEEP: usize = 20_000;
  let mut deep_head = RenderHead::new();
  deep_head.register_fn(|_| {
    vec![
      wrap_fragments(DEEP, h("meta").attr("name", "deep-frag").attr("content", "drop")),
      wrap_heads(DEEP, h("meta").attr("name", "deep-head").attr("content", "drop")),
      wrap_alternating(DEEP, h("meta").attr("name", "deep-alt").attr("content", "drop")),
      h("meta").attr("name", "survived").attr("content", "yes"),
    ]
  });
  let deep_collected = render_sync(fragment(deep_head.collect(&info)));
  assert!(!deep_collected.contains("deep-frag") && !deep_collected.contains("deep-head") && !deep_collected.contains("deep-alt"));
  assert!(deep_collected.contains("<meta name=\"survived\" content=\"yes\">"));

  // Also exercise <head> element and body-hoisted Html::Head paths in document rendering.
  let doc = document(
    "en",
    h("head").children([wrap_fragments(DEEP, h("meta").attr("name", "in-head-deep").attr("content", "drop")), h("title").text("Safe")]),
    h("body").child(Html::Head(vec![wrap_alternating(DEEP, h("meta").attr("name", "hoisted-deep").attr("content", "drop")), h("meta").attr("name", "hoisted-ok").attr("content", "1")])),
  );
  let rendered = render_sync(doc);
  assert_eq!(rendered, "<!doctype html><html lang=\"en\"><head><title>Safe</title><meta name=\"hoisted-ok\" content=\"1\"></head><body></body></html>");
}
