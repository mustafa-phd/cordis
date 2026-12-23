use std::borrow::Cow;

use super::render_sync;
use cordis_ssr::*;

#[test]
fn render_head_hook_ordering_and_escaping() {
  let mut head = RenderHead::new();
  head
    .register_fn(|info| vec![h("meta").attr("name", "x-path").attr("content", info.path.clone())])
    .register_fn(|_| vec![style("body{margin:0}</style>")])
    .register_fn(|_| vec![h("link").attr("rel", "canonical").attr("href", "/home")]);

  let info = PageInfo::new("/a?x=1&y=\"2\"", "Cordis <SSR> & More");
  let doc = head.document("en", &info, h("body").child(h("main").text("ok")));
  let rendered = render_sync(doc);

  assert!(rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
  assert!(rendered.contains("<title>Cordis &lt;SSR&gt; &amp; More</title>"));
  let pos_meta = rendered.find("<meta name=\"x-path\" content=\"/a?x=1&amp;y=&quot;2&quot;\">").expect("meta hook missing");
  let pos_style = rendered.find(r"<style>body{margin:0}<\/style></style>").expect("style hook missing");
  let pos_link = rendered.find("<link rel=\"canonical\" href=\"/home\">").expect("link hook missing");
  assert!(pos_meta < pos_style && pos_style < pos_link);
}

#[test]
fn postcard_fragment_envelope_round_trip() {
  let req = FragmentRequest { slot_id: 42, plugin: "dashboard-plugin".to_owned(), fragment: "stats-card".to_owned(), path: "/dashboard".to_owned(), props: vec![1, 2, 3, 4] };
  let req_bytes = postcard::to_allocvec(&req).expect("encode request");
  assert!(!req_bytes.is_empty());
  let decoded_req: FragmentRequest = decode_postcard(&req_bytes, 4 * 1024 * 1024).expect("decode request");
  assert_eq!(decoded_req, req);

  let res = FragmentResponse {
    slot_id: 42,
    head: vec![HeadElement::Meta { name: "description".to_owned(), content: "A & B".to_owned() }, HeadElement::Style("p{}</style>".to_owned())],
    body: FragmentBody::Text("<script>alert(1)</script>".to_owned()),
  };
  let res_bytes = postcard::to_allocvec(&res).expect("encode response");
  let decoded_res: FragmentResponse = decode_postcard(&res_bytes, 4 * 1024 * 1024).expect("decode response");
  assert_eq!(decoded_res, res);

  // `FragmentResponse::into_html` preserves `head` automatically without manual cloning.
  let html = decoded_res.into_html().expect("text body into_html");
  let rendered = render_sync(html);
  assert_eq!(rendered, r#"<meta name="description" content="A &amp; B"><style>p{}<\/style></style>&lt;script&gt;alert(1)&lt;/script&gt;"#);

  let err_res = FragmentResponse { slot_id: 7, head: Vec::new(), body: FragmentBody::Error("plugin trap".to_owned()) };
  assert_eq!(err_res.into_html().err(), Some(SsrError::Deferred("plugin trap".to_owned())));
}

#[test]
fn fragment_response_head_injected_into_document_head() {
  let frag = FragmentResponse {
    slot_id: 9,
    head: vec![HeadElement::Meta { name: "robots".to_owned(), content: "noindex".to_owned() }, HeadElement::Link { rel: "stylesheet".to_owned(), href: "/plugin.css".to_owned() }],
    body: FragmentBody::Markup("<p>plugin</p>".to_owned()),
  };
  let doc = document("en", h("head").child(h("title").text("App")), h("body").child(frag.into_html().expect("frag html")));
  let rendered = render_sync(doc);
  let pos_meta = rendered.find("<meta name=\"robots\" content=\"noindex\">").expect("meta injected");
  let pos_link = rendered.find("<link rel=\"stylesheet\" href=\"/plugin.css\">").expect("link injected");
  let pos_close_head = rendered.find("</head>").expect("</head> present");
  let pos_body_content = rendered.find("<p>plugin</p>").expect("body present");
  assert!(pos_meta < pos_close_head);
  assert!(pos_link < pos_close_head);
  assert!(pos_close_head < pos_body_content);
}

#[test]
fn keyed_head_deduplication_across_hooks_shell_and_fragment_response() {
  let mut head = RenderHead::new();
  head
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

  let info = PageInfo::new("/home", "Default Title");
  let doc = head.document("en", &info, h("body").child(frag.into_html().expect("frag html")));
  let rendered = render_sync(doc);

  assert_eq!(rendered.matches("<title>").count(), 1);
  assert!(rendered.contains("<title>Hook 2 Title</title>"));
  assert_eq!(rendered.matches("charset=\"utf-8\"").count(), 1);
  assert_eq!(rendered.matches("description").count() + rendered.matches("DESCRIPTION").count(), 1);
  assert!(rendered.contains("<meta name=\"description\" content=\"from-wasm\">"));
  assert_eq!(rendered.matches("OG:TITLE").count(), 1);
  assert!(rendered.contains("<meta property=\"OG:TITLE\" content=\"OG 2\">"));
  assert_eq!(rendered.matches("rel=\"canonical\"").count(), 1);
  assert!(rendered.contains("<link rel=\"canonical\" href=\"/v2\">"));
  assert_eq!(rendered.matches("/base.css").count(), 1);
  assert_eq!(rendered.matches("/theme.css").count(), 1);
  assert_eq!(rendered.matches("/wasm.css").count(), 1);
}

#[test]
fn island_hydration_markers_and_binary_postcard_round_trip() {
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct CounterProps {
    initial: i32,
    label: String,
    flags: Vec<u8>,
  }

  let props = CounterProps { initial: 7, label: "Clicks & <count>".to_owned(), flags: vec![0, 1, 255] };
  let encoded = encode_island_props(&props).expect("encode island props");
  let decoded: CounterProps = decode_island_props(&encoded).expect("decode island props");
  assert_eq!(decoded, props);

  let props_bytes = postcard::to_allocvec(&props).expect("postcard props");
  let node = Html::Island(Cow::Borrowed("counter\"<1>"), props_bytes.clone(), None, Box::new(h("button").text("7")));
  let rendered = render_sync(node);
  assert_eq!(rendered, format!("<cordis-island data-cordis-island=\"counter&quot;&lt;1&gt;\" data-cordis-props=\"{encoded}\"><button>7</button></cordis-island>"));
  assert!(!rendered.contains("\"initial\""));

  // Invalid base64 returns SsrError::Codec cleanly.
  assert!(matches!(decode_island_props::<CounterProps>("not-valid-b64!"), Err(SsrError::Codec(_))));

  // ClientDirective variants emit canonical hydration attributes with escaping.
  let load_node = Html::Island(Cow::Borrowed("Counter"), props_bytes.clone(), Some(ClientDirective::Load), Box::new(h("span").text("7")));
  assert_eq!(render_sync(load_node), format!("<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"{encoded}\"><span>7</span></cordis-island>"));

  let media_node = Html::Island(Cow::Borrowed("Sidebar"), props_bytes.clone(), Some(ClientDirective::Media(Cow::Borrowed("(max-width: 50em) & \"print\""))), Box::new(Html::Empty));
  assert_eq!(
    render_sync(media_node),
    format!(
      "<cordis-island data-cordis-island=\"Sidebar\" data-cordis-client=\"media\" data-cordis-media=\"(max-width: 50em) &amp; &quot;print&quot;\" data-cordis-props=\"{encoded}\"></cordis-island>"
    )
  );

  let only_hint = Html::Island(Cow::Borrowed("Chart"), props_bytes.clone(), Some(ClientDirective::Only(Some(Cow::Borrowed("wasm<1>")))), Box::new(Html::Empty));
  assert_eq!(
    render_sync(only_hint),
    format!("<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&lt;1&gt;\" data-cordis-props=\"{encoded}\"></cordis-island>")
  );

  let only_bare = Html::Island(Cow::Borrowed("Chart"), props_bytes, Some(ClientDirective::Only(None)), Box::new(Html::Empty));
  assert_eq!(render_sync(only_bare), format!("<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-props=\"{encoded}\"></cordis-island>"));
}

#[test]
fn write_island_open_with_encoded_props_escapes_attribute_breakout_payloads() {
  // Double quotes, single quotes, ampersands, and <script> payloads must be escaped.
  let mut out = String::new();
  write_island_open_with_encoded_props("Widget", "\" onclick=\"alert(1)\" data-x='a&b'><script>alert(1)</script>", None, &mut out);
  assert_eq!(out, "<cordis-island data-cordis-island=\"Widget\" data-cordis-props=\"&quot; onclick=&quot;alert(1)&quot; data-x=&#39;a&amp;b&#39;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\">");
  assert!(!out.contains("<script>"));
  assert!(!out.contains("\" onclick="));

  // Also verify escaping with a ClientDirective present.
  let mut with_dir = String::new();
  write_island_open_with_encoded_props("Panel", "x'&\"<script>evil()</script>", Some(&ClientDirective::Visible), &mut with_dir);
  assert_eq!(with_dir, "<cordis-island data-cordis-island=\"Panel\" data-cordis-client=\"visible\" data-cordis-props=\"x&#39;&amp;&quot;&lt;script&gt;evil()&lt;/script&gt;\">");

  // Valid standard base64 props pass through unchanged via the fast path.
  let mut valid = String::new();
  write_island_open_with_encoded_props("Counter", "AQID+/==", Some(&ClientDirective::Load), &mut valid);
  assert_eq!(valid, "<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"AQID+/==\">");
}

#[test]
fn public_dedupe_head_elements_and_dedupe_head_nodes_apply_canonical_rules() {
  let deduped_elements = dedupe_head_elements([
    HeadElement::Meta { name: "description".to_owned(), content: "first".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "/app.css".to_owned() },
    HeadElement::Link { rel: "canonical".to_owned(), href: "/v1".to_owned() },
    HeadElement::Style("body{color:red}".to_owned()),
    HeadElement::Meta { name: "DESCRIPTION".to_owned(), content: "second".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "/app.css".to_owned() },
    HeadElement::Link { rel: "CANONICAL".to_owned(), href: "/v2".to_owned() },
    HeadElement::Style("a{color:blue}".to_owned()),
    HeadElement::Link { rel: "icon".to_owned(), href: "/favicon.ico".to_owned() },
  ]);

  assert_eq!(
    deduped_elements,
    vec![
      HeadElement::Meta { name: "DESCRIPTION".to_owned(), content: "second".to_owned() },
      HeadElement::Link { rel: "stylesheet".to_owned(), href: "/app.css".to_owned() },
      HeadElement::Link { rel: "CANONICAL".to_owned(), href: "/v2".to_owned() },
      HeadElement::Style("body{color:red}".to_owned()),
      HeadElement::Style("a{color:blue}".to_owned()),
      HeadElement::Link { rel: "icon".to_owned(), href: "/favicon.ico".to_owned() },
    ]
  );

  let rendered = render_sync(h("head").children([
    h("meta").attr("name", "robots").attr("content", "index"),
    h("link").attr("rel", "stylesheet").attr("href", "/a.css"),
    h("meta").attr("name", "ROBOTS").attr("content", "noindex"),
    h("link").attr("rel", "stylesheet").attr("href", "/a.css"),
    h("link").attr("rel", "canonical").attr("href", "/old"),
    h("link").attr("rel", "canonical").attr("href", "/new"),
  ]));
  assert_eq!(rendered, r#"<head><meta name="ROBOTS" content="noindex"><link rel="stylesheet" href="/a.css"><link rel="canonical" href="/new"></head>"#);
}

#[test]
fn head_element_link_sanitizes_malicious_href_and_preserves_safe_links() {
  let malicious_js = HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() };
  let malicious_vbs = HeadElement::Link { rel: "canonical".to_owned(), href: "vbscript:msgbox(1)".to_owned() };
  let malicious_data = HeadElement::Link { rel: "stylesheet".to_owned(), href: "data:text/css,body{background:red}".to_owned() };
  let safe_https = HeadElement::Link { rel: "stylesheet".to_owned(), href: "https://cdn.example.com/app.css".to_owned() };
  let safe_relative = HeadElement::Link { rel: "stylesheet".to_owned(), href: "/static/theme.css".to_owned() };
  let safe_relative_dup = HeadElement::Link { rel: "stylesheet".to_owned(), href: "/static/theme.css".to_owned() };

  assert_eq!(render_sync(malicious_js.clone().into_html()), r#"<link rel="stylesheet" href="about:blank">"#);
  assert_eq!(render_sync(malicious_vbs.clone().into_html()), r#"<link rel="canonical" href="about:blank">"#);
  assert_eq!(render_sync(malicious_data.clone().into_html()), r#"<link rel="stylesheet" href="about:blank">"#);
  assert_eq!(render_sync(safe_https.clone().into_html()), r#"<link rel="stylesheet" href="https://cdn.example.com/app.css">"#);
  assert_eq!(render_sync(safe_relative.clone().into_html()), r#"<link rel="stylesheet" href="/static/theme.css">"#);

  // Deduplication over converted HeadElement nodes preserves valid links once and neutralizes unsafe ones.
  let rendered = render_sync(h("head").children([
    malicious_js.into_html(),
    malicious_data.into_html(),
    safe_https.into_html(),
    safe_relative.into_html(),
    safe_relative_dup.into_html(),
    malicious_vbs.into_html(),
  ]));
  assert!(!rendered.contains("javascript:"));
  assert!(!rendered.contains("vbscript:"));
  assert!(!rendered.contains("data:text/css"));
  assert_eq!(
    rendered,
    r#"<head><link rel="stylesheet" href="about:blank"><link rel="stylesheet" href="https://cdn.example.com/app.css"><link rel="stylesheet" href="/static/theme.css"><link rel="canonical" href="about:blank"></head>"#
  );
}

#[tokio::test]
async fn render_head_async_preserves_mixed_registration_order_and_deduplicates_in_o1() {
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

  // 1. Synchronous collect() / document() remain backwards-compatible and skip async hooks.
  let sync_nodes = head.collect(&info);
  let sync_rendered = render_sync(fragment(sync_nodes));
  assert!(sync_rendered.contains("<meta name=\"description\" content=\"sync-initial\">"));
  assert!(sync_rendered.contains("x-step-1"));
  assert!(sync_rendered.contains("x-step-3"));
  assert!(!sync_rendered.contains("x-step-2"));
  assert!(!sync_rendered.contains("x-step-4"));

  // 2. Async collect_async() executes all sync + async hooks in exact registration order
  //    and deduplicates singleton keys and emit-once links in O(1) time.
  let async_nodes = head.collect_async(&info).await;
  let async_rendered = render_sync(fragment(async_nodes));
  assert!(async_rendered.contains("<meta name=\"description\" content=\"async-hook:/orders\">"));
  assert!(!async_rendered.contains("sync-initial"));
  assert!(async_rendered.contains("<link rel=\"canonical\" href=\"/async-canonical\">"));
  assert!(!async_rendered.contains("/sync-canonical"));
  assert_eq!(async_rendered.matches("/app.css").count(), 1);
  assert_eq!(async_rendered.matches("/entry.js").count(), 1);

  let p1 = async_rendered.find("x-step-1").expect("step 1");
  let p2 = async_rendered.find("x-step-2").expect("step 2");
  let p3 = async_rendered.find("x-step-3").expect("step 3");
  let p4 = async_rendered.find("x-step-4").expect("step 4");
  assert!(p1 < p2 && p2 < p3 && p3 < p4);

  // 3. Async document_async() builds full HTML5 document with overridden <title> and deduplicated tags.
  let doc = head.document_async("en", &info, h("body").child(h("main").text("body"))).await;
  let doc_rendered = render_to_string(doc).await;
  assert!(doc_rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
  assert_eq!(doc_rendered.matches("<title>").count(), 1);
  assert!(doc_rendered.contains("<title>Async Orders</title>"));
  assert!(doc_rendered.contains("<meta name=\"description\" content=\"async-hook:/orders\">"));
  assert!(doc_rendered.contains("<main>body</main>"));
}

#[tokio::test]
async fn render_head_async_with_options_runs_concurrently_and_preserves_order() {
  use std::time::Duration;

  let hook3_started = super::Gate::new();
  let hook2_done = super::Gate::new();

  let h1_wait = hook2_done.clone();
  let h2_wait = hook3_started.clone();
  let h2_done = hook2_done.clone();
  let h3_start = hook3_started.clone();

  let mut head = RenderHead::new();
  head
    .register_fn(|_| vec![h("meta").attr("name", "x-order-0").attr("content", "sync"), h("meta").attr("name", "description").attr("content", "from-sync")])
    .register_async_fn(move |_| {
      let wait = h1_wait.wait();
      async move {
        // Finishes strictly AFTER hook 2 and hook 3; would deadlock if hooks ran sequentially.
        wait.await;
        vec![h("meta").attr("name", "x-order-1").attr("content", "slow-async-1"), h("meta").attr("name", "description").attr("content", "from-async-1")]
      }
    })
    .register_async_fn(move |_| {
      let wait = h2_wait.wait();
      let done = h2_done.clone();
      async move {
        // Finishes before hook 1, but must merge AFTER hook 1 in registration order.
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

  let info = PageInfo::new("/concurrent", "Concurrent");
  let opts = RenderOptions { boundary_timeout: Some(Duration::from_secs(2)), render_timeout: Some(Duration::from_secs(2)), ..RenderOptions::default() };

  let nodes = head.collect_async_with_options(&info, &opts).await.expect("concurrent collect_async_with_options ok");

  let html = render_sync(fragment(nodes));
  assert!(html.contains("<meta name=\"description\" content=\"from-async-2\">"));
  assert!(!html.contains("from-async-1"));
  assert!(!html.contains("from-sync"));

  let p0 = html.find("x-order-0").expect("order 0");
  let p1 = html.find("x-order-1").expect("order 1");
  let p2 = html.find("x-order-2").expect("order 2");
  let p3 = html.find("x-order-3").expect("order 3");
  assert!(p0 < p1 && p1 < p2 && p2 < p3);
}

#[tokio::test]
async fn render_head_async_with_options_isolates_timeouts_in_fallback_and_errors_in_strict() {
  use std::time::Duration;

  let mut head = RenderHead::new();
  head
    .register_fn(|_| vec![h("meta").attr("name", "x-sync").attr("content", "ok")])
    .register_async_fn(|_| async { std::future::pending::<Vec<Html>>().await })
    .register_async_fn(|_| async { vec![h("meta").attr("name", "x-healthy").attr("content", "ok")] });

  let info = PageInfo::new("/timeout", "Timeout");

  // Fallback mode drops only timed-out hooks so sync and healthy async hooks still render.
  let fb_opts = RenderOptions { error_mode: ErrorMode::Fallback, boundary_timeout: Some(Duration::from_millis(25)), render_timeout: Some(Duration::from_secs(5)), ..RenderOptions::default() };
  let doc = head.document_async_with_options("en", &info, h("body").child(h("p").text("ok")), &fb_opts).await.expect("fallback mode isolates timed-out head hook");
  let rendered = render_to_string(doc).await;
  assert!(rendered.contains("<meta name=\"x-sync\" content=\"ok\">"));
  assert!(rendered.contains("<meta name=\"x-healthy\" content=\"ok\">"));
  assert!(rendered.contains("<p>ok</p>"));

  // Strict mode propagates SsrError::Timeout.
  let strict_opts = RenderOptions { error_mode: ErrorMode::Strict, boundary_timeout: Some(Duration::from_secs(5)), render_timeout: Some(Duration::from_millis(25)), ..RenderOptions::default() };
  let err = head.collect_async_with_options(&info, &strict_opts).await.err().expect("strict collect_async_with_options must time out");
  assert!(matches!(err, SsrError::Timeout(_)));

  let doc_err = head.document_async_with_options("en", &info, h("body"), &strict_opts).await.err().expect("strict document_async_with_options must time out");
  assert!(matches!(doc_err, SsrError::Timeout(_)));
}

#[test]
fn render_head_async_with_options_works_outside_tokio_runtime() {
  use std::future::Future;
  use std::pin::pin;
  use std::task::{Context, Poll, Waker};
  use std::time::Duration;

  let mut head = RenderHead::new();
  head.register_async_fn(|_| async { vec![h("meta").attr("name", "x-no-rt").attr("content", "ok")] });

  let info = PageInfo::new("/no-rt", "NoRt");
  let opts = RenderOptions { boundary_timeout: Some(Duration::from_millis(20)), render_timeout: Some(Duration::from_millis(50)), ..RenderOptions::default() };

  let mut fut = pin!(head.collect_async_with_options(&info, &opts));
  let mut cx = Context::from_waker(Waker::noop());
  let nodes = match fut.as_mut().poll(&mut cx) {
    Poll::Ready(Ok(v)) => v,
    other => panic!("expected Ready(Ok(_)) outside Tokio, got {:?}", other.is_ready()),
  };
  let html = render_sync(fragment(nodes));
  assert!(html.contains("<meta name=\"x-no-rt\" content=\"ok\">"));
}

#[test]
fn dedupe_head_elements_and_head_collector_cover_all_keyed_and_unkeyed_variants() {
  // 1. dedupe_head_elements: last-wins for meta/canonical, first-wins for stylesheet/modulepreload/preload,
  //    sanitized URL matching for emit-once links, and unkeyed preservation for style and other link rels.
  let deduped = dedupe_head_elements([
    HeadElement::Meta { name: "viewport".to_owned(), content: "v1".to_owned() },
    HeadElement::Link { rel: "STYLESHEET".to_owned(), href: "/a.css".to_owned() },
    HeadElement::Link { rel: "modulepreload".to_owned(), href: "/entry.js".to_owned() },
    HeadElement::Link { rel: "preload".to_owned(), href: "/font.woff2".to_owned() },
    HeadElement::Link { rel: "canonical".to_owned(), href: "https://example.com/1".to_owned() },
    HeadElement::Style("body{margin:0}".to_owned()),
    HeadElement::Link { rel: "icon".to_owned(), href: "/icon-1.png".to_owned() },
    HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() },
    // Duplicates / overrides:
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

  // 2. HeadCollector via <head> + Html::Head across title, meta (charset/name/property), link
  //    (canonical/stylesheet/modulepreload/preload with & without `as`/icon), style, script, and raw.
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

  let rendered = render_sync(doc);
  assert_eq!(
    rendered,
    concat!(
      "<!doctype html><html lang=\"en\"><head>", "<title>Title 2</title>", "<meta charset=\"utf-8\">", "<meta NAME=\"DESCRIPTION\" content=\"desc-2\">",
      "<meta PROPERTY=\"OG:TYPE\" content=\"article\">", "<LINK REL=\"CANONICAL\" href=\"/v2\">", "<link rel=\"stylesheet\" href=\"/main.css\">", "<link rel=\"modulepreload\" href=\"/app.js\">",
      "<link rel=\"preload\" as=\"font\" href=\"/f.woff2\">", "<link rel=\"preload\" href=\"/f.woff2\">", "<style>a{color:red}</style>", "<script src=\"/s1.js\"></script>", "<!-- raw-1 -->",
      "<link rel=\"preload\" as=\"script\" href=\"/f.woff2\">", "<style>b{color:blue}</style>", "<script src=\"/s2.js\"></script>", "<!-- raw-2 -->", "</head><body></body></html>"
    )
  );
}
