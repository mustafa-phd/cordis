use std::borrow::Cow;
use std::time::Duration;

use base64::Engine as _;

use super::{collect_headers_via, doc, he_charset, he_link, he_meta, he_preload, he_style, link, meta, render_sync, stylesheet};
use cordis_ssr::*;

#[cfg(not(target_arch = "wasm32"))]
use {
  super::{
    Gate, assert_contains_all, assert_js_free_in_order_html, assert_not_contains_any, assert_slot_body, assert_slot_chunks, body_doc, collect_bytes, collect_csp, collect_slot, collect_stream,
    collect_stream_str, drain_stream, drain_to_string, he_http_equiv, he_prop, in_order_opts, make_gate, next_err, next_ok, no_nonce_opts, opts, run_node_vm, run_node_vm_modules, slot_template_body,
  },
  futures_util::StreamExt,
  std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
};

const MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
const ISLAND_RUNTIME_MARKER: &str = "customElements.define('cordis-island'";

fn make_island(name: &'static str, directive: Option<ClientDirective>) -> Html {
  island(Cow::Borrowed(name), vec![1, 2, 3], directive, h("span").text(name))
}

fn apply_ops(meta: &ResponseMeta) -> Vec<(&'static str, String, String)> {
  struct OpsSink(Vec<(&'static str, String, String)>);
  impl SsrHeaderSink for OpsSink {
    fn set_status(&mut self, _: u16) {}
    fn has_header(&self, _: &str) -> bool {
      true
    }
    fn set_header(&mut self, k: &str, v: &str) {
      self.0.push(("set", k.to_owned(), v.to_owned()));
    }
    fn append_header(&mut self, k: &str, v: &str) {
      self.0.push(("append", k.to_owned(), v.to_owned()));
    }
  }
  let mut sink = OpsSink(Vec::new());
  RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_response_meta(meta.clone()).apply_response_headers_to(&mut sink);
  sink.0
}

#[cfg(not(target_arch = "wasm32"))]
fn extract_script(html: &str) -> &str {
  let start = html.find("<script>").expect("script open") + "<script>".len();
  let end = html[start..].find("</script>").expect("script close") + start;
  &html[start..end]
}

#[test]
fn render_head_hooks_deduplication_and_link_sanitization() {
  let mut head = RenderHead::new();
  head.register_fn(|info| vec![meta("x-path", info.path.clone())]).register_fn(|_| vec![style("body{margin:0}</style>")]).register_fn(|_| vec![link("canonical", "/home")]);

  let info = PageInfo::new("/a?x=1&y=\"2\"", "Cordis <SSR> & More");
  let rendered = render_sync(head.document("en", &info, h("body").child(h("main").text("ok"))));
  assert!(rendered.starts_with("<!doctype html><html lang=\"en\"><head>") && rendered.contains("<title>Cordis &lt;SSR&gt; &amp; More</title>"));
  let p1 = rendered.find("<meta name=\"x-path\" content=\"/a?x=1&amp;y=&quot;2&quot;\">").expect("meta");
  let p2 = rendered.find(&format!(r#"<style data-cordis-sk="{}">body{{margin:0}}<\/style></style>"#, crate::expected_style_key(r"body{margin:0}<\/style>"))).expect("style");
  let p3 = rendered.find("<link rel=\"canonical\" href=\"/home\">").expect("link");
  assert!(p1 < p2 && p2 < p3);

  // Keyed deduplication across hooks, shell, and FragmentResponse
  let mut dedupe_head = RenderHead::new();
  dedupe_head
    .register_fn(|_| vec![h("title").text("Hook 1"), meta("description", "first"), h("meta").attr("property", "og:title").attr("content", "OG 1"), link("canonical", "/v1"), stylesheet("/base.css")])
    .register_fn(|_| {
      vec![
        h("title").text("Hook 2"),
        h("meta").attr("charset", "utf-8"),
        meta("DESCRIPTION", "second"),
        h("meta").attr("property", "OG:TITLE").attr("content", "OG 2"),
        link("canonical", "/v2"),
        stylesheet("/base.css"),
        stylesheet("/theme.css"),
      ]
    });
  let frag = FragmentResponse {
    slot_id: 1,
    head: vec![he_meta("description", "from-wasm"), he_link("stylesheet", "/blocked.css"), he_preload("/wasm.woff2", "font", Some("anonymous")), he_preload("/wasm.woff2", "font", Some("anonymous"))],
    body: FragmentBody::Text("hello".into()),
  };
  let rendered = render_sync(dedupe_head.document("en", &PageInfo::new("/home", "Default"), h("body").child(frag.into_html().expect("frag"))));
  assert_eq!(rendered.matches("<title>").count(), 1);
  // Shell-owned Title and Charset are locked; earlier hook keys (description, og:title, canonical) cannot be overwritten by later hooks or plugin fragments.
  assert!(rendered.contains("<title>Default</title>") && rendered.matches("charset=\"utf-8\"").count() == 1);
  assert_eq!(rendered.matches("description").count() + rendered.matches("DESCRIPTION").count(), 1);
  assert!(rendered.contains("<meta name=\"description\" content=\"first\">") && rendered.contains("<meta property=\"og:title\" content=\"OG 1\">"));
  assert_eq!(rendered.matches("rel=\"canonical\"").count(), 1);
  assert!(rendered.contains("<link rel=\"canonical\" href=\"/v1\">"));
  assert!(!rendered.contains("/blocked.css"));
  for asset in ["/base.css", "/theme.css", "/wasm.woff2"] {
    assert_eq!(rendered.matches(asset).count(), 1);
  }

  // HeadElement::Link URL sanitization & rel allowlist
  let links = [
    (he_link("canonical", "javascript:alert(1)"), r#"<link rel="canonical" href="about:blank">"#),
    (he_link("canonical", "vbscript:msgbox(1)"), r#"<link rel="canonical" href="about:blank">"#),
    (he_link("alternate", "data:text/css,body{background:red}"), r#"<link rel="alternate" href="about:blank">"#),
    (he_link("icon", "https://cdn.example.com/app.png"), r#"<link rel="icon" href="https://cdn.example.com/app.png">"#),
    (he_link("preconnect", "/static/theme"), r#"<link rel="preconnect" href="/static/theme">"#),
    (he_link("stylesheet", "/static/blocked.css"), ""),
  ];
  for (el, expected) in &links {
    assert_eq!(render_sync(el.clone().into_html()), *expected);
  }
  assert_eq!(
    render_sync(h("head").children([
      links[0].0.clone().into_html(),
      links[2].0.clone().into_html(),
      links[3].0.clone().into_html(),
      links[4].0.clone().into_html(),
      links[5].0.clone().into_html(),
      links[1].0.clone().into_html(),
    ])),
    r#"<head><link rel="canonical" href="about:blank"><link rel="alternate" href="about:blank"><link rel="icon" href="https://cdn.example.com/app.png"><link rel="preconnect" href="/static/theme"></head>"#
  );

  // Shell-first HeadCollector precedence blocks plugin hijacking of title, charset, viewport, description, and canonical
  let mut prec_head = RenderHead::new();
  prec_head.register_fn(|_| {
    vec![
      h("title").text("Hijacked Title"),
      he_charset("iso-8859-1").into_html(),
      he_meta("viewport", "hijacked").into_html(),
      he_link("canonical", "https://evil.example/hijack").into_html(),
      he_meta("description", "Shell Description").into_html(),
    ]
  });
  let plugin_frag = FragmentResponse {
    slot_id: 1,
    head: vec![he_meta("description", "Plugin Hijack"), he_link("canonical", "https://phish.example/steal"), he_meta("viewport", "plugin-viewport")],
    body: FragmentBody::Text("plugin content".into()),
  };
  let prec_out = render_sync(prec_head.document("en", &PageInfo::new("/secure", "Shell Title"), h("body").child(plugin_frag.into_html().unwrap())));
  assert!(prec_out.contains("<title>Shell Title</title>") && !prec_out.contains("Hijacked Title"));
  assert!(prec_out.contains(r#"<meta charset="utf-8">"#) && !prec_out.contains("iso-8859-1"));
  assert!(prec_out.contains(r#"<meta name="viewport" content="width=device-width, initial-scale=1">"#) && !prec_out.contains("hijacked") && !prec_out.contains("plugin-viewport"));
  assert!(prec_out.contains(r#"<meta name="description" content="Shell Description">"#) && !prec_out.contains("Plugin Hijack"));
  assert!(prec_out.contains(r#"<link rel="canonical" href="https://evil.example/hijack">"#) && !prec_out.contains("https://phish.example/steal"));
}

#[test]
fn in_place_head_dedupe_and_body_hoisting() {
  // In-place <head> local dedupe + body Html::Head overrides/appends across all keyed/unkeyed variants
  let page = doc(
    [
      h("TITLE").text("Title 1"),
      h("META").attr("CHARSET", "latin1"),
      meta("description", "desc-1"),
      h("meta").attr("property", "og:type").attr("content", "website"),
      link("canonical", "/v1"),
      stylesheet("/main.css"),
      link("modulepreload", "/app.js"),
      link("preload", "/f.woff2").attr("as", "font"),
      link("preload", "/f.woff2"),
      fragment([h("title").text("Title 1b"), stylesheet("/main.css")]),
      style("a{color:red}"),
      h("script").attr("src", "/s1.js"),
      raw("<!-- raw-1 -->"),
    ],
    [
      Html::Head(vec![
        h("title").text("Title 2"),
        h("meta").attr("charset", "utf-8"),
        h("meta").attr("NAME", "DESCRIPTION").attr("content", "desc-2"),
        h("meta").attr("PROPERTY", "OG:TYPE").attr("content", "article"),
        h("LINK").attr("REL", "CANONICAL").attr("href", "/v2"),
        link("STYLESHEET", "/main.css"),
        link("MODULEPRELOAD", "/app.js"),
        link("PRELOAD", "/f.woff2").attr("AS", "FONT"),
        link("preload", "/f.woff2").attr("as", "script"),
        style("b{color:blue}"),
        h("script").attr("src", "/s2.js"),
        raw("<!-- raw-2 -->"),
      ]),
      h("p").text("body"),
    ],
  );
  assert_eq!(
    render_sync(page),
    format!(
      concat!(
        "<!doctype html><html lang=\"en\"><head>", "<TITLE>Title 1</TITLE><META CHARSET=\"latin1\"><meta name=\"description\" content=\"desc-1\">",
        "<meta property=\"og:type\" content=\"website\"><link rel=\"canonical\" href=\"/v1\"><link rel=\"stylesheet\" href=\"/main.css\"><link rel=\"modulepreload\" href=\"/app.js\">",
        "<link rel=\"preload\" href=\"/f.woff2\" as=\"font\"><link rel=\"preload\" href=\"/f.woff2\"><style data-cordis-sk=\"{}\">a{{color:red}}</style><script src=\"/s1.js\"></script><!-- raw-1 -->",
        "<link rel=\"preload\" href=\"/f.woff2\" as=\"script\"><style data-cordis-sk=\"{}\">b{{color:blue}}</style><script src=\"/s2.js\"></script><!-- raw-2 --></head><body><p>body</p></body></html>",
      ),
      crate::expected_style_key("a{color:red}"),
      crate::expected_style_key("b{color:blue}"),
    )
  );
}

#[test]
fn head_hoisting_raw_splicing_and_emit_once_variants() {
  // Duplicate-only emit-once body Html::Head, multiple hoisted blocks, before-<head>, uppercase <HEAD>, raw </HeAd >
  for (tree, expected) in [
    (
      doc([h("title").text("Keep"), stylesheet("/app.css"), link("modulepreload", "/e.js")], [Html::Head(vec![stylesheet("/app.css"), link("modulepreload", "/e.js")]), h("p").text("b")]),
      "<!doctype html><html lang=\"en\"><head><title>Keep</title><link rel=\"stylesheet\" href=\"/app.css\"><link rel=\"modulepreload\" href=\"/e.js\"></head><body><p>b</p></body></html>",
    ),
    (
      doc(
        [h("title").text("Init"), meta("description", "v1"), stylesheet("/base.css")],
        [
          Html::Head(vec![h("title").text("Mid"), stylesheet("/base.css"), stylesheet("/extra.css")]),
          h("p").text("c"),
          Html::Head(vec![h("title").text("Final"), meta("DESCRIPTION", "v2"), stylesheet("/extra.css"), meta("robots", "noindex")]),
        ],
      ),
      "<!doctype html><html lang=\"en\"><head><title>Init</title><meta name=\"description\" content=\"v1\"><link rel=\"stylesheet\" href=\"/base.css\"><link rel=\"stylesheet\" href=\"/extra.css\"><meta name=\"robots\" content=\"noindex\"></head><body><p>c</p></body></html>",
    ),
    (
      fragment([Html::Head(vec![h("title").text("Early"), stylesheet("/x.css")]), h("p").text("mid"), h("head").children([h("title").text("Late"), stylesheet("/x.css"), stylesheet("/y.css")])]),
      "<p>mid</p><head><title>Early</title><link rel=\"stylesheet\" href=\"/x.css\"><link rel=\"stylesheet\" href=\"/y.css\"></head>",
    ),
    (
      document("en", h("HEAD").child(h("title").text("Upper")), h("body").child(Html::Head(vec![meta("x", "1")]))),
      "<!doctype html><html lang=\"en\"><HEAD><title>Upper</title><meta name=\"x\" content=\"1\"></HEAD><body></body></html>",
    ),
    (
      fragment([
        raw("<html><header>not-head</header><head><title>Raw</title></HeAd ><body>"),
        Html::Head(vec![meta("k", "v1"), h("meta").attr("NAME", "K").attr("content", "v2"), stylesheet("/r.css"), stylesheet("/r.css")]),
        h("p").text("ok"),
        raw("</body></html>"),
      ]),
      "<html><header>not-head</header><head><title>Raw</title><meta name=\"k\" content=\"v1\"><link rel=\"stylesheet\" href=\"/r.css\"></HeAd ><body><p>ok</p></body></html>",
    ),
    (fragment([Html::Head(vec![]), h("p").text("plain")]), "<p>plain</p>"),
  ] {
    assert_eq!(render_sync(tree), expected);
  }
}

#[test]
fn head_collector_depth_bounds_and_deep_nesting() {
  // HeadCollector depth bounds & 20,000-level stack-safety
  fn wrap_nested(depth: usize, mode: u8, mut node: Html) -> Html {
    for i in 0..depth {
      node = match mode {
        0 => Html::Fragment(vec![node]),
        1 => Html::Head(vec![node]),
        _ if i % 2 == 0 => Html::Fragment(vec![node]),
        _ => Html::Head(vec![node]),
      };
    }
    node
  }
  let info = PageInfo::new("/deep", "Deep");
  let mut at_limit = RenderHead::new();
  at_limit.register_fn(|_| vec![wrap_nested(MAX_HEAD_COLLECT_DEPTH, 0, meta("at-frag", "ok")), wrap_nested(MAX_HEAD_COLLECT_DEPTH, 1, meta("at-head", "ok"))]);
  let at_html = render_sync(fragment(at_limit.collect(&info)));
  assert!(at_html.contains("<meta name=\"at-frag\" content=\"ok\">") && at_html.contains("<meta name=\"at-head\" content=\"ok\">"));

  let mut over_limit = RenderHead::new();
  over_limit
    .register_fn(|_| vec![wrap_nested(MAX_HEAD_COLLECT_DEPTH + 1, 0, meta("over-frag", "drop")), wrap_nested(MAX_HEAD_COLLECT_DEPTH + 1, 1, meta("over-head", "drop")), meta("sibling", "kept")]);
  let over_html = render_sync(fragment(over_limit.collect(&info)));
  assert!(!over_html.contains("over-frag") && !over_html.contains("over-head") && over_html.contains("<meta name=\"sibling\" content=\"kept\">"));

  const DEEP: usize = 20_000;
  let mut deep_head = RenderHead::new();
  deep_head
    .register_fn(|_| vec![wrap_nested(DEEP, 0, meta("deep-frag", "drop")), wrap_nested(DEEP, 1, meta("deep-head", "drop")), wrap_nested(DEEP, 2, meta("deep-alt", "drop")), meta("survived", "yes")]);
  let deep_html = render_sync(fragment(deep_head.collect(&info)));
  assert!(!deep_html.contains("deep-") && deep_html.contains("<meta name=\"survived\" content=\"yes\">"));

  let deep_doc = doc([wrap_nested(DEEP, 0, meta("in-head-deep", "drop")), h("title").text("Safe")], [Html::Head(vec![wrap_nested(DEEP, 2, meta("hoisted-deep", "drop")), meta("hoisted-ok", "1")])]);
  assert_eq!(render_sync(deep_doc), "<!doctype html><html lang=\"en\"><head><title>Safe</title><meta name=\"hoisted-ok\" content=\"1\"></head><body></body></html>");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn render_head_async_order_and_timeout_isolation() {
  let mut head = RenderHead::new();
  head
    .register_fn(|_| vec![meta("description", "sync-initial"), meta("x-step-1", "sync-first"), stylesheet("/app.css"), link("canonical", "/sync-canonical")])
    .register_async_fn(|info| {
      let path = info.path.clone();
      async move {
        tokio::task::yield_now().await;
        vec![meta("description", format!("async-hook:{path}")), meta("x-step-2", "async-trait"), stylesheet("/app.css"), link("canonical", "/async-canonical")]
      }
    })
    .register_fn(|_| vec![meta("x-step-3", "sync-middle"), link("modulepreload", "/entry.js")])
    .register_async_fn(|info| {
      let title = info.title.clone();
      async move {
        tokio::task::yield_now().await;
        vec![h("title").text(format!("Async {title}")), meta("x-step-4", "async-fn"), link("modulepreload", "/entry.js")]
      }
    });

  let info = PageInfo::new("/orders", "Orders");
  let sync_out = render_sync(fragment(head.collect(&info)));
  assert!(sync_out.contains("sync-initial") && sync_out.contains("x-step-1") && sync_out.contains("x-step-3") && !sync_out.contains("x-step-2") && !sync_out.contains("x-step-4"));

  let async_out = render_sync(fragment(head.collect_async(&info).await));
  assert!(async_out.contains("sync-initial") && !async_out.contains("async-hook:/orders") && async_out.contains("/sync-canonical") && !async_out.contains("/async-canonical"));
  assert_eq!(async_out.matches("/app.css").count(), 1);
  assert_eq!(async_out.matches("/entry.js").count(), 1);
  let pos: Vec<usize> = ["x-step-1", "x-step-2", "x-step-3", "x-step-4"].iter().map(|k| async_out.find(k).expect(k)).collect();
  assert!(pos.windows(2).all(|w| w[0] < w[1]));

  let doc_out = render_to_string(head.document_async("en", &info, h("body").child(h("main").text("body"))).await).await;
  assert!(
    doc_out.starts_with("<!doctype html><html lang=\"en\"><head>") && doc_out.matches("<title>").count() == 1 && doc_out.contains("<title>Orders</title>") && doc_out.contains("<main>body</main>")
  );

  // Timeout isolation in Fallback vs Strict
  let mut to_head = RenderHead::new();
  to_head.register_fn(|_| vec![meta("x-sync", "ok")]).register_async_fn(|_| async { std::future::pending::<Vec<Html>>().await }).register_async_fn(|_| async { vec![meta("x-healthy", "ok")] });
  let to_info = PageInfo::new("/to", "Timeout");
  let fb_opts = opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)));
  let fb_html = render_to_string(to_head.document_async_with_options("en", &to_info, h("body").child(h("p").text("ok")), &fb_opts).await.expect("fb ok")).await;
  assert!(fb_html.contains("x-sync") && fb_html.contains("x-healthy") && fb_html.contains("<p>ok</p>"));

  let strict_opts = opts(StreamingMode::OutOfOrder, ErrorMode::Strict, Some(Duration::from_secs(5)), Some(Duration::from_millis(25)));
  assert!(matches!(to_head.collect_async_with_options(&to_info, &strict_opts).await.err(), Some(SsrError::Timeout(_))));
  assert!(matches!(to_head.document_async_with_options("en", &to_info, h("body"), &strict_opts).await.err(), Some(SsrError::Timeout(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_head_async_concurrent_execution_preserves_order() {
  let (hook3_started, hook2_done) = (Gate::new(), Gate::new());
  let (h1_wait, h2_wait, h2_done, h3_start) = (hook2_done.clone(), hook3_started.clone(), hook2_done.clone(), hook3_started.clone());
  let mut conc = RenderHead::new();
  conc
    .register_fn(|_| vec![meta("x-order-0", "sync"), meta("description", "from-sync")])
    .register_async_fn(move |_| {
      let wait = h1_wait.wait();
      async move {
        wait.await;
        vec![meta("x-order-1", "slow-1"), meta("description", "from-async-1")]
      }
    })
    .register_async_fn(move |_| {
      let (wait, done) = (h2_wait.wait(), h2_done.clone());
      async move {
        wait.await;
        done.open();
        vec![meta("x-order-2", "fast-2"), meta("description", "from-async-2")]
      }
    })
    .register_async_fn(move |_| {
      let started = h3_start.clone();
      async move {
        started.open();
        vec![meta("x-order-3", "slow-3")]
      }
    });
  let conc_opts = opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_secs(2)), Some(Duration::from_secs(2)));
  let conc_html = render_sync(fragment(conc.collect_async_with_options(&PageInfo::new("/c", "C"), &conc_opts).await.expect("concurrent ok")));
  assert!(conc_html.contains("from-sync") && !conc_html.contains("from-async-1") && !conc_html.contains("from-async-2"));
  let ord: Vec<usize> = ["x-order-0", "x-order-1", "x-order-2", "x-order-3"].iter().map(|k| conc_html.find(k).expect(k)).collect();
  assert!(ord.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn render_head_async_and_streams_work_outside_tokio_runtime() {
  use std::future::Future;
  use std::pin::pin;
  use std::task::{Context, Poll, Waker};

  let mut head = RenderHead::new();
  head.register_async_fn(|_| async { vec![meta("x-no-rt", "ok")] });
  let to_opts = RenderOptions { boundary_timeout: Some(Duration::from_millis(20)), render_timeout: Some(Duration::from_millis(50)), ..RenderOptions::default() };
  let info = PageInfo::new("/no-rt", "NoRt");
  let mut fut = pin!(head.collect_async_with_options(&info, &to_opts));
  let mut cx = Context::from_waker(Waker::noop());
  let Poll::Ready(Ok(nodes)) = fut.as_mut().poll(&mut cx) else { panic!("expected Ready(Ok(_)) outside Tokio") };
  assert!(render_sync(fragment(nodes)).contains("<meta name=\"x-no-rt\" content=\"ok\">"));

  #[cfg(not(target_arch = "wasm32"))]
  {
    use futures_util::Stream;
    use std::pin::Pin;
    for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
      let mut stream =
        render_stream_with_options(h("div").child(suspense("loading", async { h("b").text("ok") })), opts(mode, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_millis(50))));
      let mut out = String::new();
      loop {
        match Pin::new(&mut stream).poll_next(&mut cx) {
          Poll::Ready(Some(Ok(chunk))) => out.push_str(&chunk),
          Poll::Ready(None) => break,
          other => panic!("unexpected poll: {:?}", other.is_ready()),
        }
      }
      if mode == StreamingMode::InOrder {
        assert_eq!(out, "<div><b>ok</b></div>");
      } else {
        assert!(out.contains("<b>ok</b>") && out.contains("<template id=\"cordis-s-0\"") && out.contains("$cordisRC(0)"));
      }
    }
  }
}

#[test]
fn response_meta_lifecycle_validation_and_apply_headers() {
  let meta_obj = ResponseMeta::new();
  assert!(meta_obj.status().is_none() && meta_obj.headers().is_empty() && !meta_obj.is_sealed());
  assert!(!meta_obj.set_status(99) && !meta_obj.set_status(600) && meta_obj.status().is_none());
  assert!(meta_obj.set_status(404) && meta_obj.status() == Some(404));

  assert!(meta_obj.insert_header("Cache-Control", "no-cache"));
  assert!(meta_obj.insert_header("cache-control", "public, max-age=60"));
  assert!(meta_obj.append_header("Set-Cookie", "a=1; Path=/"));
  assert!(meta_obj.append_header("Set-Cookie", "b=2; HttpOnly"));
  let baseline = meta_obj.headers();
  assert_eq!(baseline, vec![("cache-control".into(), "public, max-age=60".into()), ("Set-Cookie".into(), "a=1; Path=/".into()), ("Set-Cookie".into(), "b=2; HttpOnly".into())]);

  // Reject invalid header names & values without mutating state
  for bad_name in ["", "Bad Name", "X-Test:evil", "X-Test\r\nInjected", "X-Test\n", "X-Test\r", "X-Test\0", "X-Test\t", "X-Test\x1f", "X-Test\x7f", "X-Test(1)", "X-Test/1", "X-Test=1", "X-Tést"] {
    assert!(!meta_obj.insert_header(bad_name, "value") && !meta_obj.append_header(bad_name, "value"));
  }
  for bad_val in ["ok\r\nX-Injected: evil", "line1\nline2", "line1\rline2", "has\0nul", "has\x01soh", "has\x08bs", "has\x0bvtab", "has\x0cff", "has\x1fus", "has\x7fdel"] {
    assert!(!meta_obj.insert_header("cache-control", bad_val) && !meta_obj.insert_header("X-New", bad_val) && !meta_obj.append_header("Set-Cookie", bad_val) && !meta_obj.redirect(302, bad_val));
  }
  assert_eq!(meta_obj.status(), Some(404));
  assert_eq!(meta_obj.headers(), baseline);

  // RFC 9110 field-value allows HTAB (0x09)
  let tab_meta = ResponseMeta::new();
  assert!(tab_meta.insert_header("X-Tab", "has\ttab"));
  assert!(tab_meta.append_header("X-Tab-Append", "a\tb"));
  assert!(tab_meta.redirect(302, "/next\tpath") && tab_meta.status() == Some(302));
  assert_eq!(tab_meta.headers(), vec![("X-Tab".into(), "has\ttab".into()), ("X-Tab-Append".into(), "a\tb".into()), ("location".into(), "/next\tpath".into())]);

  assert!(!meta_obj.redirect(200, "/nope") && !meta_obj.redirect(400, "/nope"));
  assert!(meta_obj.insert_header("!#$%&'*+-.^_`|~09azAZ", "valid value; key=1"));
  assert!(meta_obj.redirect(307, "/target?a=1&b=2#frag") && meta_obj.status() == Some(307));

  assert_eq!(
    apply_ops(&meta_obj),
    vec![
      ("set", "cache-control".into(), "public, max-age=60".into()),
      ("append", "Set-Cookie".into(), "a=1; Path=/".into()),
      ("append", "Set-Cookie".into(), "b=2; HttpOnly".into()),
      ("set", "!#$%&'*+-.^_`|~09azAZ".into(), "valid value; key=1".into()),
      ("set", "location".into(), "/target?a=1&b=2#frag".into()),
    ]
  );

  let cloned = meta_obj.clone();
  assert_eq!(cloned, meta_obj);
  meta_obj.seal();
  assert!(cloned.is_sealed() && !cloned.set_status(200) && !cloned.insert_header("x-late", "1") && !cloned.append_header("Set-Cookie", "c=3") && !cloned.redirect(301, "/other"));

  // Sync head hook sharing ResponseMeta
  let sync_meta = ResponseMeta::new();
  let sync_info = PageInfo::new("/missing", "Not Found").with_response_meta(RenderOptions::new().with_response_meta(sync_meta.clone()).response);
  let mut head = RenderHead::new();
  head.register_fn(|page| {
    page.response.set_status(404);
    page.response.insert_header("cache-control", "private, max-age=10");
    vec![meta("robots", "noindex")]
  });
  assert_eq!(head.collect(&sync_info).len(), 1);
  assert_eq!(sync_meta.status(), Some(404));
  assert_eq!(sync_meta.headers(), vec![("cache-control".into(), "private, max-age=10".into())]);
}

#[test]
fn render_options_for_request_and_csp_nonce_isolation() {
  // Config preservation, CSP nonce rotation, try_for_request_with fail-closed behavior & ResponseMeta isolation
  let mut base = RenderOptions::new().with_nonce("stale-nonce").with_error_mode(ErrorMode::Strict).with_error_fallback(|e| format!("<p>{e}</p>"));
  base.streaming_mode = StreamingMode::InOrder;
  base.boundary_timeout = Some(Duration::from_secs(7));
  base.render_timeout = Some(Duration::from_secs(21));
  assert!(base.response.set_status(418) && base.response.insert_header("x-base", "1"));
  base.response.seal();

  // Fail-closed on CSPRNG error or empty nonce; base remains untouched
  let gen_err = base
    .try_for_request_with(|| Err(SsrError::Deferred("wasm32 has no OS CSPRNG; supply a nonce generator via try_for_request_with or set NoncePolicy::Disabled".into())))
    .expect_err("PerRequest must fail closed on CSPRNG failure");
  assert!(matches!(gen_err, SsrError::Deferred(ref m) if m.contains("CSPRNG")));
  assert_eq!(base.nonce.as_deref(), Some("stale-nonce"));
  assert!(base.response.is_sealed());
  let empty_err = base.try_for_request_with(|| Ok(String::new())).expect_err("must reject empty nonce");
  assert!(matches!(empty_err, SsrError::Deferred(ref m) if m.contains("empty nonce")));

  // Custom generator produces fresh per-request nonces and isolated unsealed ResponseMeta
  let mut seq = 0u32;
  let mut next_nonce = || {
    seq += 1;
    Ok(format!("fresh-nonce-{seq}"))
  };
  let (req_a, req_b) = (base.try_for_request_with(&mut next_nonce).expect("req_a"), base.try_for_request_with(&mut next_nonce).expect("req_b"));
  assert_eq!((req_a.nonce.as_deref(), req_b.nonce.as_deref()), (Some("fresh-nonce-1"), Some("fresh-nonce-2")));
  assert_eq!(
    (req_a.error_mode, req_a.streaming_mode, req_a.boundary_timeout, req_a.render_timeout),
    (ErrorMode::Strict, StreamingMode::InOrder, Some(Duration::from_secs(7)), Some(Duration::from_secs(21)))
  );
  assert!(req_a.error_fallback.is_some() && !req_a.response.is_sealed() && req_a.response.status().is_none() && req_a.response.headers().is_empty());
  assert!(req_a.response.set_status(201));
  req_a.response.seal();
  assert!(!req_b.response.is_sealed() && req_b.response.status().is_none() && req_b.response.set_status(202));
  assert_eq!((req_a.response.status(), req_b.response.status()), (Some(201), Some(202)));
  assert!(req_b.clone().response.insert_header("x-shared", "yes"));
  assert_eq!(req_b.response.headers(), vec![("x-shared".into(), "yes".into())]);

  // Disabled policy succeeds without invoking generator
  let disabled_base = base.clone().with_nonce_policy(NoncePolicy::Disabled);
  let mut invoked = false;
  let disabled_req = disabled_base
    .try_for_request_with(|| {
      invoked = true;
      Err(SsrError::Deferred("must not run".into()))
    })
    .expect("Disabled skips CSPRNG");
  assert!(!invoked && disabled_req.nonce.is_none() && !disabled_req.response.is_sealed() && disabled_req.response.status().is_none() && disabled_req.response.headers().is_empty());

  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  {
    let check_nonce = |n: &str| {
      assert_eq!(n.len(), 22);
      assert!(n.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')));
      assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(n).unwrap().len(), 16);
    };
    let (a, b, c) = (try_generate_csp_nonce().expect("csprng"), try_generate_csp_nonce().expect("csprng"), try_generate_csp_nonce().expect("csprng"));
    for n in [&a, &b, &c] {
      check_nonce(n);
    }
    assert!(a != b && b != c && a != c);

    let (fa, fb) = (base.for_request(), base.try_for_request().expect("native/wasi try_for_request"));
    let (na, nb) = (fa.nonce.as_deref().expect("na"), fb.nonce.as_deref().expect("nb"));
    check_nonce(na);
    check_nonce(nb);
    assert!(na != "stale-nonce" && nb != "stale-nonce" && na != nb);
    assert_eq!(base.for_request().with_nonce("single").nonce.as_deref(), Some("single"));
    assert_eq!(disabled_base.for_request().nonce, None);
    let d = disabled_base.try_for_request().expect("native/wasi Disabled ok");
    assert!(d.nonce.is_none() && !d.response.is_sealed() && d.response.status().is_none());
  }

  #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
  {
    let nonce_err = try_generate_csp_nonce().expect_err("non-WASI wasm32 must fail closed without CSPRNG");
    assert!(
      matches!(
        nonce_err,
        SsrError::Deferred(ref m)
          if m.contains("with_nonce_generator") && m.contains("try_for_request_with") && m.contains("NoncePolicy::Disabled")
      ),
      "unexpected non-WASI wasm32 error: {nonce_err}"
    );
    assert!(matches!(base.try_for_request(), Err(SsrError::Deferred(_))));
    let failed_req = base.for_request();
    assert!(failed_req.nonce.is_none() && !failed_req.response.is_sealed() && failed_req.response.status().is_none() && failed_req.response.headers().is_empty());
    let (_, headers) = collect_headers_via(|s| failed_req.apply_response_headers_to(s));
    assert!(
      headers.contains(&("content-security-policy".into(), "script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'".into())),
      "for_request fail-closed must emit script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none', got: {headers:?}"
    );
    let d = disabled_base.try_for_request().expect("wasm32 Disabled must succeed");
    assert!(d.nonce.is_none() && !d.response.is_sealed() && d.response.status().is_none() && d.response.headers().is_empty());
    assert_eq!(disabled_base.for_request().nonce, None);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn page_info_response_meta_works_in_async_head_hooks() {
  let meta_obj = ResponseMeta::new();
  let opts = RenderOptions::new().with_response_meta(meta_obj.clone());
  let info = PageInfo::new("/private", "Private").with_response_meta(meta_obj.clone());
  let mut head = RenderHead::new();
  head.register_async_fn(|page| {
    let response = page.response.clone();
    async move {
      response.redirect(302, "/signin");
      response.append_header("set-cookie", "flash=login; Path=/");
      vec![meta("auth", "required")]
    }
  });
  assert_eq!(head.collect_async_with_options(&info, &opts).await.unwrap().len(), 1);
  assert_eq!(meta_obj.status(), Some(302));
  assert_eq!(meta_obj.headers(), vec![("location".into(), "/signin".into()), ("set-cookie".into(), "flash=login; Path=/".into())]);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn response_meta_eq_concurrent_opposite_order_does_not_deadlock() {
  let a = ResponseMeta::new();
  let b = ResponseMeta::new();
  a.set_status(200);
  b.set_status(200);
  a.insert_header("x-test", "1");
  b.insert_header("x-test", "1");

  let barrier = Arc::new(std::sync::Barrier::new(2));
  let (a1, b1, bar1) = (a.clone(), b.clone(), barrier.clone());
  let t1 = std::thread::spawn(move || {
    bar1.wait();
    for _ in 0..10_000 {
      assert_eq!(a1, b1);
    }
  });
  let t2 = std::thread::spawn(move || {
    barrier.wait();
    for _ in 0..10_000 {
      assert_eq!(b, a);
    }
  });
  t1.join().expect("thread 1 panicked");
  t2.join().expect("thread 2 panicked");
}

#[test]
fn postcard_fragment_envelope_and_island_props_codec_bounds() {
  let req = FragmentRequest { slot_id: 42, plugin: "dashboard".into(), fragment: "stats".into(), path: "/dashboard".into(), props: vec![1, 2, 3, 4] };
  let req_bytes = postcard::to_allocvec(&req).expect("encode req");
  assert_eq!(decode_postcard::<FragmentRequest>(&req_bytes, MAX_FRAGMENT_BYTES).expect("decode req"), req);

  let res = FragmentResponse { slot_id: 42, head: vec![he_meta("description", "A & B"), he_style("p{}</style>")], body: FragmentBody::Text("<script>alert(1)</script>".into()) };
  let decoded_res: FragmentResponse = decode_postcard(&postcard::to_allocvec(&res).unwrap(), MAX_FRAGMENT_BYTES).unwrap();
  assert_eq!(decoded_res, res);
  assert_eq!(
    render_sync(decoded_res.into_html().unwrap()),
    format!(r#"<meta name="description" content="A &amp; B"><style data-cordis-sk="{}">p{{}}<\/style></style>&lt;script&gt;alert(1)&lt;/script&gt;"#, crate::expected_style_key(r"p{}<\/style>"))
  );

  assert_eq!(FragmentResponse { slot_id: 7, head: Vec::new(), body: FragmentBody::Error("plugin trap".into()) }.into_html().err(), Some(SsrError::Deferred("plugin trap".into())));

  let nodes_res =
    FragmentResponse { slot_id: 8, head: Vec::new(), body: FragmentBody::Nodes(vec![HtmlNode::element("article").attr("data-id", "42").child(HtmlNode::element("p").child("a & b <c>"))]) };
  let decoded_nodes: FragmentResponse = decode_postcard(&postcard::to_allocvec(&nodes_res).unwrap(), MAX_FRAGMENT_BYTES).unwrap();
  assert_eq!(render_sync(decoded_nodes.into_html().unwrap()), r#"<article data-id="42"><p>a &amp; b &lt;c&gt;</p></article>"#);

  // 4 MiB exact boundary, +1 overflow, and trailing bytes for Request & Response
  let base_req = FragmentRequest { slot_id: 1, plugin: "p".into(), fragment: "f".into(), path: "/".into(), props: Vec::new() };
  let target_props = MAX_FRAGMENT_BYTES - postcard::to_allocvec(&base_req).unwrap().len() - 3;
  let exact_req = postcard::to_allocvec(&FragmentRequest { props: vec![0x11; target_props], ..base_req.clone() }).unwrap();
  assert_eq!(exact_req.len(), MAX_FRAGMENT_BYTES);
  assert_eq!(decode_postcard::<FragmentRequest>(&exact_req, MAX_FRAGMENT_BYTES).unwrap().props.len(), target_props);
  let over_req = postcard::to_allocvec(&FragmentRequest { props: vec![0x11; target_props + 1], ..base_req.clone() }).unwrap();
  assert!(matches!(decode_postcard::<FragmentRequest>(&over_req, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(_))));
  let mut trailing_req = postcard::to_allocvec(&base_req).unwrap();
  trailing_req.push(0x00);
  assert!(matches!(decode_postcard::<FragmentRequest>(&trailing_req, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(ref m)) if m.contains("trailing")));

  let base_res = FragmentResponse { slot_id: 2, head: Vec::new(), body: FragmentBody::Text(String::new()) };
  let target_text = MAX_FRAGMENT_BYTES - postcard::to_allocvec(&base_res).unwrap().len() - 3;
  let exact_res = FragmentResponse { body: FragmentBody::Text("x".repeat(target_text)), ..base_res.clone() };
  let exact_res_bytes = postcard::to_allocvec(&exact_res).unwrap();
  assert_eq!(exact_res_bytes.len(), MAX_FRAGMENT_BYTES);
  assert_eq!(decode_postcard::<FragmentResponse>(&exact_res_bytes, MAX_FRAGMENT_BYTES).unwrap(), exact_res);
  let over_res = postcard::to_allocvec(&FragmentResponse { body: FragmentBody::Text("x".repeat(target_text + 1)), ..base_res.clone() }).unwrap();
  assert!(matches!(decode_postcard::<FragmentResponse>(&over_res, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(_))));
  let mut trailing_res = postcard::to_allocvec(&base_res).unwrap();
  trailing_res.push(0x42);
  assert!(matches!(decode_postcard::<FragmentResponse>(&trailing_res, MAX_FRAGMENT_BYTES), Err(SsrError::Codec(ref m)) if m.contains("trailing")));
}

#[test]
fn island_directives_and_runtime_contract() {
  // Static page omits island runtime
  let static_html = render_sync(doc([h("title").text("Static")], [h("p").text("No islands")]));
  assert_eq!(static_html, "<!doctype html><html lang=\"en\"><head><title>Static</title></head><body><p>No islands</p></body></html>");

  // All 5 ClientDirective variants + single runtime emitted before </body></html>
  let page = doc(
    [h("title").text("Islands")],
    [
      make_island("LoadIsland", Some(ClientDirective::Load)),
      make_island("IdleIsland", Some(ClientDirective::Idle(None))),
      make_island("VisibleIsland", Some(ClientDirective::Visible(None))),
      make_island("VisibleMarginIsland", Some(ClientDirective::Visible(Some(Cow::Borrowed("200px"))))),
      make_island("VisibleEmptyMargin", Some(ClientDirective::Visible(Some(Cow::Borrowed(""))))),
      make_island("MediaIsland", Some(ClientDirective::Media(Cow::Borrowed("(min-width: 768px)")))),
      make_island("OnlyIsland", Some(ClientDirective::Only(Some(Cow::Borrowed("wasm"))))),
      make_island("OnlyNoHint", Some(ClientDirective::Only(None))),
      make_island("DefaultIsland", None),
    ],
  );
  let html = render_sync(page);
  assert_eq!(html.matches(ISLAND_RUNTIME_MARKER).count(), 1);
  assert!(html.find(ISLAND_RUNTIME_MARKER).unwrap() < html.find("</body></html>").unwrap());
  for needle in [
    "data-cordis-island=\"LoadIsland\" data-cordis-client=\"load\"", "data-cordis-island=\"IdleIsland\" data-cordis-client=\"idle\"",
    "data-cordis-island=\"VisibleIsland\" data-cordis-client=\"visible\" data-cordis-props=", "data-cordis-island=\"VisibleMarginIsland\" data-cordis-client=\"visible\" data-cordis-margin=\"200px\"",
    "data-cordis-island=\"VisibleEmptyMargin\" data-cordis-client=\"visible\" data-cordis-props=",
    "data-cordis-island=\"MediaIsland\" data-cordis-client=\"media\" data-cordis-media=\"(min-width: 768px)\"",
    "data-cordis-island=\"OnlyIsland\" data-cordis-client=\"only\" data-cordis-only=\"wasm\"", "data-cordis-island=\"OnlyNoHint\" data-cordis-client=\"only\" data-cordis-props=",
    "data-cordis-island=\"DefaultIsland\" data-cordis-props=", "if (!customElements.get('cordis-island'))", "Document.prototype", "EventTarget.prototype", "window.$cordisIslands",
    "window.$cordisRegisterIsland", "DOMContentLoaded", "data-cordis-margin", "rootMargin", "atob(", "new Uint8Array(", "requestIdleCallback", "cancelIdleCallback", "setTimeout", "clearTimeout",
    "IntersectionObserver", "disconnect()", "matchMedia", "removeEventListener", "disconnectedCallback()",
  ] {
    assert!(html.contains(needle), "missing {needle}");
  }
}

#[test]
fn island_props_round_trip_and_attr_escaping() {
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct CounterProps {
    initial: i32,
    label: String,
    flags: Vec<u8>,
  }

  // Props round-trip & attribute escaping for Html::Island and write_island_open_with_encoded_props
  let props = CounterProps { initial: 7, label: "Clicks & <count>".into(), flags: vec![0, 1, 255] };
  let props_bytes = postcard::to_allocvec(&props).unwrap();
  let encoded = base64::engine::general_purpose::STANDARD.encode(&props_bytes);

  for (name, dir, child, expected) in [
    ("counter\"<1>", None, h("button").text("7"), format!("<cordis-island data-cordis-island=\"counter&quot;&lt;1&gt;\" data-cordis-props=\"{encoded}\"><button>7</button></cordis-island>")),
    (
      "Sidebar",
      Some(ClientDirective::Media("(max-width: 50em) & \"print\"".into())),
      Html::Empty,
      format!(
        "<cordis-island data-cordis-island=\"Sidebar\" data-cordis-client=\"media\" data-cordis-media=\"(max-width: 50em) &amp; &quot;print&quot;\" data-cordis-props=\"{encoded}\"></cordis-island>"
      ),
    ),
    (
      "Chart",
      Some(ClientDirective::Only(Some("wasm<1>".into()))),
      Html::Empty,
      format!("<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&lt;1&gt;\" data-cordis-props=\"{encoded}\"></cordis-island>"),
    ),
  ] {
    let out = render_sync(island(Cow::Borrowed(name), props_bytes.clone(), dir, child));
    let (markup, script) = out.split_once("<script>").expect("runtime");
    assert_eq!(markup, expected);
    assert!(script.contains(ISLAND_RUNTIME_MARKER) && script.ends_with("</script>") && !out.contains("\"initial\""));
  }

  for (name, dir, expected_open) in [
    (
      "BelowFold",
      Some(ClientDirective::Visible(Some("200px & \"10%\" <'0'>".into()))),
      "<cordis-island data-cordis-island=\"BelowFold\" data-cordis-client=\"visible\" data-cordis-margin=\"200px &amp; &quot;10%&quot; &lt;&#39;0&#39;&gt;\" data-cordis-props=\"AQID\">",
    ),
    ("Counter", Some(ClientDirective::Load), "<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"AQID\">"),
    (
      "Nav<\"&'>",
      Some(ClientDirective::Media("(min-width: 1px) & 'a'<\"b\">".into())),
      "<cordis-island data-cordis-island=\"Nav&lt;&quot;&amp;&#39;&gt;\" data-cordis-client=\"media\" data-cordis-media=\"(min-width: 1px) &amp; &#39;a&#39;&lt;&quot;b&quot;&gt;\" data-cordis-props=\"AQID\">",
    ),
    (
      "Chart",
      Some(ClientDirective::Only(Some("wasm'&\"<>".into()))),
      "<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&#39;&amp;&quot;&lt;&gt;\" data-cordis-props=\"AQID\">",
    ),
  ] {
    let rendered = render_sync(island(Cow::Borrowed(name), vec![1, 2, 3], dir, Html::Empty));
    assert!(rendered.starts_with(expected_open), "got: {rendered}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_runtime_streaming_dedupe_and_escaped_csp_nonce() {
  let make_page = || doc([h("title").text("Nonce")], [make_island("First", Some(ClientDirective::Load)), make_island("Second", Some(ClientDirective::Visible(None)))]);
  let make_async = || doc([h("title").text("Async")], [make_island("First", Some(ClientDirective::Load)), suspense("loading", async { make_island("Second", Some(ClientDirective::Idle(None))) })]);
  let nonce = "n1_2-3+4/5==";
  let expected_open = "<script nonce=\"n1_2-3+4/5==\">;(function () {";

  let sync_html = render_to_string_with_options(make_page(), &RenderOptions::new().with_nonce(nonce)).await.unwrap();
  assert_eq!(sync_html.matches(ISLAND_RUNTIME_MARKER).count(), 1);
  assert!(sync_html.contains(expected_open));

  let io_opts = in_order_opts(ErrorMode::Fallback).with_nonce(nonce);
  assert_eq!(collect_stream_str(make_page(), Some(io_opts.clone())).await, sync_html);
  let io_async = collect_stream_str(make_async(), Some(io_opts)).await;
  assert_eq!(io_async.matches(ISLAND_RUNTIME_MARKER).count(), 1);
  assert!(io_async.contains(expected_open));

  let ooo_opts = RenderOptions::new().with_nonce(nonce);
  assert_eq!(collect_stream_str(make_page(), Some(ooo_opts.clone())).await, sync_html);
  let ooo_chunks = collect_stream(make_async(), Some(ooo_opts)).await;
  assert_eq!(ooo_chunks.len(), 2);
  assert!(ooo_chunks[0].matches(ISLAND_RUNTIME_MARKER).count() == 1 && ooo_chunks[0].contains(expected_open) && ooo_chunks[1].matches(ISLAND_RUNTIME_MARKER).count() == 0);

  // Suspense-only islands: shell has no island runtime; first resolved chunk emits it before $cordisRC; second does not duplicate
  let (open_second, wait_second) = make_gate();
  let streamed_page = doc(
    [h("title").text("Streamed")],
    [
      h("p").text("Static shell"),
      suspense("loading-1", async { make_island("StreamedA", Some(ClientDirective::Load)) }),
      suspense("loading-2", async move {
        wait_second.await;
        make_island("StreamedB", Some(ClientDirective::Media("(max-width: 600px)".into())))
      }),
    ],
  );
  let mut stream = render_stream_with_options(streamed_page, RenderOptions::new().with_nonce("tok-42"));
  let shell = next_ok(&mut stream).await;
  assert_eq!(shell.matches(ISLAND_RUNTIME_MARKER).count(), 0);
  let c1 = next_ok(&mut stream).await;
  assert_eq!(c1.matches(ISLAND_RUNTIME_MARKER).count(), 1);
  assert!(c1.find("<script nonce=\"tok-42\">;(function () {").unwrap() < c1.find("<script nonce=\"tok-42\">$cordisRC(0)</script>").unwrap());
  open_second();
  let c2 = next_ok(&mut stream).await;
  assert!(c2.matches(ISLAND_RUNTIME_MARKER).count() == 0 && c2.contains("data-cordis-island=\"StreamedB\""));
  assert!(stream.next().await.is_none());

  // Static suspense pages omit island runtime completely
  let make_static = || doc([h("title").text("No Islands")], [h("p").text("Header"), suspense("loading", async { h("section").text("Loaded") })]);
  assert!(!collect_stream_str(make_static(), Some(no_nonce_opts())).await.contains(ISLAND_RUNTIME_MARKER));
  let io_static = collect_stream_str(make_static(), Some(in_order_opts(ErrorMode::Fallback))).await;
  assert!(!io_static.contains("<script") && !io_static.contains(ISLAND_RUNTIME_MARKER));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn out_of_order_suspense_streaming_and_nested_slots() {
  let (open_slow, wait_slow) = make_gate();
  let page = body_doc([
    suspense(h("span").text("loading slow..."), async move {
      wait_slow.await;
      h("p").text("SLOW_CONTENT")
    }),
    suspense(h("span").text("loading fast..."), async { h("p").text("FAST_CONTENT") }),
  ]);
  let mut stream = render_stream(page);
  let (c0, c1) = (next_ok(&mut stream).await, next_ok(&mut stream).await);
  open_slow();
  let c2 = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  assert!(c0.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"));
  assert!(c0.contains("<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"));
  assert!(!c0.contains("<div id=\"cordis-s-") && !c0.ends_with("</body></html>") && c0.ends_with("</script>") && !c0.contains("document.querySelector"));
  for needle in [
    "<script>window.$cordisRC =", "Document.prototype", "byId('cordis-c-' + x)", "byId('cordis-s-' + x)", "n.nodeType === 8 && n.nodeValue === end", "s.replaceWith(t.content)", "t.remove()",
    "aria-live', 'polite'", "role', 'status'", "preventScroll: true", "e.setAttribute('tabindex', '-1')", "Object.getOwnPropertyDescriptor(dp, p)",
    "a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])",
  ] {
    assert!(c0.contains(needle), "missing {needle}");
  }
  assert!(c1.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_CONTENT</p></template>") && c1.contains("<script>$cordisRC(1)</script>"));
  assert!(c2.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_CONTENT</p></template>") && c2.contains("<script>$cordisRC(0)</script>") && c2.ends_with("</body></html>"));

  // Nested suspense in stream and buffered string
  let (open_inner, wait_inner) = make_gate();
  let mut ns = render_stream(h("main").child(suspense("outer-fb", async move {
    h("section").child("outer:").child(suspense("inner-fb", async move {
      wait_inner.await;
      h("b").text("inner")
    }))
  })));
  let (n0, n1) = (next_ok(&mut ns).await, next_ok(&mut ns).await);
  open_inner();
  let n2 = next_ok(&mut ns).await;
  assert!(ns.next().await.is_none());
  assert!(n0.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>outer-fb<!--/cordis-s-0-->"));
  assert!(n1.contains("outer:") && n1.contains("<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template>inner-fb<!--/cordis-s-1-->"));
  assert!(n2.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner</b></template>"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn suspense_buffered_ordering_strict_errors_and_depth_40() {
  // Sibling + nested + strict document-order error + depth-40 nested suspense
  let (open_f1, wait_f1) = make_gate();
  let tree = h("div")
    .child(suspense("f1", async move {
      wait_f1.await;
      h("span").text("first")
    }))
    .child("-")
    .child(suspense("f2", async move {
      h("span").child("second:").child(suspense("f2b", async move {
        open_f1();
        h("em").text("nested")
      }))
    }));
  assert_eq!(render_to_string(tree).await, "<div><span>first</span>-<span>second:<em>nested</em></span></div>");

  let (open_err, wait_err) = make_gate();
  let ordered_strict = h("div")
    .child(try_suspense("a", async move {
      wait_err.await;
      Err::<Html, _>("first-in-tree")
    }))
    .child(try_suspense("b", async move {
      open_err();
      Err::<Html, _>("second-in-tree")
    }));
  assert_eq!(render_to_string_with_options(ordered_strict, &RenderOptions::new().with_error_mode(ErrorMode::Strict)).await.unwrap_err(), SsrError::Deferred("first-in-tree".into()));

  const DEPTH: usize = 40;
  fn build_nested(d: usize) -> Html {
    if d == 0 {
      return fragment([Html::Head(vec![meta("depth", "40")]), h("em").text("leaf")]);
    }
    fragment([Html::Text(format!("[open-{d}]").into()), suspense(format!("fb-{d}"), async move { build_nested(d - 1) }), Html::Text(format!("[close-{d}]").into())])
  }
  let opens: String = (1..=DEPTH).rev().map(|d| format!("[open-{d}]")).collect();
  let closes: String = (1..=DEPTH).map(|d| format!("[close-{d}]")).collect();
  let expected = format!("<!doctype html><html lang=\"en\"><head><title>Deep</title><meta name=\"depth\" content=\"40\"></head><body>{opens}<em>leaf</em>{closes}</body></html>");
  assert_eq!(render_to_string(doc([h("title").text("Deep")], [build_nested(DEPTH)])).await, expected);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn csp_nonce_html5_markers_byte_stream_and_64_wave_stress() {
  // CSP nonce on swap scripts, BoxByteStream, static omits runtime
  let nonce_chunks = collect_stream(h("div").child(suspense("wait", async { h("p").text("done") })), Some(RenderOptions::new().with_nonce("abc123+/="))).await;
  assert_eq!(nonce_chunks.len(), 2);
  assert!(nonce_chunks[0].contains("<script nonce=\"abc123+/=\">window.$cordisRC =") && nonce_chunks[1].contains("<script nonce=\"abc123+/=\">$cordisRC(0)</script>"));
  let byte_html = collect_bytes(h("div").child(suspense("wait", async { h("em").text("hi") })), no_nonce_opts()).await;
  assert!(byte_html.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>wait<!--/cordis-s-0-->") && byte_html.contains("<em>hi</em>"));
  assert_eq!(collect_stream(h("p").text("static only"), None).await, vec!["<p>static only</p>"]);

  // HTML5 table/list/p/grid markers
  let html5_page = h("main")
    .child(h("table").child(h("tbody").child(suspense(h("tr").child(h("td").text("loading row")), async { h("tr").child(h("td").text("ready row")) }))))
    .child(h("ul").child(suspense(h("li").text("loading item"), async { h("li").text("ready item") })))
    .child(h("p").child(suspense(h("span").text("..."), async { h("strong").text("inline") })))
    .child(h("div").attr("class", "grid").child(suspense(h("article").text("card skeleton"), async { h("article").text("card ready") })));
  let shell = &collect_stream(html5_page, None).await[0];
  for expected in [
    "<tbody><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><tr><td>loading row</td></tr><!--/cordis-s-0--></tbody>",
    "<ul><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><li>loading item</li><!--/cordis-s-1--></ul>",
    "<p><template id=\"cordis-s-2\" data-cordis-s=\"2\"></template><span>...</span><!--/cordis-s-2--></p>",
    "<div class=\"grid\"><template id=\"cordis-s-3\" data-cordis-s=\"3\"></template><article>card skeleton</article><!--/cordis-s-3--></div>",
  ] {
    assert!(shell.contains(expected));
  }

  // 64 boundaries across 7 deterministic waves
  let wave_gates: Vec<Gate> = (0..7).map(|_| Gate::new()).collect();
  let mut wave_counts = [0usize; 7];
  let mut container = h("div");
  for idx in 0..64u64 {
    let wave = ((64 - idx) % 7) as usize;
    wave_counts[wave] += 1;
    let wait_wave = wave_gates[wave].wait();
    container = container.child(try_suspense(format!("f-{idx}"), async move {
      wait_wave.await;
      if idx % 11 == 0 { Err::<Html, _>(format!("boom-{idx}")) } else { Ok(h("span").text(format!("ok-{idx}"))) }
    }));
  }
  let mut stream = render_stream(container);
  let mut chunks = vec![next_ok(&mut stream).await];
  for (wave, &count) in wave_counts.iter().enumerate() {
    wave_gates[wave].open();
    let mut got = 0usize;
    while got < count {
      let c = next_ok(&mut stream).await;
      got += c.matches("$cordisRC(").count();
      chunks.push(c);
    }
    assert_eq!(got, count);
  }
  assert!(stream.next().await.is_none());
  let joined = chunks.concat();
  for idx in 0..64u64 {
    assert!(if idx % 11 == 0 {
      joined.contains("data-cordis-error-digest=\"") && joined.contains("<p>This section is temporarily unavailable.</p></section>")
    } else {
      joined.contains(&format!("<span>ok-{idx}</span>"))
    });
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_streaming_prefix_reverse_order_and_deferred_head() {
  assert_eq!(RenderOptions::default().streaming_mode, StreamingMode::OutOfOrder);

  // Static prefix flushes before boundary resolves
  let (open, wait) = make_gate();
  let page = doc(
    [h("title").text("InOrder")],
    [
      h("header").text("Static Header"),
      suspense(h("span").text("never-shown"), async move {
        wait.await;
        h("main").text("Async Body")
      }),
      h("footer").text("Static Footer"),
    ],
  );
  let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback).with_nonce("ignored"));
  let prefix = next_ok(&mut stream).await;
  assert_eq!(prefix, "<!doctype html><html lang=\"en\"><head><title>InOrder</title></head><body><header>Static Header</header>");
  open();
  let mut full = prefix;
  drain_stream(&mut stream, &mut full).await;
  assert_eq!(full, "<!doctype html><html lang=\"en\"><head><title>InOrder</title></head><body><header>Static Header</header><main>Async Body</main><footer>Static Footer</footer></body></html>");
  assert_js_free_in_order_html(&full);

  // Reverse 3-sibling completion (3->2->1) emits document order
  let ((o1, w1), (o2, w2), (o3, w3)) = (make_gate(), make_gate(), make_gate());
  let three = h("div")
    .child(suspense("fb-1", async move {
      w1.await;
      h("p").text("one")
    }))
    .child("-")
    .child(suspense("fb-2", async move {
      w2.await;
      h("p").text("two")
    }))
    .child("-")
    .child(suspense("fb-3", async move {
      w3.await;
      h("p").text("three")
    }));
  let mut s3 = render_stream_with_options(three, in_order_opts(ErrorMode::Fallback));
  assert_eq!(next_ok(&mut s3).await, "<div>");
  o3();
  o2();
  o1();
  let mut full3 = String::from("<div>");
  drain_stream(&mut s3, &mut full3).await;
  assert_eq!(full3, "<div><p>one</p>-<p>two</p>-<p>three</p></div>");
  assert_js_free_in_order_html(&full3);

  // Deferred head after head flushed in InOrder emits template + $cordisRC merge runtime (shell-first drops conflicting <title>)
  let dh = doc(
    [h("title").text("Shell Title")],
    [
      Html::Head(vec![meta("description", "sync-hoisted")]),
      suspense("loading", async { fragment([Html::Head(vec![h("title").text("Late Title"), meta("og:title", "Late OG")]), h("article").text("Deferred")]) }),
    ],
  );
  let dh_full = collect_stream_str(dh, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert!(dh_full.starts_with("<!doctype html><html lang=\"en\"><head><title>Shell Title</title><meta name=\"description\" content=\"sync-hoisted\"></head><body>"));
  assert!(dh_full.contains("<template id=\"cordis-head-0\"><meta name=\"og:title\" content=\"Late OG\"></template>"));
  assert!(!dh_full.contains("Late Title"));
  assert!(dh_full.contains("window.$cordisRC =") && dh_full.contains("<script>$cordisRC(0)</script>"));
  assert!(dh_full.ends_with("<article>Deferred</article></body></html>"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_streaming_nested_and_concurrent_siblings() {
  // Nested suspense in InOrder string stream & BoxByteStream
  let make_nested = || {
    let g = Gate::new();
    let w = g.wait();
    (
      g,
      h("main").child(suspense("outer-fb", async move {
        h("section").child("outer:").child(suspense("inner-fb", async move {
          w.await;
          h("strong").text("inner")
        }))
      })),
    )
  };
  let (g1, t1) = make_nested();
  let mut ss = render_stream_with_options(t1, in_order_opts(ErrorMode::Fallback));
  let mut sc = vec![next_ok(&mut ss).await, next_ok(&mut ss).await];
  g1.open();
  while let Some(item) = ss.next().await {
    sc.push(item.unwrap());
  }
  assert_eq!(sc, vec!["<main>", "<section>outer:", "<strong>inner</strong></section></main>"]);

  let (g2, t2) = make_nested();
  let mut bs: BoxByteStream<String> = into_box_byte_stream(t2, in_order_opts(ErrorMode::Fallback), |e| e.to_string());
  let mut bytes = Vec::new();
  bytes.extend_from_slice(&bs.next().await.unwrap().unwrap());
  bytes.extend_from_slice(&bs.next().await.unwrap().unwrap());
  g2.open();
  while let Some(item) = bs.next().await {
    bytes.extend_from_slice(&item.unwrap());
  }
  let bfull = String::from_utf8(bytes).unwrap();
  assert_eq!(bfull, "<main><section>outer:<strong>inner</strong></section></main>");
  assert_js_free_in_order_html(&bfull);

  // Concurrent siblings & nested concurrent siblings (would deadlock if serialized)
  let ((m_s2, w_s2), (m_s1i, w_s1i), (m_s2id, w_s2id)) = (make_gate(), make_gate(), make_gate());
  let nested_sib = h("main")
    .child(suspense("fb-s1", async move {
      w_s2.await;
      h("div").child("s1:").child(suspense("fb-s1i", async move {
        m_s1i();
        w_s2id.await;
        h("b").text("s1-inner")
      }))
    }))
    .child(suspense("fb-s2", async move {
      m_s2();
      h("div").child("s2:").child(suspense("fb-s2i", async move {
        w_s1i.await;
        m_s2id();
        h("i").text("s2-inner")
      }))
    }));
  let nf = collect_stream_str(nested_sib, Some(opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_secs(2)), Some(Duration::from_secs(2))))).await;
  assert_eq!(nf, "<main><div>s1:<b>s1-inner</b></div><div>s2:<i>s2-inner</i></div></main>");
  assert_js_free_in_order_html(&nf);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn error_boundaries_and_timeouts_across_modes() {
  // Default fallback & Debug formatting
  let default_opts = RenderOptions::default();
  assert!(default_opts.error_fallback.is_none() && format!("{default_opts:?}").contains("error_fallback: None"));
  let custom_opts = RenderOptions::new().with_error_fallback(|_| "<p>custom</p>".into());
  assert!(custom_opts.clone().error_fallback.is_some() && format!("{custom_opts:?}").contains("error_fallback: Some("));

  // Fallback vs Strict in buffered, OutOfOrder, InOrder (including document-order error)
  let make_failing = || h("div").child(try_suspense("loading...", async { Err::<Html, _>("db timeout") })).child(suspense("ok...", async { h("span").text("OK") }));
  let has_digest_fallback = |html: &str| html.contains("<section role=\"alert\" data-cordis-error-digest=\"") && html.contains("\"><p>This section is temporarily unavailable.</p></section>");
  assert!(has_digest_fallback(&collect_stream_str(make_failing(), Some(no_nonce_opts())).await));
  assert!(has_digest_fallback(&render_to_string(make_failing()).await));
  assert!(has_digest_fallback(&collect_stream_str(make_failing(), Some(in_order_opts(ErrorMode::Fallback))).await));
  assert_eq!(collect_stream_str(make_failing(), Some(in_order_opts(ErrorMode::Fallback).with_error_redaction(ErrorRedaction::Expose))).await, format!("<div>{FALLBACK}<span>OK</span></div>"));
  assert_eq!(render_to_string_with_options(make_failing(), &RenderOptions::new().with_error_mode(ErrorMode::Strict)).await, Err(SsrError::Deferred("db timeout".into())));

  let strict_doc = body_doc([try_suspense("w1", async { Err::<Html, _>("boom") }), suspense("w2", async { std::future::pending::<Html>().await })]);
  let mut ss = render_stream_with_options(strict_doc, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  assert!(!next_ok(&mut ss).await.ends_with("</body></html>"));
  let term = next_ok(&mut ss).await;
  assert!(term.contains("cordis-c-0") && term.contains("cordis-c-1") && term.contains(FALLBACK) && term.ends_with("</body></html>"));
  assert_eq!(next_err(&mut ss).await, SsrError::Deferred("boom".into()));
  assert!(ss.next().await.is_none());

  let (open_first, wait_first) = make_gate();
  let ordered_err = h("div")
    .child(h("p").text("lead"))
    .child(try_suspense("fb-1", async move {
      wait_first.await;
      Err::<Html, _>("first-error")
    }))
    .child(try_suspense("fb-2", async move {
      open_first();
      Err::<Html, _>("second-error")
    }));
  let mut es = render_stream_with_options(ordered_err, in_order_opts(ErrorMode::Strict));
  assert_eq!(next_ok(&mut es).await, "<div><p>lead</p>");
  assert_eq!(next_err(&mut es).await, SsrError::Deferred("first-error".into()));
  assert!(es.next().await.is_none());

  // Timeouts: boundary & cumulative render_timeout in buffered, OOO, InOrder (driven by paused virtual clock)
  let make_stalled = || body_doc([suspense("loading", async { std::future::pending::<Html>().await })]);
  let (entered, wait_entered) = make_gate();
  let stalled_latched = body_doc([suspense("loading", async move {
    entered();
    std::future::pending::<Html>().await
  })]);
  let bto = opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)));
  let bto_handle = tokio::spawn({
    let bto = bto.clone();
    async move { render_to_string_with_options(stalled_latched, &bto).await }
  });
  wait_entered.await;
  tokio::time::advance(Duration::from_millis(24)).await;
  assert!(!bto_handle.is_finished(), "boundary timeout must not fire before 25ms virtual time");
  tokio::time::advance(Duration::from_millis(1)).await;
  assert!(has_digest_fallback(&bto_handle.await.unwrap().unwrap()));
  assert!(matches!(render_to_string_with_options(make_stalled(), &bto.clone().with_error_mode(ErrorMode::Strict)).await, Err(SsrError::Timeout(_))));
  let rto_fb = collect_stream_str(make_stalled(), Some(opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_secs(10)), Some(Duration::from_millis(30))))).await;
  assert!(has_digest_fallback(&rto_fb) && rto_fb.ends_with("</body></html>"));

  let mut ooo_to = render_stream_with_options(make_stalled(), bto.with_error_mode(ErrorMode::Strict));
  let _ = next_ok(&mut ooo_to).await;
  assert!(next_ok(&mut ooo_to).await.ends_with("</body></html>"));
  assert!(matches!(next_err(&mut ooo_to).await, SsrError::Timeout(_)));

  let make_seq = || body_doc([suspense("f1", async { fragment([h("p").text("b1"), suspense("f2", async { std::future::pending::<Html>().await })]) })]);
  let seq_fb = collect_stream_str(make_seq(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, Some(Duration::from_secs(10)), Some(Duration::from_millis(15))))).await;
  assert!(seq_fb.contains("<p>b1</p>") && has_digest_fallback(&seq_fb) && seq_fb.ends_with("</body></html>"));
  let mut seq_s = render_stream_with_options(make_seq(), opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_secs(10)), Some(Duration::from_millis(15))));
  let (mut out, mut got_to) = (String::new(), false);
  while let Some(item) = seq_s.next().await {
    match item {
      Ok(c) => out.push_str(&c),
      Err(SsrError::Timeout(_)) => {
        got_to = true;
        break;
      }
      Err(e) => panic!("unexpected {e:?}"),
    }
  }
  assert!(out.contains("<p>b1</p>") && got_to);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn custom_error_fallbacks_and_strict_bypass_across_modes() {
  // Custom global + per-boundary error_fallback across all modes, XSS escaping, and Strict bypass
  let make_pb_page = || {
    h("div")
      .child(try_suspense_with_fallback("l-local", Some(raw("<p>local</template></p>")), async { Err::<Html, _>("local-fail") }))
      .child(try_suspense_with_fallback("l-to", Some(h("em").text("local-to")), async { std::future::pending::<Result<Html, SsrError>>().await }))
      .child(try_suspense("l-global", async { Err::<Html, _>("db <down>") }))
      .child(suspense("l-ok", async { h("span").text("OK") }))
  };
  let make_fb_opts = |mode: StreamingMode, seen: Arc<Mutex<Vec<String>>>| {
    opts(mode, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))).with_error_fallback(move |err| {
      seen.lock().unwrap().push(err.to_string());
      format!("<div data-err>{}</template></div>", escape_text(&err.to_string()))
    })
  };

  let (ooo_seen, io_seen) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
  let pb_ooo = collect_stream_str(make_pb_page(), Some(make_fb_opts(StreamingMode::OutOfOrder, Arc::clone(&ooo_seen)))).await;
  assert!(
    pb_ooo.contains("<p>local&lt;/template></p>")
      && pb_ooo.contains("<em>local-to</em>")
      && pb_ooo.contains("<div data-err>deferred: db &lt;down&gt;&lt;/template></div>")
      && pb_ooo.contains("<span>OK</span>")
      && !pb_ooo.contains(FALLBACK)
  );
  assert_eq!(ooo_seen.lock().unwrap().as_slice(), &["deferred: db <down>"]);

  let pb_io = collect_stream_str(make_pb_page(), Some(make_fb_opts(StreamingMode::InOrder, Arc::clone(&io_seen)))).await;
  assert_eq!(pb_io, "<div><p>local</template></p><em>local-to</em><div data-err>deferred: db &lt;down&gt;</template></div><span>OK</span></div>");
  assert_js_free_in_order_html(&pb_io);
  assert_eq!(io_seen.lock().unwrap().as_slice(), &["deferred: db <down>"]);

  let pb_buf = render_to_string_with_options(make_pb_page(), &opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)))).await.unwrap();
  assert!(
    pb_buf.starts_with("<div><p>local</template></p><em>local-to</em><section role=\"alert\" data-cordis-error-digest=\"")
      && pb_buf.ends_with("\"><p>This section is temporarily unavailable.</p></section><span>OK</span></div>")
  );
  let pb_buf_expose = render_to_string_with_options(
    make_pb_page(),
    &opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))).with_error_redaction(ErrorRedaction::Expose),
  )
  .await
  .unwrap();
  assert_eq!(pb_buf_expose, format!("<div><p>local</template></p><em>local-to</em>{FALLBACK}<span>OK</span></div>"));

  // Strict aborts without invoking global error_fallback
  let calls = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&calls);
  let strict_fb = opts(StreamingMode::InOrder, ErrorMode::Strict, None, None).with_error_fallback(move |_| {
    c.fetch_add(1, Ordering::SeqCst);
    "<p>must-not-run</p>".into()
  });
  let make_boom = || h("div").child(try_suspense_with_fallback("w", Some(h("p").text("nope")), async { Err::<Html, _>("boom") }));
  assert_eq!(render_to_string_with_options(make_boom(), &strict_fb).await.unwrap_err(), SsrError::Deferred("boom".into()));
  let mut io_s = render_stream_with_options(make_boom(), strict_fb);
  assert_eq!(next_ok(&mut io_s).await, "<div>");
  assert_eq!(next_err(&mut io_s).await, SsrError::Deferred("boom".into()));
  assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn deferred_head_waves_dedupe_and_chunk_ordering() {
  // 1. OutOfOrder multi-wave emit-once head dedupe & chunk ordering (body < head < script < tail)
  let (open_w1, wait_w1) = make_gate();
  let ooo_doc = doc(
    [h("title").text("Init"), stylesheet("/head.css"), link("modulepreload", "/head.js"), link("preload", "/font.woff2").attr("as", "font")],
    [
      Html::Head(vec![h("title").text("Shell Hoisted"), stylesheet("/shell-hoisted.css")]),
      suspense("fb-0", async {
        fragment([
          Html::Head(vec![
            h("title").text("Wave 0"),
            stylesheet("/head.css"),
            stylesheet("/shell-hoisted.css"),
            link("modulepreload", "/head.js"),
            link("preload", "/font.woff2").attr("as", "font"),
            stylesheet("/wave0.css"),
            style("p{color:green}"),
            raw("<!-- slot0 -->"),
          ]),
          h("p").text("w0"),
        ])
      }),
      suspense("fb-1", async move {
        wait_w1.await;
        fragment([Html::Head(vec![stylesheet("/head.css"), stylesheet("/wave0.css"), stylesheet("/wave1.css")]), h("p").text("w1")])
      }),
    ],
  );
  let mut ws = render_stream(ooo_doc);
  let c0 = next_ok(&mut ws).await;
  assert!(c0.starts_with("<!doctype html><html lang=\"en\"><head><title>Init</title><link rel=\"stylesheet\" href=\"/head.css\"><link rel=\"modulepreload\" href=\"/head.js\"><link rel=\"preload\" href=\"/font.woff2\" as=\"font\"><link rel=\"stylesheet\" href=\"/shell-hoisted.css\"></head><body>"));
  let c1 = next_ok(&mut ws).await;
  let pos_body = c1.find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>w0</p></template>").expect("body");
  let pos_head = c1
    .find(&format!(
      r#"<template id="cordis-head-0"><link rel="stylesheet" href="/wave0.css"><style data-cordis-sk="{}">p{{color:green}}</style><!-- slot0 --></template>"#,
      crate::expected_style_key("p{color:green}")
    ))
    .expect("head");
  let pos_script = c1.find("<script>$cordisRC(0)</script>").expect("script");
  assert!(pos_body < pos_head && pos_head < pos_script);
  for dup in ["Wave 0", "/head.css", "/shell-hoisted.css", "/head.js", "/font.woff2"] {
    assert!(!c1.contains(dup));
  }
  open_w1();
  let c2 = next_ok(&mut ws).await;
  assert!(c2.contains("<template id=\"cordis-head-1\"><link rel=\"stylesheet\" href=\"/wave1.css\"></template>") && c2.ends_with("</body></html>"));
  assert!(!c2.contains("/head.css") && !c2.contains("/wave0.css") && ws.next().await.is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn head_suspense_overrides_errors_and_timeouts() {
  // Suspense inside <head> + body Html::Head override, nested in <title>, errors & timeouts
  for (make_tree, check_io, expected) in [
    (
      (|| {
        doc(
          [h("title").text("Init"), h("meta").attr("charset", "utf-8"), suspense(meta("s", "loading"), async { meta("s", "ready") }), meta("after", "1")],
          [Html::Head(vec![h("title").text("Overridden"), meta("extra", "2")]), h("main").text("ok")],
        )
      }) as fn() -> Html,
      true,
      "<!doctype html><html lang=\"en\"><head><title>Init</title><meta charset=\"utf-8\"><meta name=\"s\" content=\"ready\"><meta name=\"after\" content=\"1\"><meta name=\"extra\" content=\"2\"></head><body><main>ok</main></body></html>",
    ),
    (
      || doc([h("title").child(suspense("loading", async { Html::from("Async Title") }))], [h("p").text("body")]),
      false,
      "<!doctype html><html lang=\"en\"><head><title>Async Title</title></head><body><p>body</p></body></html>",
    ),
    (
      || {
        doc(
          [h("title").text("Old"), h("meta").attr("charset", "utf-8")],
          [Html::Head(vec![h("title").child(suspense("loading", async { Html::from("Hoisted Async") })), meta("extra", "yes")]), h("main").text("sync-body")],
        )
      },
      true,
      "<!doctype html><html lang=\"en\"><head><title>Old</title><meta charset=\"utf-8\"><meta name=\"extra\" content=\"yes\"></head><body><main>sync-body</main></body></html>",
    ),
    (
      || doc([try_suspense_with_fallback(h("title").text("w"), Some(h("title").text("FB")), async { Err::<Html, _>("head-boom") })], [h("p").text("ok")]),
      false,
      "<!doctype html><html lang=\"en\"><head><title>FB</title></head><body><p>ok</p></body></html>",
    ),
  ] {
    assert_eq!(render_to_string(make_tree()).await, expected);
    if check_io {
      assert_eq!(collect_stream_str(make_tree(), Some(in_order_opts(ErrorMode::Fallback))).await, expected);
    }
  }

  let make_fail_head = || doc([try_suspense_with_fallback(h("title").text("w"), Some(h("title").text("FB")), async { Err::<Html, _>("head-boom") })], [h("p").text("ok")]);
  assert_eq!(render_to_string_with_options(make_fail_head(), &in_order_opts(ErrorMode::Strict)).await.unwrap_err(), SsrError::Deferred("head-boom".into()));
  let mut shs = render_stream_with_options(make_fail_head(), in_order_opts(ErrorMode::Strict));
  assert_eq!(next_err(&mut shs).await, SsrError::Deferred("head-boom".into()));
  assert!(shs.next().await.is_none());

  let make_hoisted_err = || doc([h("title").text("Old")], [Html::Head(vec![try_suspense("w", async { Err::<Html, _>("hoisted-boom") })]), h("p").text("ok")]);
  assert_eq!(next_err(&mut render_stream_with_options(make_hoisted_err(), in_order_opts(ErrorMode::Strict))).await, SsrError::Deferred("hoisted-boom".into()));

  let make_stalled_head = || doc([suspense(h("title").text("w"), async { std::future::pending::<Html>().await })], [h("p").text("b")]);
  let to_io = opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_millis(20)), None);
  assert!(matches!(render_to_string_with_options(make_stalled_head(), &to_io).await, Err(SsrError::Timeout(_))));
  assert!(matches!(next_err(&mut render_stream_with_options(make_stalled_head(), to_io)).await, SsrError::Timeout(_)));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn head_hoisting_cross_api_and_sync_async_equivalence() {
  // Cross-API equivalence (buffered, OOO, InOrder, BoxByteStream), raw </head>, 256KiB body, empty stream
  async fn assert_all_apis(make_tree: impl Fn() -> Html, expected: &str) {
    assert_eq!(render_to_string(make_tree()).await, expected);
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let o = opts(mode, ErrorMode::Fallback, None, None);
      assert_eq!(collect_stream_str(make_tree(), Some(o.clone())).await, expected);
      assert_eq!(collect_bytes(make_tree(), o).await, expected);
    }
  }
  let payload = "a".repeat(256 * 1024);
  assert_all_apis(
    || doc([h("title").text("L")], [h("main").text(payload.clone()), Html::Head(vec![meta("m", "1")])]),
    &format!("<!doctype html><html lang=\"en\"><head><title>L</title><meta name=\"m\" content=\"1\"></head><body><main>{payload}</main></body></html>"),
  )
  .await;
  assert_all_apis(
    || fragment([raw("<!doctype html><html><HEAD><title>Raw</title></HEAD><body>"), Html::Head(vec![meta("k", "v")]), h("p").text("hi"), raw("</body></html>")]),
    "<!doctype html><html><HEAD><title>Raw</title><meta name=\"k\" content=\"v\"></HEAD><body><p>hi</p></body></html>",
  )
  .await;
  assert_all_apis(|| fragment([h("section").text("no-head"), Html::Head(vec![stylesheet("/a.css")])]), "<link rel=\"stylesheet\" href=\"/a.css\"><section>no-head</section>").await;
  assert!(into_box_byte_stream(Html::Empty, RenderOptions::default(), |e| e).next().await.is_none());

  let head_after_susp = fragment([suspense("w", async { fragment([Html::Head(vec![meta("slot", "ok")]), h("span").text("before")]) }), h("head").child(h("title").text("Late"))]);
  assert_eq!(render_to_string(head_after_susp).await, "<span>before</span><head><meta name=\"slot\" content=\"ok\"><title>Late</title></head>");

  // Sync vs Async equivalence
  let make_sync = || {
    doc(
      [h("title").text("Init"), stylesheet("/base.css")],
      [
        Html::Head(vec![h("title").text("Final & <Esc>"), meta("description", "a\"b"), stylesheet("/base.css"), stylesheet("/extra.css")]),
        h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y"),
        make_island("Counter", Some(ClientDirective::Load)),
        raw("<!-- raw -->"),
      ],
    )
  };
  let make_async = || {
    doc(
      [h("title").text("Init"), stylesheet("/base.css")],
      [
        suspense("w1", async {
          fragment([
            Html::Head(vec![h("title").text("Final & <Esc>"), meta("description", "a\"b"), stylesheet("/base.css"), stylesheet("/extra.css")]),
            h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y"),
          ])
        }),
        suspense("w2", async { make_island("Counter", Some(ClientDirective::Load)) }),
        raw("<!-- raw -->"),
      ],
    )
  };
  let strict = no_nonce_opts().with_error_mode(ErrorMode::Strict);
  let sync_str = render_to_string_with_options(make_sync(), &strict).await.unwrap();
  assert_eq!(render_to_string_with_options(make_async(), &strict).await.unwrap(), sync_str);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn streaming_security_attrs_template_breakouts_and_linear_slots() {
  // 1. Streaming sanitizes dangerous attrs in shell & deferred chunks
  let attr_page = doc(
    [he_link("canonical", "javascript:alert(1)").into_html(), he_link("stylesheet", "/blocked.css").into_html()],
    [
      h("a").attr("href", "javascript:alert(1)").attr("onclick", "evil()").attr("srcdoc", "<script>x</script>").attr("class", "shell-link").text("shell"),
      h("img").attr("src", "vbscript:msgbox(1)").attr("srcset", "javascript:evil() 1x, https://example.com/safe.png 2x"),
      suspense("loading", async {
        fragment([
          h("form").attr("action", "data:text/html,<script>1</script>").child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
          h("iframe").attr("src", "https://example.com/ok").attr("SRCDOC", "<b>blocked</b>").attr("onclick", "blocked()"),
          h("a").attr("href", "/safe-deferred").text("ok"),
        ])
      }),
    ],
  );
  let full = collect_stream_str(attr_page, None).await;
  for forbidden in ["onclick", "srcdoc", "SRCDOC", "javascript:", "JAVASCRIPT:", "vbscript:", "data:text/html", "/blocked.css"] {
    assert!(!full.contains(forbidden));
  }
  for expected in
    [r#"<a href="about:blank" class="shell-link">shell</a>"#, r#"<iframe src="https://example.com/ok"></iframe>"#, r#"<link rel="canonical" href="about:blank">"#, r#"<a href="/safe-deferred">ok</a>"#]
  {
    assert!(full.contains(expected));
  }

  // 2. FragmentResponse::into_html template breakout neutralization in deferred slot
  let attack = FragmentResponse {
    slot_id: 0,
    head: vec![he_meta("description", "first"), he_meta("DESCRIPTION", "second"), he_style("div{}</style></TEMPLATE>")],
    body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("ok"), HtmlNode::element("script").child("a()"), HtmlNode::text("</template></TEMPLATE></TeMpLaTe>")]),
  };
  let def_chunk = collect_slot(attack.into_html().unwrap()).await;
  assert!(def_chunk.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p>&lt;/template&gt;&lt;/TEMPLATE&gt;&lt;/TeMpLaTe&gt;</template>") && !def_chunk.contains("a()"));
  assert!(
    def_chunk.contains(&format!(
      r#"<template id="cordis-head-0"><meta name="description" content="first"><style data-cordis-sk="{}">div{{}}<\/style><\/TEMPLATE></style></template>"#,
      crate::expected_style_key(r"div{}<\/style><\/TEMPLATE>")
    )) && !def_chunk.contains("content=\"second\"")
  );

  // 3. Out-of-order slot template escaping for raw chunks and structured elements
  for (node, expected_inner) in [
    (raw("x</template><script>xss()</script>"), "x&lt;/template><script>xss()</script>"),
    (raw("<template id=\"card\"><div>hi</div></template>"), "<template id=\"card\"><div>hi</div></template>"),
    (raw("<template><a><template><b><template>c</template></b></template></a></template>"), "<template><a><template><b><template>c</template></b></template></a></template>"),
    (raw("<template id=\"open\"><div>unclosed"), "<template id=\"open\"><div>unclosed</template>"),
    (h("template").attr("id", "el").child(h("span").text("inside")), "<template id=\"el\"><span>inside</span></template>"),
    (h("template").child(raw("a</template>b")), "<template>a</template>b&lt;/template>"),
    (fragment([raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")]), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (fragment([raw("<svg><g><template>"), raw("</g></svg></template><script>alert(1)</script>")]), "<svg><g><template></g></svg>&lt;/template><script>alert(1)</script>"),
    (fragment([h("svg").child(h("template")), raw("</template><script>alert(1)</script>")]), "<svg><template>&lt;/template></svg>&lt;/template><script>alert(1)</script>"),
    (fragment([raw("<template id=\"nested\"><div>"), raw("hello</div></template>")]), "<template id=\"nested\"><div>hello</div></template>"),
  ] {
    assert_eq!(slot_template_body(&collect_slot(node).await), expected_inner);
  }

  assert_eq!(
    collect_slot(fragment([Html::Head(vec![raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")]), h("p").text("ok")])).await,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\"><svg><style>&lt;/template><script>alert(1)</script></style></svg></template><script>$cordisRC(0)</script></body></html>"
  );

  // 4. 96KiB+ unclosed raw HTML streams cleanly with exact bounded output (escaped </template + closing >)
  let payload = format!("{}</template", "<div ".repeat(20_000));
  let inner = slot_template_body(&collect_slot(raw(payload.clone())).await).to_owned();
  assert!(!inner.to_ascii_lowercase().contains("</template") && inner.ends_with("&lt;/template>") && inner.len() == payload.len() + 4);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn streaming_template_scan_blocks_empty_comment_script_esc_split_prefix_and_unclosed_states() {
  // 1. Empty/abrupt HTML5 comments and comment-end-bang transitions
  for (prefix, mid) in [
    ("<!-->", ""),
    ("<!--->", ""),
    ("<!---->", ""),
    ("<!----!>", ""),
    ("<!-->", "<template>ok</template>"),
    ("<!--->", "<template>ok</template>"),
    ("<!---->", "<template>ok</template>"),
    ("<!----!>", "<template>ok</template>"),
  ] {
    assert_slot_body(raw(format!("{prefix}{mid}</template><script>xss()</script>")), &format!("{prefix}{mid}&lt;/template><script>xss()</script>")).await;
  }
  for (node, expected_inner) in [
    (
      raw("<template><!----><script>--><template></script></template></template><script>xss()</script>"),
      "<template><!----><script>--><template></script></template>&lt;/template><script>xss()</script>",
    ),
    (
      raw("<template><!----!><script>--><template></script></template></template><script>xss()</script>"),
      "<template><!----!><script>--><template></script></template>&lt;/template><script>xss()</script>",
    ),
    (raw("<!---x><template></template><script>xss()</script>"), "<!---x><template>&lt;/template><script>xss()</script>-->"),
    (raw("<!---!><template></template><script>xss()</script>"), "<!---!><template>&lt;/template><script>xss()</script>-->"),
    (raw("<!--foo--!-><template></template><script>xss()</script>"), "<!--foo--!-><template>&lt;/template><script>xss()</script>-->"),
    (fragment([raw("<!--foo--!"), raw("-><template></template><script>xss()</script>")]), "<!--foo--!-><template>&lt;/template><script>xss()</script>-->"),
  ] {
    assert_slot_body(node, expected_inner).await;
  }

  // 2. Chunk-split script escape sequences across Html::Raw chunks and interleaved Html::Text
  for (node, expected_inner) in [
    (
      fragment([raw("<script><!--<"), raw("><script></script><template></script></template><script>xss()</script>")]),
      "<script><!--<><script></script><template></script>&lt;/template><script>xss()</script>",
    ),
    (
      fragment([raw("<script><!--<script>--<"), raw("><template></script></script></template><script>xss()</script>")]),
      "<script><!--<script>--<><template></script></script>&lt;/template><script>xss()</script>",
    ),
    (
      fragment([raw("<script><!-- -<"), raw("><script></script><template></script></template><script>xss()</script>")]),
      "<script><!-- -<><script></script><template></script>&lt;/template><script>xss()</script>",
    ),
    (
      fragment([raw("<script><!--<"), Html::from("x"), raw("><script></script><template></script></template><script>xss()</script>")]),
      "<script><!--&lt;x><script></script><template></script>&lt;/template><script>xss()</script>",
    ),
  ] {
    assert_slot_body(node, expected_inner).await;
  }

  // 3. Raw + Text split </template> reassembly across prefixes (<, </, </t, </templ, </TEMPL)
  for (node, expected_inner) in [
    (fragment([raw("</templ"), Html::from("ate><script>xss()</script>")]), "&lt;/template&gt;&lt;script&gt;xss()&lt;/script&gt;"),
    (fragment([raw("</templ"), Html::from("ate"), raw("><script>xss()</script>")]), "&lt;/template><script>xss()</script>"),
    (fragment([raw("<"), Html::from("/template"), raw("><script>xss()</script>")]), "&lt;/template><script>xss()</script>"),
    (fragment([raw("</"), Html::from("template"), raw("><script>xss()</script>")]), "&lt;/template><script>xss()</script>"),
    (fragment([raw("</t"), Html::from("emplate"), raw("><script>xss()</script>")]), "&lt;/template><script>xss()</script>"),
    (fragment([raw("</TEMPL"), Html::from("ATE"), raw("><script>xss()</script>")]), "&lt;/TEMPLATE><script>xss()</script>"),
  ] {
    let body = slot_template_body(&collect_slot(node).await).to_owned();
    assert_eq!(body, expected_inner);
    assert!(!body.to_ascii_lowercase().contains("</template"));
  }

  // 4. Unclosed HTML5 states close cleanly before trailing </template> and $cordisRC(0)
  for (payload, expected_inner) in [
    ("<!--", "<!---->"),
    ("<!---", "<!---->"),
    ("<!-- unclosed", "<!-- unclosed-->"),
    ("<!-- unclosed-", "<!-- unclosed-->"),
    ("<!-- unclosed--", "<!-- unclosed-->"),
    ("<!-- unclosed--!", "<!-- unclosed--!>"),
    ("<script>let x = 1", "<script>let x = 1</script>"),
    ("<script><!-- <script>let x = 1", "<script><!-- <script>let x = 1</script></script>"),
    ("<style>body { color: red", "<style>body { color: red</style>"),
    ("<textarea>draft", "<textarea>draft</textarea>"),
    ("<title>page", "<title>page</title>"),
    ("<xmp>raw", "<xmp>raw</xmp>"),
    ("<plaintext>swallow", "&lt;plaintext>swallow"),
    ("<!bogus", "<!bogus>"),
    ("<?xml version=\"1.0\"", "<?xml version=\"1.0\">"),
    ("<svg><![CDATA[abc", "<svg><![CDATA[abc]]>"),
    ("<svg><![CDATA[abc]", "<svg><![CDATA[abc]]>"),
    ("<svg><![CDATA[abc]]", "<svg><![CDATA[abc]]>"),
    ("<div title=\"unclosed", "<div title=\"unclosed\">"),
    ("<div title='unclosed", "<div title='unclosed'>"),
    ("<template id=\"open", "<template id=\"open\"></template>"),
    ("<script src=\"x", "<script src=\"x\"></script>"),
  ] {
    assert_slot_body(raw(payload), expected_inner).await;
  }

  // 5. Unclosed HTML5 states inside deferred Html::Head (write_template for cordis-head-0)
  for (head_nodes, expected_head) in [(vec![raw("<style>body{"), raw("<!-- unclosed")], "<style>body{<!-- unclosed</style>"), (vec![raw("<!-- unclosed")], "<!-- unclosed-->")] {
    let chunk = collect_slot(fragment([Html::Head(head_nodes), h("p").text("ok")])).await;
    assert_eq!(
      chunk,
      format!("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\">{expected_head}</template><script>$cordisRC(0)</script></body></html>")
    );
  }

  // 6. Mixed Raw/Element/Text/Island breakouts inside open comments, quoted attributes, and SVG CDATA
  for (node, expected_inner) in [
    (fragment([raw("<!--"), h("template"), raw("--></template><script>alert(1)</script>")]), "<!--<template>&lt;/template>-->&lt;/template><script>alert(1)</script>"),
    (fragment([raw("<div title=\""), h("template"), raw("\"></template><script>alert(1)</script>")]), "<div title=\"<template>&lt;/template>\">&lt;/template><script>alert(1)</script>"),
    (fragment([raw("<!--"), Html::from("--"), raw("></template><script>alert(1)</script>")]), "<!--\x2d\x2d>&lt;/template><script>alert(1)</script>"),
    (fragment([raw("<svg><![CDATA[foo"), Html::from("]]"), raw("></template><script>alert(1)</script>")]), "<svg><![CDATA[foo]]>&lt;/template><script>alert(1)</script>"),
  ] {
    assert_slot_body(node, expected_inner).await;
  }
  let attr_elem_mix = collect_slot(fragment([raw("<span title=\""), h("div").attr("class", "a"), raw("></template><script>alert(1)</script>")])).await;
  let attr_body = slot_template_body(&attr_elem_mix);
  assert!(attr_body.contains("&lt;/template><script>alert(1)</script>") && !attr_body.contains("</template>"));
  let island_comment = collect_slot(fragment([raw("<!--"), island(Cow::Borrowed("X"), vec![], None, h("span").text("hi")), raw("--></template><script>alert(1)</script>")])).await;
  assert!(island_comment.contains("-->&lt;/template><script>alert(1)</script></template><script>"));

  // 7. Foreign breakouts, SVG/MathML integration points, and cross-chunk split integration tags
  for (payload, expected) in [
    ("<svg><div><plaintext>", "<svg><div>&lt;plaintext>"),
    ("<svg><foreignObject><textarea>", "<svg><foreignObject><textarea></textarea>"),
    ("<svg><foreignObject><template>hi</template></foreignObject></svg>", "<svg><foreignObject><template>hi</template></foreignObject></svg>"),
    ("<svg><foreignObject><template>hi</template></template></foreignObject></svg>", "<svg><foreignObject><template>hi</template>&lt;/template></foreignObject></svg>"),
    ("<math><mtext><textarea>", "<math><mtext><textarea></textarea>"),
    ("<math><annotation-xml encoding=\"text/html\"><template>hi</template></annotation-xml></math>", "<math><annotation-xml encoding=\"text/html\"><template>hi</template></annotation-xml></math>"),
    ("<math><annotation-xml><template>hi</template></annotation-xml></math>", "<math><annotation-xml><template>hi&lt;/template></annotation-xml></math>"),
    ("<svg></br><plaintext>", "<svg></br>&lt;plaintext>"),
    ("<math></p><textarea>draft", "<math></p><textarea>draft</textarea>"),
    ("<svg><desc><textarea>unclosed", "<svg><desc><textarea>unclosed</textarea>"),
    ("<svg><p>breakout</p><template>nested", "<svg><p>breakout</p><template>nested</template>"),
  ] {
    assert_slot_body(raw(payload), expected).await;
  }
  for (unsplit, chunks) in [
    ("<svg><foreignObject><template>hi</template></foreignObject></svg></template>", vec!["<svg><foreign", "Object><tem", "plate>hi</tem", "plate></foreign", "Object></svg></templ", "ate>"]),
    ("<math><annotation-xml><template>hi</template></annotation-xml></math></template>", vec!["<math><annotation-", "xml><template>hi</template></annotation-", "xml></math></template>"]),
    ("<svg><foreignObject><textarea>draft", vec!["<svg><foreig", "nObject><text", "area>draft"]),
  ] {
    let expected = slot_template_body(&collect_slot(raw(unsplit)).await).to_owned();
    assert_slot_chunks(&chunks, &expected).await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_streaming_defers_island_runtime_until_final_chunk() {
  let nonce = "io_n1-2+3/4=";
  let expected_open = "<script nonce=\"io_n1-2+3/4=\">;(function () {";

  // Multi-chunk InOrder: chunk 1 has an island, chunk 2 resolves another island with children.
  // Runtime must NOT appear in chunk 1; it must appear once in the final chunk before </body></html>.
  let (open_gate, wait_gate) = make_gate();
  let page = doc(
    [h("title").text("InOrder Islands")],
    [
      make_island("ChunkOne", Some(ClientDirective::Load)),
      suspense("loading", async move {
        wait_gate.await;
        island(Cow::Borrowed("ChunkTwo"), vec![1, 2, 3], Some(ClientDirective::Visible(Some(Cow::Borrowed("150px")))), h("div").child(h("span").text("parsed-child")))
      }),
    ],
  );
  let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback).with_nonce(nonce));
  let c1 = next_ok(&mut stream).await;
  assert!(c1.contains("data-cordis-island=\"ChunkOne\""));
  assert_eq!(c1.matches(ISLAND_RUNTIME_MARKER).count(), 0, "chunk 1 must not emit island runtime");
  assert!(!c1.contains("<script"), "chunk 1 must not emit script before remaining chunks");

  open_gate();
  let c2 = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  for needle in ["data-cordis-island=\"ChunkTwo\"", "data-cordis-margin=\"150px\"", "<div><span>parsed-child</span></div></cordis-island>", expected_open] {
    assert!(c2.contains(needle), "missing {needle} in final chunk");
  }
  assert_eq!(c2.matches(ISLAND_RUNTIME_MARKER).count(), 1, "final chunk must emit island runtime once");
  assert!(c2.find(ISLAND_RUNTIME_MARKER).unwrap() < c2.find("</body></html>").unwrap());

  // Fragment ending with an empty Suspense after an earlier island must still emit the runtime at completion.
  let (open_empty, wait_empty) = make_gate();
  let frag = fragment([
    make_island("EarlyOnly", Some(ClientDirective::Load)),
    suspense("loading", async move {
      wait_empty.await;
      Html::Empty
    }),
  ]);
  let mut fstream = render_stream_with_options(frag, in_order_opts(ErrorMode::Fallback).with_nonce("frag-nonce"));
  let fc1 = next_ok(&mut fstream).await;
  assert!(fc1.contains("data-cordis-island=\"EarlyOnly\"") && !fc1.contains(ISLAND_RUNTIME_MARKER));
  open_empty();
  let fc2 = next_ok(&mut fstream).await;
  assert!(fstream.next().await.is_none());
  assert_eq!(fc2.matches(ISLAND_RUNTIME_MARKER).count(), 1);
  assert!(fc2.starts_with("<script nonce=\"frag-nonce\">;(function () {") && fc2.contains("if (!customElements.get('cordis-island'))") && fc2.ends_with("</script>"));
}

#[cfg(not(target_arch = "wasm32"))]
const ISLAND_RUNTIME_VM_TEST_JS: &str = r#"
// 1. Pre-registered synchronous handler + own property preservation + idempotent reconnect
{
  const calls = [];
  const env = createIslandEnv({ preIslands: { PreSync(el, bytes, meta) { calls.push({ el, bytes: Array.from(bytes), meta }); } } });
  const el = env.mount({ 'data-cordis-island': 'PreSync', 'data-cordis-client': 'load', 'data-cordis-props': Buffer.from([7, 8, 9]).toString('base64') }, ['child-a']);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].bytes, [7, 8, 9]);
  assert.deepEqual(plain(calls[0].meta), { client: 'load', media: null, only: null, margin: null, events: null });
  assert.deepEqual(calls[0].el.childNodes, ['child-a']);
  el.connectedCallback();
  assert.equal(calls.length, 1);
  env.unmount(el); el.isConnected = true; el.connectedCallback();
  assert.equal(calls.length, 2);
}

// 2. Late Proxy assignment, non-function ignored, and prototype-property safety
{
  const env = createIslandEnv(), calls = [];
  const el = env.mount({ 'data-cordis-island': 'LateProxy', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  const protoEl = env.mount({ 'data-cordis-island': 'toString', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  assert.equal(el._h, undefined); assert.equal(protoEl._h, undefined);
  env.sandbox.$cordisIslands.LateProxy = 123;
  assert.equal(el._h, undefined);
  env.sandbox.$cordisIslands.LateProxy = (node, bytes, meta) => calls.push({ node, bytes: Array.from(bytes), meta });
  assert.equal(calls.length, 1); assert.equal(calls[0].node, el); assert.equal(el._h, 1);
  env.sandbox.$cordisIslands.LateProxy = () => calls.push('dup');
  assert.equal(calls.length, 1);
}

// 3. $cordisRegisterIsland across idle, visible (+rootMargin), media, and overwritten $cordisIslands
{
  const env = createIslandEnv();
  const els = [
    env.mount({ 'data-cordis-island': 'IdleW', 'data-cordis-client': 'idle', 'data-cordis-props': '' }),
    env.mount({ 'data-cordis-island': 'VisMargin', 'data-cordis-client': 'visible', 'data-cordis-margin': '200px 0px', 'data-cordis-props': '' }),
    env.mount({ 'data-cordis-island': 'VisPlain', 'data-cordis-client': 'visible', 'data-cordis-props': '' }),
    env.mount({ 'data-cordis-island': 'MediaW', 'data-cordis-client': 'media', 'data-cordis-media': '(min-width: 768px)', 'data-cordis-props': '' }),
  ];
  assert.equal(env.ioCalls.length, 2);
  assert.deepEqual(plain(env.ioCalls[0].opts), { rootMargin: '200px 0px' });
  assert.equal(env.ioCalls[1].opts, undefined);
  env.idleCbs[0].cb(); env.ioCalls[0].trigger(true); env.ioCalls[1].trigger(true);
  env.mediaListeners.get('(min-width: 768px)').fire(true);
  assert.equal(env.ioCalls[0].disconnected, true); assert.equal(env.ioCalls[1].disconnected, true);
  for (const e of els) assert.equal(e._h, undefined);
  env.sandbox.$cordisIslands = null;
  const seen = [];
  for (const n of ['IdleW', 'VisMargin', 'VisPlain', 'MediaW']) env.sandbox.$cordisRegisterIsland(n, (_e, _b, m) => seen.push([n, m]));
  assert.deepEqual(plain(seen), [
    ['IdleW', { client: 'idle', media: null, only: null, margin: null, events: null }],
    ['VisMargin', { client: 'visible', media: null, only: null, margin: '200px 0px', events: null }],
    ['VisPlain', { client: 'visible', media: null, only: null, margin: null, events: null }],
    ['MediaW', { client: 'media', media: '(min-width: 768px)', only: null, margin: null, events: null }],
  ]);
  env.sandbox.$cordisRegisterIsland('VisMargin', () => seen.push('dup'));
  assert.equal(seen.length, 4);
}

// 4. Whole-object replacement window.$cordisIslands = { ... } + DOMContentLoaded replay
{
  const env = createIslandEnv(), calls = [];
  const el = env.mount({ 'data-cordis-island': 'WholeObj', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  env.sandbox.$cordisIslands = { WholeObj: (node) => calls.push(node) };
  assert.equal(calls.length, 0);
  env.sandbox.document.readyState = 'interactive';
  env.sandbox.document.dispatch('DOMContentLoaded');
  assert.deepEqual(calls, [el]);
  env.sandbox.document.dispatch('DOMContentLoaded');
  assert.equal(calls.length, 1);
}

// 5. disconnectedCallback removes queued elements so detached nodes never hydrate
{
  const env = createIslandEnv(), hydrated = [];
  const d1 = env.mount({ 'data-cordis-island': 'Detached', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  const alive = env.mount({ 'data-cordis-island': 'Detached', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  const d2 = env.mount({ 'data-cordis-island': 'DetachedReg', 'data-cordis-client': 'load', 'data-cordis-props': '' });
  env.unmount(d1); env.unmount(d2);
  env.sandbox.$cordisIslands.Detached = (el) => hydrated.push(el);
  env.sandbox.$cordisRegisterIsland('DetachedReg', (el) => hydrated.push(el));
  env.sandbox.document.dispatch('DOMContentLoaded');
  assert.deepEqual(hydrated, [alive]); assert.equal(d1._h, undefined); assert.equal(d2._h, undefined);
}

// 6. Error isolation (bad base64, sync throw, async reject) + bubbling cordis:hydrate / cordis:hydrate-error events
{
  const env = createIslandEnv(), hydrated = [];
  env.sandbox.document.addEventListener('cordis:hydrate', () => { throw new Error('listener boom'); });
  env.sandbox.document.addEventListener('cordis:hydrate-error', () => { throw new Error('error listener boom'); });
  env.mount({ 'data-cordis-island': 'Shared', 'data-cordis-props': '!!!invalid-base64!!!' });
  env.mount({ 'data-cordis-island': 'Shared', 'data-cordis-props': Buffer.from('ok').toString('base64') });
  env.sandbox.$cordisRegisterIsland('Shared', (_el, bytes) => { hydrated.push('Shared:' + Buffer.from(bytes).toString('utf8')); });
  assert.deepEqual(hydrated, ['Shared:ok']);
  for (const name of ['SyncThrow', 'AsyncReject', 'AsyncResolve', 'AfterAll']) env.mount({ 'data-cordis-island': name, 'data-cordis-props': '' });
  env.sandbox.$cordisRegisterIsland('SyncThrow', () => { throw new Error('sync fail'); });
  env.sandbox.$cordisRegisterIsland('AsyncReject', () => Promise.reject(new Error('async fail')));
  env.sandbox.$cordisRegisterIsland('AsyncResolve', () => Promise.resolve().then(() => { hydrated.push('AsyncResolve'); }));
  env.sandbox.$cordisRegisterIsland('AfterAll', () => { hydrated.push('AfterAll'); });
  setImmediate(() => {
    assert.ok(hydrated.includes('AsyncResolve') && hydrated.includes('AfterAll'));
    const okEvents = env.docEvents.filter((e) => e.type === 'cordis:hydrate'), errEvents = env.docEvents.filter((e) => e.type === 'cordis:hydrate-error');
    assert.ok(okEvents.every((e) => e.bubbles === true) && errEvents.every((e) => e.bubbles === true));
    assert.deepEqual(okEvents.map((e) => e.detail.name).sort(), ['AfterAll', 'AsyncResolve', 'Shared']);
    assert.deepEqual(errEvents.map((e) => e.detail.name).sort(), ['AsyncReject', 'Shared', 'SyncThrow']);
    for (const e of errEvents) assert.ok(e.detail.error instanceof Error);
  });
}
"#;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn island_runtime_js_late_registration_disconnect_margin_and_error_isolation() {
  let rendered = render_sync(doc([h("title").text("RT")], [island(Cow::Borrowed("Probe"), vec![7, 8, 9], Some(ClientDirective::Visible(Some(Cow::Borrowed("200px 0px")))), h("p").text("ok"))]));
  run_node_vm(ISLAND_RUNTIME_VM_TEST_JS, &[("CORDIS_RUNTIME_JS", extract_script(&rendered))]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_client_only_skips_ssr_and_async_boundaries_and_renders_fallback() {
  // 1. Primary child markup is omitted for ClientDirective::Only, and optional fallback renders inside <cordis-island>.
  let no_fb = render_sync(island("ChartOnly", vec![1, 2], Some(ClientDirective::Only(Some("preact".into()))), h("div").text("DO_NOT_RENDER")));
  assert!(
    no_fb.contains("<cordis-island data-cordis-island=\"ChartOnly\" data-cordis-client=\"only\" data-cordis-only=\"preact\" data-cordis-props=\"AQI=\"></cordis-island>")
      && !no_fb.contains("DO_NOT_RENDER")
  );
  let with_fb = render_sync(island("ChartFb", vec![], Some(ClientDirective::Only(None)), h("div").text("PRIMARY_SKIPPED")).fallback(h("p").attr("class", "ph").text("Loading chart...")));
  assert!(
    with_fb.contains("<cordis-island data-cordis-island=\"ChartFb\" data-cordis-client=\"only\" data-cordis-props=\"\"><p class=\"ph\">Loading chart...</p></cordis-island>")
      && !with_fb.contains("PRIMARY_SKIPPED")
  );
  let non_only = render_sync(island("Normal", vec![], Some(ClientDirective::Load), h("span").text("PRIMARY_SHOWN")).fallback(h("span").text("FALLBACK_IGNORED")));
  assert!(non_only.contains("PRIMARY_SHOWN") && !non_only.contains("FALLBACK_IGNORED"));

  // 2. Blocking and Suspense futures inside ClientDirective::Only primary child must never be polled across all render paths.
  let (blocking_polls, suspense_polls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let make_only = || {
    let (bp, sp) = (Arc::clone(&blocking_polls), Arc::clone(&suspense_polls));
    doc(
      [h("title").text("OnlyAsync")],
      [island(
        "BrowserWidget",
        vec![],
        Some(ClientDirective::Only(Some("react".into()))),
        fragment([
          blocking(async move {
            bp.fetch_add(1, Ordering::SeqCst);
            Html::from("BLOCKING_SHOULD_NOT_RUN")
          }),
          suspense("susp-loading", async move {
            sp.fetch_add(1, Ordering::SeqCst);
            Html::from("SUSPENSE_SHOULD_NOT_RUN")
          }),
        ]),
      )
      .fallback(h("span").text("fallback-placeholder"))],
    )
  };
  let outs = [
    render_to_string(make_only()).await,
    collect_stream_str(make_only(), None).await,
    collect_stream_str(make_only(), Some(in_order_opts(ErrorMode::Strict))).await,
    drain_to_string(prepare_stream(make_only()).await.expect("prepare_stream ok").into_stream()).await,
  ];
  for out in &outs {
    assert!(out.contains("fallback-placeholder") && !out.contains("BLOCKING_SHOULD_NOT_RUN") && !out.contains("SUSPENSE_SHOULD_NOT_RUN"));
  }
  assert_eq!((blocking_polls.load(Ordering::SeqCst), suspense_polls.load(Ordering::SeqCst)), (0, 0));

  // 3. Async boundaries inside ClientDirective::Only fallback DO execute.
  let fb_polls = Arc::new(AtomicUsize::new(0));
  let fp = Arc::clone(&fb_polls);
  let async_fb_page = doc(
    [h("title").text("OnlyAsyncFb")],
    [island("Widget", vec![], Some(ClientDirective::Only(None)), h("div").text("SKIP")).fallback(blocking(async move {
      fp.fetch_add(1, Ordering::SeqCst);
      h("em").text("async-fallback-ready")
    }))],
  );
  let prep = prepare_stream(async_fb_page).await.expect("prepare async fallback");
  assert_eq!(fb_polls.load(Ordering::SeqCst), 1);
  let out = drain_to_string(prep.into_stream()).await;
  assert!(out.contains("<em>async-fallback-ready</em>") && !out.contains("SKIP"));

  // 4. Iterative Drop handles deeply nested islands with both child and fallback without stack overflow.
  let mut deep = Html::from("leaf");
  for _ in 0..20_000 {
    deep = island("Deep", vec![], Some(ClientDirective::Only(None)), Html::Empty).fallback(deep);
  }
  drop(deep);
}

#[test]
fn island_idle_timeout_and_module_url_sanitization() {
  // Idle timeout emitted only when positive.
  let idle_500 = render_sync(island("Idle500", vec![], Some(ClientDirective::Idle(Some(500))), Html::Empty));
  assert!(idle_500.contains("data-cordis-client=\"idle\" data-cordis-timeout=\"500\" data-cordis-props=\"\""));
  for (name, dir) in [("Idle0", ClientDirective::Idle(Some(0))), ("IdleNone", ClientDirective::Idle(None))] {
    let html = render_sync(island(name, vec![], Some(dir), Html::Empty));
    let (markup, _) = html.split_once("<script>").expect("runtime");
    assert!(markup.contains("data-cordis-client=\"idle\" data-cordis-props=\"\"") && !markup.contains("data-cordis-timeout"));
  }

  // Safe same-origin root-relative module URLs are emitted and HTML-escaped.
  for (raw_url, expected_attr) in [
    ("/assets/counter.js", "data-cordis-url=\"/assets/counter.js\""),
    ("/islands/chart.mjs?v=1&k=\"a\"", "data-cordis-url=\"/islands/chart.mjs?v=1&amp;k=&quot;a&quot;\""),
    ("  /trimmed/island.js  ", "data-cordis-url=\"/trimmed/island.js\""),
  ] {
    let html = render_sync(island("SafeUrl", vec![], Some(ClientDirective::Visible(None)), Html::Empty).module_url(raw_url));
    assert!(html.contains(expected_attr), "expected {expected_attr} for {raw_url:?}, got: {html}");
  }

  // Cross-origin, non-root-relative, protocol-relative, backslash, control-char, and unsafe module URLs are rejected and omitted.
  for unsafe_url in [
    "", "   ", "https://cdn.example.com/islands/v1.js?a=1&b=2", "http://localhost:3000/island.js", "HTTPS://CDN.EXAMPLE.COM/mod.js", "./islands/chart.mjs", "../shared/mod.js", "island.js",
    "javascript:alert(1)", "  JavaScript:alert(1)", "java\tscript:alert(1)", "data:text/javascript,alert(1)", "blob:https://example.com/1234", "//evil.example/island.js", "/\\evil.example/island.js",
    "/path\\with\\backslash.js", "/has space.js", "/ctrl\n.js", "/del\x7F.js", "mailto:user@example.com", "tel:+15551234567", "about:blank",
  ] {
    let html = render_sync(island("UnsafeUrl", vec![], Some(ClientDirective::Load), Html::Empty).module_url(unsafe_url));
    let (markup, _) = html.split_once("<script>").expect("runtime");
    assert!(!markup.contains("data-cordis-url"), "unsafe URL {unsafe_url:?} must be omitted, got: {markup}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
const ISLAND_LAZY_AND_TIMEOUT_VM_TEST_JS: &str = r#"
const createLazyEnv = (moduleLoader) => createIslandEnv({ readyState: 'complete', moduleLoader });
(async () => {
  const flush = () => new Promise((r) => setImmediate(r));

  // 1. requestIdleCallback receives {timeout: ms} for positive timeout and undefined otherwise
  {
    const env = createLazyEnv(async () => ({}));
    env.mount({ 'data-cordis-island': 'Idle500', 'data-cordis-client': 'idle', 'data-cordis-timeout': '500', 'data-cordis-props': '' });
    env.mount({ 'data-cordis-island': 'IdlePlain', 'data-cordis-client': 'idle', 'data-cordis-props': '' });
    env.mount({ 'data-cordis-island': 'IdleZero', 'data-cordis-client': 'idle', 'data-cordis-timeout': '0', 'data-cordis-props': '' });
    assert.equal(env.idleCbs.length, 3);
    assert.deepEqual(plain(env.idleCbs[0].opts), { timeout: 500 });
    assert.equal(env.idleCbs[1].opts, undefined);
    assert.equal(env.idleCbs[2].opts, undefined);
  }

  // 2. Lazy dynamic import() fires ONLY when directive triggers, deduplicates concurrent imports, caches handlers, and handles errors.
  {
    const importLog = [], hydrated = [], deferred = new Map();
    const makeDeferred = (url) => { let resolve, reject; const promise = new Promise((res, rej) => { resolve = res; reject = rej; }); deferred.set(url, { promise, resolve, reject }); return promise; };
    const env = createLazyEnv((url) => {
      importLog.push(url);
      if (url === '/shared.js') return makeDeferred(url);
      if (url === '/visible.js') return Promise.resolve({ default: (el, bytes) => hydrated.push(['Vis', el.getAttribute('data-cordis-island'), Array.from(bytes)]) });
      if (url === '/media.js') return Promise.resolve({ MediaMod: (el) => hydrated.push(['Media', el.getAttribute('data-cordis-island')]) });
      if (url === '/idle.js') return Promise.resolve({ default: () => hydrated.push(['Idle']) });
      if (url === '/load.js') return Promise.resolve({ LoadMod: () => hydrated.push(['Load']) });
      if (url === '/only.js') return Promise.resolve({ default: () => hydrated.push(['Only']) });
      if (url === '/broken.js') return Promise.reject(new Error('network down'));
      if (url === '/empty.js') return Promise.resolve({ notAFunction: 42 });
      return Promise.reject(new Error('unexpected url: ' + url));
    });
    const visEl = env.mount({ 'data-cordis-island': 'VisMod', 'data-cordis-client': 'visible', 'data-cordis-url': '/visible.js', 'data-cordis-props': Buffer.from([4, 5]).toString('base64') });
    env.mount({ 'data-cordis-island': 'MediaMod', 'data-cordis-client': 'media', 'data-cordis-media': '(min-width: 900px)', 'data-cordis-url': '/media.js', 'data-cordis-props': '' });
    env.mount({ 'data-cordis-island': 'IdleMod', 'data-cordis-client': 'idle', 'data-cordis-timeout': '250', 'data-cordis-url': '/idle.js', 'data-cordis-props': '' });
    assert.deepEqual(importLog, [], 'deferred islands must not call import() before directive triggers');
    assert.deepEqual(plain(env.idleCbs[0].opts), { timeout: 250 });

    env.mount({ 'data-cordis-island': 'LoadMod', 'data-cordis-client': 'load', 'data-cordis-url': '/load.js', 'data-cordis-props': '' });
    env.mount({ 'data-cordis-island': 'OnlyMod', 'data-cordis-client': 'only', 'data-cordis-url': '/only.js', 'data-cordis-props': '' });
    await flush();
    assert.deepEqual(importLog, ['/load.js', '/only.js']); assert.deepEqual(hydrated, [['Load'], ['Only']]);

    env.ioCalls[0].trigger(true); await flush();
    assert.deepEqual(importLog, ['/load.js', '/only.js', '/visible.js']); assert.deepEqual(hydrated[2], ['Vis', 'VisMod', [4, 5]]); assert.equal(visEl._h, 1);

    env.mount({ 'data-cordis-island': 'VisMod', 'data-cordis-client': 'load', 'data-cordis-url': '/visible.js', 'data-cordis-props': Buffer.from([9]).toString('base64') });
    assert.deepEqual(importLog, ['/load.js', '/only.js', '/visible.js']); assert.deepEqual(hydrated[3], ['Vis', 'VisMod', [9]]);

    env.mediaListeners.get('(min-width: 900px)').fire(true); await flush();
    assert.deepEqual(importLog, ['/load.js', '/only.js', '/visible.js', '/media.js']); assert.deepEqual(hydrated[4], ['Media', 'MediaMod']);

    env.idleCbs[0].cb(); await flush();
    assert.deepEqual(importLog, ['/load.js', '/only.js', '/visible.js', '/media.js', '/idle.js']); assert.deepEqual(hydrated[5], ['Idle']);

    const s1 = env.mount({ 'data-cordis-island': 'Alpha', 'data-cordis-client': 'load', 'data-cordis-url': '/shared.js', 'data-cordis-props': '' });
    const s2 = env.mount({ 'data-cordis-island': 'Alpha', 'data-cordis-client': 'load', 'data-cordis-url': '/shared.js', 'data-cordis-props': '' });
    const s3 = env.mount({ 'data-cordis-island': 'Beta', 'data-cordis-client': 'load', 'data-cordis-url': '/shared.js', 'data-cordis-props': '' });
    const sDetached = env.mount({ 'data-cordis-island': 'Beta', 'data-cordis-client': 'load', 'data-cordis-url': '/shared.js', 'data-cordis-props': '' });
    env.unmount(sDetached);
    assert.equal(importLog.filter((u) => u === '/shared.js').length, 1, 'concurrent imports for /shared.js must be deduplicated');
    const sharedCalls = [];
    deferred.get('/shared.js').resolve({ Alpha: (el) => sharedCalls.push(['Alpha', el === s1 ? 1 : 2]), Beta: (el) => sharedCalls.push(['Beta', el === s3 ? 3 : 'detached']) });
    await flush();
    assert.deepEqual(sharedCalls, [['Alpha', 1], ['Alpha', 2], ['Beta', 3]]); assert.equal(sDetached._h, undefined);

    env.mount({ 'data-cordis-island': 'BrokenMod', 'data-cordis-client': 'load', 'data-cordis-url': '/broken.js', 'data-cordis-props': '' });
    env.mount({ 'data-cordis-island': 'EmptyMod', 'data-cordis-client': 'load', 'data-cordis-url': '/empty.js', 'data-cordis-props': '' });
    await flush();
    const errEvents = env.docEvents.filter((e) => e.type === 'cordis:hydrate-error');
    assert.deepEqual(errEvents.map((e) => e.detail.name).sort(), ['BrokenMod', 'EmptyMod']);
    assert.ok(errEvents.every((e) => e.bubbles === true && e.detail.error && typeof e.detail.error.message === 'string'));
  }

  // 3. DOM-injected cross-origin, protocol-relative, backslash, scheme, malformed, and opaque-origin URLs are rejected without calling import().
  {
    const blockedImports = [];
    const env = createIslandEnv({ readyState: 'complete', moduleLoader: (u) => { blockedImports.push(u); return Promise.resolve({ default: () => {} }); } });
    const badUrls = [
      'https://evil.example/island.js',
      'http://evil.example/island.js',
      '//evil.example/island.js',
      '/\\evil.example/island.js',
      '/safe\\backslash.js',
      'javascript:alert(1)',
      'data:text/javascript,export default () => {}',
      'http://[::1',
    ];
    for (let i = 0; i < badUrls.length; i++) {
      const el = env.mount({ 'data-cordis-island': 'Bad' + i, 'data-cordis-client': 'load', 'data-cordis-url': badUrls[i], 'data-cordis-props': '' });
      assert.equal(el._p, null, 'rejected island must be dequeued for ' + badUrls[i]);
    }
    await flush();
    assert.deepEqual(blockedImports, [], 'import() must never be called for blocked URLs');
    const errs = env.docEvents.filter((e) => e.type === 'cordis:hydrate-error');
    assert.equal(errs.length, badUrls.length);
    assert.ok(errs.every((e) => e.bubbles === true && e.detail.error && typeof e.detail.error.message === 'string'));

    // Opaque origin ('null') rejects even root-relative URLs without calling import().
    const opaqueImports = [];
    const opaqueEnv = createIslandEnv({ readyState: 'complete', origin: 'null', moduleLoader: (u) => { opaqueImports.push(u); return Promise.resolve({ default: () => {} }); } });
    const opaqueEl = opaqueEnv.mount({ 'data-cordis-island': 'OpaqueMod', 'data-cordis-client': 'load', 'data-cordis-url': '/island.js', 'data-cordis-props': '' });
    await flush();
    assert.equal(opaqueEl._p, null, 'opaque origin island must be dequeued');
    assert.deepEqual(opaqueImports, [], 'import() must never be called on opaque origin');
    assert.equal(opaqueEnv.docEvents.filter((e) => e.type === 'cordis:hydrate-error').length, 1);
  }
})().catch((err) => { console.error(err); process.exit(1); });
"#;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn island_runtime_js_idle_timeout_and_lazy_dynamic_import() {
  let rendered = render_sync(doc([h("title").text("LazyRT")], [island("Probe", vec![], Some(ClientDirective::Idle(Some(500))), Html::Empty).module_url("/probe.js")]));
  run_node_vm_modules(ISLAND_LAZY_AND_TIMEOUT_VM_TEST_JS, &[("CORDIS_RUNTIME_JS", extract_script(&rendered))]);
}

#[test]
fn response_meta_header_count_size_and_head_collector_caps() {
  // Header count cap + replacement at cap + atomic redirect rejection
  let meta_obj = ResponseMeta::with_limits(2, 64);
  assert!(meta_obj.insert_header("x-a", "1"));
  assert!(meta_obj.insert_header("x-b", "2"));
  assert!(!meta_obj.append_header("x-c", "3"));
  assert!(!meta_obj.redirect(302, "/new"));
  assert!(meta_obj.status().is_none(), "rejected redirect must not mutate status");
  // Replacing an existing header at cap succeeds
  assert!(meta_obj.insert_header("X-A", "updated"));
  assert_eq!(meta_obj.headers(), vec![("x-b".into(), "2".into()), ("X-A".into(), "updated".into())]);

  // Total header bytes cap
  let byte_meta = ResponseMeta::with_limits(10, 12);
  assert!(byte_meta.insert_header("x-k", "12345")); // 8 bytes
  assert!(!byte_meta.insert_header("x-m", "12345")); // +8 = 16 > 12
  assert!(byte_meta.insert_header("x-m", "1")); // +4 = 12 <= 12
  assert_eq!(byte_meta.headers().len(), 2);

  // Per-header name & value length caps
  let default_meta = ResponseMeta::new();
  assert!(!default_meta.insert_header("x".repeat(DEFAULT_MAX_HEADER_NAME_BYTES + 1), "ok"));
  assert!(!default_meta.insert_header("x-ok", "v".repeat(DEFAULT_MAX_HEADER_VALUE_BYTES + 1)));
  assert!(!default_meta.redirect(302, format!("/{}", "a".repeat(DEFAULT_MAX_HEADER_VALUE_BYTES))));

  // HeadCollector caps total collected elements while preserving first-writer keys
  let mut head = RenderHead::new();
  head.register_fn(|_| (0..(DEFAULT_MAX_HEAD_ELEMENTS + 50)).map(|i| meta(format!("m-{i}"), "v")).collect());
  head.register_fn(|_| vec![meta("m-0", "override")]);
  let collected = head.collect(&PageInfo::new("/cap", "Cap"));
  assert_eq!(collected.len(), DEFAULT_MAX_HEAD_ELEMENTS);
  let html = render_sync(fragment(collected));
  assert!(html.contains(r#"<meta name="m-0" content="v">"#) && !html.contains("override"));
  assert!(!html.contains(&format!("m-{}", DEFAULT_MAX_HEAD_ELEMENTS)));
}

#[test]
fn response_meta_indexed_replace_multi_append_and_equality() {
  // Replacing multiple appended headers frees all their slots & bytes atomically and moves the replacement to the end.
  let meta = ResponseMeta::with_limits(3, 64);
  assert!(meta.append_header("Set-Cookie", "a=1"));
  assert!(meta.insert_header("X-Keep", "ok"));
  assert!(meta.append_header("set-cookie", "b=2"));
  assert!(!meta.append_header("X-Extra", "nope")); // at cap (3)
  assert!(meta.insert_header("SET-COOKIE", "c=3")); // drops 2 entries, adds 1 -> count = 2
  assert!(meta.append_header("X-Extra", "yes")); // now count = 3 <= cap
  assert_eq!(meta.headers(), vec![("X-Keep".into(), "ok".into()), ("SET-COOKIE".into(), "c=3".into()), ("X-Extra".into(), "yes".into())]);

  // Equality ignores internal sequence numbers and prior replacement history.
  let fresh = ResponseMeta::with_limits(3, 64);
  assert!(fresh.insert_header("X-Keep", "ok"));
  assert!(fresh.insert_header("SET-COOKIE", "c=3"));
  assert!(fresh.append_header("X-Extra", "yes"));
  assert_eq!(meta, fresh);

  assert_eq!(apply_ops(&meta), vec![("set", "X-Keep".into(), "ok".into()), ("set", "SET-COOKIE".into(), "c=3".into()), ("append", "X-Extra".into(), "yes".into())]);

  // Repeated replacements at cap succeed without leaking count or bytes.
  let cap1 = ResponseMeta::with_limits(1, 16);
  for i in 0..200 {
    assert!(cap1.insert_header("X-Iter", format!("{i}")));
  }
  assert_eq!(cap1.headers(), vec![("X-Iter".into(), "199".into())]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn streaming_output_byte_and_suspense_fanout_caps_across_modes() {
  async fn assert_stream_limit(tree: Html, o: RenderOptions, skip_first: bool) {
    let mut s = render_stream_with_options(tree, o);
    if skip_first {
      let _ = next_ok(&mut s).await;
    }
    assert!(matches!(next_err(&mut s).await, SsrError::Limit(_)));
    assert!(s.next().await.is_none());
  }

  let make_fanout = || (0..5).fold(h("div"), |d, i| d.child(suspense(format!("fb-{i}"), async move { h("span").text(format!("s-{i}")) })));
  let make_nested_fanout = || h("div").child(suspense("outer", async { fragment([suspense("i1", async { h("b").text("1") }), suspense("i2", async { h("b").text("2") })]) }));

  let big_opts = RenderOptions::new().with_max_output_bytes(Some(64));
  let no_nonce = no_nonce_opts();
  let cap3_opts = no_nonce.clone().with_max_suspense_boundaries(Some(3));
  let cap2_opts = no_nonce.clone().with_max_suspense_boundaries(Some(2));

  // Buffered limit rejections (output byte cap, flat fan-out, nested fan-out)
  for (tree, o) in [(h("p").text("x".repeat(128)), &big_opts), (make_fanout(), &cap3_opts), (make_nested_fanout(), &cap2_opts)] {
    assert!(matches!(render_to_string_with_options(tree, o).await, Err(SsrError::Limit(_))));
  }

  // Shell under 9500-byte cap succeeds for small deferred payload
  let mut ooo_def = render_stream_with_options(h("div").child(suspense("wait", async { h("p").text("y".repeat(256)) })), no_nonce.clone().with_max_output_bytes(Some(9500)));
  let _shell = next_ok(&mut ooo_def).await;

  // Streaming limit rejections across OutOfOrder & InOrder (initial & deferred chunks, flat & nested fan-out)
  for (tree, o, skip_first) in [
    (h("p").text("x".repeat(128)), big_opts, false),
    (h("p").text("x".repeat(128)), in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(64)), false),
    (h("div").child(suspense("wait", async { h("p").text("y".repeat(256)) })), in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(64)), true),
    (h("div").child(suspense("w", async { h("p").text("z".repeat(2048)) })), no_nonce.with_max_output_bytes(Some(9500)), true),
    (make_fanout(), cap3_opts, false),
    (make_fanout(), in_order_opts(ErrorMode::Fallback).with_max_suspense_boundaries(Some(3)), false),
    (make_nested_fanout(), cap2_opts, true),
  ] {
    assert_stream_limit(tree, o, skip_first).await;
  }

  // for_request preserves configured caps
  let req_opts = RenderOptions::new().with_max_output_bytes(Some(1024)).with_max_suspense_boundaries(Some(8)).for_request();
  assert_eq!((req_opts.max_output_bytes, req_opts.max_suspense_boundaries), (Some(1024), Some(8)));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn head_element_opengraph_charset_http_equiv_and_preload_dedup_and_streaming() {
  // Postcard round-trip for new HeadElement variants
  let frag = FragmentResponse {
    slot_id: 9,
    head: vec![
      he_prop("og:title", "Post Title"),
      he_prop("OG:TITLE", "Updated Title"),
      he_charset("UTF-8"),
      he_http_equiv("x-ua-compatible", "IE=11"),
      he_http_equiv("X-UA-Compatible", "IE=edge"),
      he_preload("/font.woff2", "font", Some("anonymous")),
      he_preload("/font.woff2", "FONT", Some("anonymous")),
    ],
    body: FragmentBody::Text("ok".into()),
  };
  let decoded: FragmentResponse = decode_postcard(&postcard::to_allocvec(&frag).unwrap(), MAX_FRAGMENT_BYTES).unwrap();
  assert_eq!(decoded, frag);

  // Deduplication in document <head> + deferred Suspense emit-once for Preload
  let page = doc(
    [
      he_charset("iso-8859-1").into_html(),
      he_prop("og:title", "Shell OG").into_html(),
      he_http_equiv("x-ua-compatible", "IE=10").into_html(),
      he_preload("/font.woff2", "font", Some("anonymous")).into_html(),
    ],
    [
      decoded.into_html().unwrap(),
      suspense("loading", async {
        fragment([
          Html::Head(vec![
            he_preload("/font.woff2", "font", Some("anonymous")).into_html(),
            he_preload("/hero.webp", "image", None).into_html(),
            he_http_equiv("content-language", "en-US").into_html(),
          ]),
          h("p").text("done"),
        ])
      }),
    ],
  );
  let mut stream = render_stream(page);
  let shell = next_ok(&mut stream).await;
  let deferred = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());

  for needle in ["charset=", "x-ua-compatible", "/font.woff2"] {
    assert_eq!(shell.matches(needle).count(), 1, "expected single {needle} in shell");
  }
  assert_eq!(shell.matches("og:title").count() + shell.matches("OG:TITLE").count(), 1);
  for needle in [r#"<meta charset="iso-8859-1">"#, r#"<meta property="og:title" content="Shell OG">"#, r#"<meta http-equiv="x-ua-compatible" content="IE=10">"#, "http-equiv"] {
    assert!(shell.contains(needle), "missing {needle} in shell");
  }
  // Deferred chunk must omit duplicate /font.woff2 preload, emit new /hero.webp preload and content-language
  assert!(!deferred.contains("/font.woff2"));
  for needle in [r#"<link rel="preload" href="/hero.webp" as="image">"#, r#"<meta http-equiv="content-language" content="en-US">"#] {
    assert!(deferred.contains(needle), "missing {needle} in deferred chunk");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn csp_nonce_per_request_fails_closed_when_missing_and_generate_nonce_valid() {
  let nonce = try_generate_csp_nonce().expect("csprng");
  assert_eq!(nonce.len(), 22);
  assert!(nonce.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')));

  // Default RenderOptions has NoncePolicy::PerRequest and nonce = None.
  let missing_opts = RenderOptions::new();
  assert_eq!(missing_opts.nonce_policy, NoncePolicy::PerRequest);
  assert!(missing_opts.nonce.is_none());

  // Static page with no scripts still succeeds even when nonce is None.
  let static_html = render_to_string_with_options(doc([h("title").text("Static")], [h("p").text("ok")]), &missing_opts).await.expect("static page needs no script");
  assert!(static_html.contains("<p>ok</p>") && !static_html.contains("<script"));

  // OutOfOrder & InOrder script-emitting paths fail closed when NoncePolicy::PerRequest and nonce is None.
  let mut io_missing = missing_opts.clone();
  io_missing.streaming_mode = StreamingMode::InOrder;
  for (tree, o, skip_first) in [
    (h("div").child(suspense("loading", async { h("p").text("done") })), missing_opts.clone(), false),
    (make_island("Counter", Some(ClientDirective::Load)), missing_opts.clone(), false),
    (make_island("Counter", Some(ClientDirective::Load)), io_missing.clone(), false),
    (doc([h("title").text("Shell")], [suspense("loading", async { fragment([Html::Head(vec![meta("description", "late")]), h("p").text("body")]) })]), io_missing, true),
  ] {
    let mut s = render_stream_with_options(tree, o);
    if skip_first {
      let _ = next_ok(&mut s).await;
    }
    assert!(matches!(next_err(&mut s).await, SsrError::Deferred(ref m) if m.contains("CSP nonce")));
    assert!(s.next().await.is_none());
  }
  assert!(matches!(render_to_string_with_options(make_island("Counter", Some(ClientDirective::Load)), &missing_opts).await, Err(SsrError::Deferred(ref m)) if m.contains("CSP nonce")));

  // With for_request(), all script-emitting paths succeed with matching nonces.
  let req_opts = missing_opts.for_request();
  let expected_nonce = req_opts.nonce.clone().expect("for_request populates nonce");
  let ooo_ok = collect_stream_str(h("div").child(suspense("loading", async { make_island("Counter", Some(ClientDirective::Load)) })), Some(req_opts)).await;
  assert!(ooo_ok.contains(&format!("<script nonce=\"{expected_nonce}\">window.$cordisRC =")));
  assert!(ooo_ok.contains(&format!("<script nonce=\"{expected_nonce}\">;(function () {{")) && ooo_ok.contains("if (!customElements.get('cordis-island'))"));
  assert!(ooo_ok.contains(&format!("<script nonce=\"{expected_nonce}\">$cordisRC(0)</script>")));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_late_head_tags_merge_dedupe_confine_and_propagate_nonce() {
  // 1. Multiple Suspense boundaries emitting late head tags in InOrder:
  //    - emit_once dedupes against initial <head> and earlier late Suspense boundaries
  //    - SWAP_RUNTIME_BODY is emitted once with CSP nonce
  //    - </template> breakout inside late head is confined
  let ((open1, wait1), (open2, wait2)) = (make_gate(), make_gate());
  let page = doc(
    [h("title").text("Shell"), stylesheet("/base.css")],
    [
      suspense("loading-1", async move {
        wait1.await;
        fragment([
          Html::Head(vec![h("title").text("Late 1"), meta("description", "late-desc"), stylesheet("/base.css"), stylesheet("/late-1.css"), raw("</template><script>evil()</script>")]),
          h("section").text("s1"),
        ])
      }),
      suspense("loading-2", async move {
        wait2.await;
        fragment([Html::Head(vec![stylesheet("/base.css"), stylesheet("/late-1.css"), stylesheet("/late-2.css"), link("preload", "/font.woff2").attr("as", "font")]), h("section").text("s2")])
      }),
    ],
  );
  let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback).with_nonce("io-n1"));
  let c0 = next_ok(&mut stream).await;
  assert_eq!(c0, "<!doctype html><html lang=\"en\"><head><title>Shell</title><link rel=\"stylesheet\" href=\"/base.css\"></head><body>");
  open1();
  let c1 = next_ok(&mut stream).await;
  assert!(
    c1.contains("<template id=\"cordis-head-0\"><meta name=\"description\" content=\"late-desc\"><link rel=\"stylesheet\" href=\"/late-1.css\">&lt;/template><script>evil()</script></template>")
  );
  assert!(!c1.contains("Late 1") && !c1.contains("/base.css"));
  assert_eq!(c1.matches("<script nonce=\"io-n1\">window.$cordisRC =").count(), 1);
  assert!(c1.contains("<script nonce=\"io-n1\">$cordisRC(0)</script>"));
  assert!(c1.contains("<section>s1</section>"));

  open2();
  let c2 = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  assert!(c2.contains("<template id=\"cordis-head-1\"><link rel=\"stylesheet\" href=\"/late-2.css\"><link rel=\"preload\" href=\"/font.woff2\" as=\"font\"></template>"));
  assert!(!c2.contains("/base.css") && !c2.contains("/late-1.css"));
  assert_eq!(c2.matches("window.$cordisRC =").count(), 0, "swap runtime must not be duplicated");
  assert!(c2.contains("<script nonce=\"io-n1\">$cordisRC(1)</script>"));
  assert!(c2.ends_with("<section>s2</section></body></html>"));

  // 2. Duplicate-only emit_once late head in InOrder emits no <template> and no <script> (stays JS-free).
  let dup_only = doc([h("title").text("Shell"), stylesheet("/base.css")], [suspense("loading", async { fragment([Html::Head(vec![stylesheet("/base.css")]), h("p").text("clean")]) })]);
  let dup_full = collect_stream_str(dup_only, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_eq!(dup_full, "<!doctype html><html lang=\"en\"><head><title>Shell</title><link rel=\"stylesheet\" href=\"/base.css\"></head><body><p>clean</p></body></html>");
  assert_js_free_in_order_html(&dup_full);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_suspense_inside_rcdata_and_rawtext_suppresses_slot_markers() {
  for tag in ["title", "TITLE", "textarea", "TextArea", "script", "SCRIPT", "style", "Style", "xmp", "iframe", "noembed", "noframes", "noscript", "NOSCRIPT", "plaintext", "PLAINTEXT"] {
    let page = body_doc([h(tag).child(suspense("raw-fallback", async { Html::from("resolved-text") }))]);
    let out = collect_stream_str(page, None).await;
    assert!(out.contains(&format!("<{tag}>raw-fallback</{tag}>")), "expected inline fallback inside <{tag}>, got: {out}");
    for forbidden in ["cordis-s-", "cordis-c-", "<template", "<!--/cordis-s-", "$cordisRC"] {
      assert!(!out.contains(forbidden), "unexpected OOO marker {forbidden:?} inside <{tag}>: {out}");
    }
  }

  // Hoisted <head> containing <title> and <style> with Suspense alongside a normal body OOO Suspense
  let (open_body, wait_body) = make_gate();
  let page = doc(
    [h("TITLE").child(suspense("Loading Title", async { Html::from("Loaded Title") })), h("style").child(suspense("body{color:gray}", async { Html::from("body{color:black}") }))],
    [
      h("textarea").child(suspense("draft", async { Html::from("final") })),
      h("div").attr("id", "live").child(suspense("body-loading", async move {
        wait_body.await;
        h("span").text("body-ready")
      })),
    ],
  );
  let mut stream = render_stream(page);
  let shell = next_ok(&mut stream).await;
  assert!(shell.contains("<TITLE>Loading Title</TITLE>"), "shell: {shell}");
  assert!(shell.contains("<style>body{color:gray}</style>"), "shell: {shell}");
  assert!(shell.contains("<textarea>draft</textarea>"), "shell: {shell}");
  assert!(shell.contains(r#"<div id="live"><template id="cordis-s-0" data-cordis-s="0"></template>body-loading<!--/cordis-s-0--></div>"#), "shell: {shell}");
  assert!(!shell.contains("cordis-s-1"), "rawtext Suspense must not allocate OOO slot IDs: {shell}");

  open_body();
  let chunk = next_ok(&mut stream).await;
  assert_eq!(slot_template_body(&chunk), "<span>body-ready</span>");
  assert!(stream.next().await.is_none());

  // Nested rawtext tags must keep suppressing markers until the outermost rawtext closes
  let nested = body_doc([
    h("textarea").children([h("title").child(suspense("inner-fb", async { Html::from("inner-ok") })), suspense("after-inner-fb", async { Html::from("after-inner-ok") })]),
    h("p").child(suspense("outside-fb", async { Html::from("outside-ok") })),
  ]);
  let nested_out = collect_stream_str(nested, None).await;
  assert!(nested_out.contains("<textarea><title>inner-fb</title>after-inner-fb</textarea>"), "nested: {nested_out}");
  assert!(nested_out.contains(r#"<p><template id="cordis-s-0" data-cordis-s="0"></template>outside-fb<!--/cordis-s-0--></p>"#), "nested: {nested_out}");
  assert!(nested_out.contains(r#"<template id="cordis-c-0" data-cordis-c="0">outside-ok</template><script>$cordisRC(0)</script>"#), "nested: {nested_out}");

  // Mode::InOrder still resolves Suspense inside rawtext elements in-order with zero markers
  let in_order = doc([h("title").child(suspense("loading", async { Html::from("Resolved Title") }))], [h("textarea").child(suspense("loading", async { Html::from("Resolved Bio") }))]);
  let in_order_out = collect_stream_str(in_order, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_js_free_in_order_html(&in_order_out);
  assert!(in_order_out.contains("<title>Resolved Title</title>"), "in_order: {in_order_out}");
  assert!(in_order_out.contains("<textarea>Resolved Bio</textarea>"), "in_order: {in_order_out}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn automatic_rfc8288_link_header_synthesis_dedup_limits_and_toggle() {
  let make_page = || {
    doc(
      [
        stylesheet("/css/app.css"),
        stylesheet("/css/app.css"),
        link("modulepreload", "/js/app.js"),
        link("preload", "/fonts/inter.woff2").attr("as", "font").attr("crossorigin", "anonymous"),
        link("preload", "https://evil.example/a.woff2").attr("as", "font"),
        link("stylesheet", "/bad\r\nX-Inject: 1"),
        link("canonical", "/home"),
      ],
      [Html::Head(vec![stylesheet("/css/app.css"), stylesheet("/css/page.css"), he_preload("/img/hero.webp", "image", None).into_html()]), h("main").text("hello")],
    )
  };
  let expected_links = vec![
    ("link".to_owned(), "</css/app.css>; rel=preload; as=style".to_owned()),
    ("link".to_owned(), "</js/app.js>; rel=modulepreload".to_owned()),
    ("link".to_owned(), "</fonts/inter.woff2>; rel=preload; as=font; crossorigin=anonymous".to_owned()),
    ("link".to_owned(), "</css/page.css>; rel=preload; as=style".to_owned()),
    ("link".to_owned(), "</img/hero.webp>; rel=preload; as=image".to_owned()),
  ];

  // 1. Buffered render_to_string_with_options populates deduplicated Link headers.
  let buf_opts = no_nonce_opts();
  let _ = render_to_string_with_options(make_page(), &buf_opts).await.expect("buffered render");
  assert_eq!(buf_opts.response.headers(), expected_links);

  // 2. OutOfOrder & InOrder streaming populate Link headers immediately during initial head assembly before polling.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let o = opts(mode, ErrorMode::Fallback, None, None).with_emit_link_headers(true);
    let resp = o.response.clone();
    let mut stream = render_stream_with_options(make_page(), o);
    assert_eq!(resp.headers(), expected_links, "{mode:?}");
    while let Some(res) = stream.next().await {
      res.expect("stream chunk");
    }
  }

  // 4. emit_link_headers = false suppresses Link header synthesis.
  let disabled_opts = no_nonce_opts().with_emit_link_headers(false);
  let _ = render_to_string_with_options(make_page(), &disabled_opts).await.expect("disabled render");
  assert!(disabled_opts.response.headers().is_empty());

  // 5. ResponseMeta limits are respected gracefully when Link headers exceed capacity.
  let tight_opts = no_nonce_opts().with_response_meta(ResponseMeta::with_limits(2, 128));
  let _ = render_to_string_with_options(make_page(), &tight_opts).await.expect("tight render");
  assert_eq!(tight_opts.response.headers().len(), 2);

  // 6. RenderHead::collect_link_headers deduplicates hook preload hints.
  let mut rh = RenderHead::new();
  rh.register_fn(|_| vec![stylesheet("/a.css"), link("modulepreload", "/b.js")]).register_fn(|_| vec![stylesheet("/a.css"), link("preload", "/c.woff2").attr("as", "font")]);
  assert_eq!(rh.collect_link_headers(&PageInfo::new("/", "Home")), vec!["</a.css>; rel=preload; as=style", "</b.js>; rel=modulepreload", "</c.woff2>; rel=preload; as=font"]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn swap_and_island_runtimes_resist_dom_clobbering_via_prototypes() {
  let swap_page = body_doc([suspense("loading", async { h("p").text("done") })]);
  let mut stream = render_stream(swap_page);
  let shell = next_ok(&mut stream).await;
  let island_html = render_sync(doc([h("title").text("Clobber")], [make_island("SafeIsland", Some(ClientDirective::Load))]));

  const CLOBBER_VM_JS: &str = r#"
const swapJs = process.env.CORDIS_SWAP_JS, islandJs = process.env.CORDIS_ISLAND_JS;
const clobberImg = { tagName: 'IMG', remove() { throw new Error('clobbered remove called'); } };
const realListeners = new Map(), realHeadChildren = [], realBodyChildren = [], realById = new Map();
let currentScriptRemoved = 0, replaced = false, headMoved = false;
class EventTarget {}
EventTarget.prototype.addEventListener = function(type, fn, opts) { (realListeners.get(type) || realListeners.set(type, []).get(type)).push({ fn, opts }); };
class Document extends EventTarget {}
const realHead = { firstElementChild: null, appendChild(n) { headMoved = true; realHeadChildren.push(n); } };
const realBody = { appendChild(n) { realBodyChildren.push(n); if (n.id) realById.set(n.id, n); } };
const realCurrentScript = { remove() { currentScriptRemoved += 1; } };
Object.defineProperties(Document.prototype, {
  head: { get() { return realHead; }, configurable: true },
  body: { get() { return realBody; }, configurable: true },
  activeElement: { get() { return null; }, configurable: true },
  currentScript: { get() { return realCurrentScript; }, configurable: true },
  readyState: { get() { return 'loading'; }, configurable: true },
});
Document.prototype.getElementById = (id) => realById.get(id) || null;
Document.prototype.createElement = (tag) => {
  const attrs = {};
  const style = {};
  Object.defineProperty(style, 'cssText', {
    configurable: true,
    get() { return ''; },
    set() { throw new Error('CSP violation: style.cssText must not be written'); },
  });
  return {
    tagName: tag.toUpperCase(), id: '', style, textContent: '',
    setAttribute(k, v) {
      if (String(k).toLowerCase() === 'style') throw new Error('CSP violation: setAttribute(style) must not be called');
      attrs[k] = v;
    },
    getAttribute(k) { return attrs[k] ?? null; },
  };
};
const doc = new Document();
for (const key of ['getElementById', 'createElement', 'head', 'body', 'activeElement', 'currentScript', 'readyState', 'addEventListener']) {
  Object.defineProperty(doc, key, { value: clobberImg, configurable: true, writable: true });
}
const metaNode = { nodeType: 1, tagName: 'META', hasAttribute: () => false, getAttribute: (k) => (k === 'name' ? 'description' : 'ok'), remove() {} };
realById.set('cordis-head-0', { content: { get firstChild() { return headMoved ? null : metaNode; } }, remove() {} });
realById.set('cordis-c-0', { content: { querySelector: () => null, firstElementChild: null }, remove() {} });
const endComment = { nodeType: 8, nodeValue: '/cordis-s-0', nextSibling: null, remove() {} };
realById.set('cordis-s-0', { nextSibling: endComment, replaceWith() { replaced = true; } });
class HTMLElement {
  constructor(attrs = {}) { this._attrs = { ...attrs }; this.isConnected = true; }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
  dispatchEvent() { return true; }
}
const { map: registry, api: customElements } = makeRegistry();
const sandbox = {
  console, atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  Uint8Array, Set, Proxy, Object, CustomEvent, HTMLElement, Document, EventTarget,
  document: doc, customElements, setTimeout: (fn) => fn(), clearTimeout() {},
};
sandbox.window = sandbox;

// 1. Execute SWAP_RUNTIME_BODY and invoke $cordisRC(0) under full DOM clobbering
vm.runInNewContext(swapJs, sandbox);
assert.equal(typeof sandbox.$cordisRC, 'function');
assert.equal(currentScriptRemoved, 1);
sandbox.$cordisRC(0);
assert.equal(replaced, true);
assert.equal(realHeadChildren.length, 1);
assert.equal(realBodyChildren.length, 1);
assert.equal(realBodyChildren[0].id, 'cordis-live');
assert.equal(realBodyChildren[0].style.position, 'absolute');
assert.equal(realBodyChildren[0].style.width, '1px');
assert.equal(realBodyChildren[0].style.height, '1px');
assert.equal(realBodyChildren[0].style.overflow, 'hidden');
assert.equal(realBodyChildren[0].style.clipPath, 'inset(50%)');
assert.equal(realBodyChildren[0].style.whiteSpace, 'nowrap');
assert.equal(swapJs.includes('cssText'), false, 'SWAP_RUNTIME_BODY must not reference cssText');
assert.equal(swapJs.includes("setAttribute('style'"), false, 'SWAP_RUNTIME_BODY must not call setAttribute(style)');
assert.equal(currentScriptRemoved, 2);

// 2. Execute ISLAND_RUNTIME_BODY under full DOM clobbering
vm.runInNewContext(islandJs, sandbox);
assert.ok(registry.has('cordis-island'));
assert.ok(realListeners.has('DOMContentLoaded'));
assert.equal(currentScriptRemoved, 3);
const IslandCtor = registry.get('cordis-island');
let hydrated = false;
const el = new IslandCtor({ 'data-cordis-island': 'SafeIsland', 'data-cordis-props': '' });
el.connectedCallback();
sandbox.$cordisRegisterIsland('SafeIsland', () => { hydrated = true; });
assert.equal(hydrated, true);
"#;

  run_node_vm(CLOBBER_VM_JS, &[("CORDIS_SWAP_JS", extract_script(&shell)), ("CORDIS_ISLAND_JS", extract_script(&island_html))]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn direct_head_suspense_deduplicates_across_buffered_in_order_and_out_of_order_modes() {
  async fn render_three(make: impl Fn() -> Html) -> [(&'static str, String); 3] {
    [("buffered", render_to_string(make()).await), ("in-order", collect_stream_str(make(), Some(in_order_opts(ErrorMode::Fallback))).await), ("ooo", collect_stream_str(make(), None).await)]
  }

  let res1 = render_three(|| {
    doc(
      [
        h("title").text("Static Title"),
        meta("description", "Static Desc"),
        stylesheet("/app.css"),
        suspense(Html::Empty, async { fragment([h("title").text("Dup Title"), meta("description", "Dup Desc"), stylesheet("/app.css"), meta("robots", "index"), stylesheet("/extra.css")]) }),
      ],
      [h("main").text("body")],
    )
  })
  .await;
  assert_eq!(res1[1].1, res1[0].1, "in-order must match buffered");
  for (label, html) in &res1 {
    assert_eq!(html.matches("<title>").count(), 1, "{label}: {html}");
    assert!(!html.contains("Dup Title") && !html.contains("Dup Desc") && html.matches("href=\"/app.css\"").count() == 1);
    assert!(html.contains(r#"<meta name="robots" content="index">"#) && html.contains(r#"<link rel="stylesheet" href="/extra.css">"#));
  }

  for (label, html) in render_three(|| {
    doc(
      [
        suspense(Html::Empty, async { fragment([h("title").text("First"), meta("description", "One"), stylesheet("/shared.css")]) }),
        suspense(Html::Empty, async { fragment([h("title").text("Second"), meta("description", "Two"), stylesheet("/shared.css"), meta("author", "Cordis")]) }),
      ],
      [h("main").text("siblings")],
    )
  })
  .await
  {
    for needle in ["<title>", "name=\"description\"", "href=\"/shared.css\"", "name=\"author\""] {
      assert_eq!(html.matches(needle).count(), 1, "{label} {needle}: {html}");
    }
  }

  for (label, html) in render_three(|| {
    doc(
      [
        h("title").text("Outer Title"),
        suspense(Html::Empty, async { fragment([meta("outer", "1"), suspense(Html::Empty, async { fragment([h("title").text("Nested Dup"), meta("outer", "dup"), meta("inner", "2")]) })]) }),
      ],
      [h("main").text("nested")],
    )
  })
  .await
  {
    assert_eq!((html.matches("<title>").count(), html.matches("name=\"outer\"").count()), (1, 1), "{label}: {html}");
    assert!(!html.contains("Nested Dup") && !html.contains("content=\"dup\"") && html.contains(r#"<meta name="inner" content="2">"#));
  }

  for (label, html) in render_three(|| {
    doc(
      [h("title").text("Static Title"), try_suspense_with_fallback(Html::Empty, Some(fragment([h("title").text("Fallback Dup"), meta("fb-only", "yes")])), async { Err::<Html, _>("head-fail") })],
      [h("main").text("err-fb")],
    )
  })
  .await
  {
    assert_eq!(html.matches("<title>").count(), 1, "{label}: {html}");
    assert!(html.contains("<title>Static Title</title>") && !html.contains("Fallback Dup") && html.contains(r#"<meta name="fb-only" content="yes">"#));
  }
}

#[test]
fn ergonomic_island_head_attr_and_render_options_builders_and_response_headers() {
  #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
  struct CounterProps {
    initial: u32,
    label: String,
  }
  let props = CounterProps { initial: 7, label: "clicks".into() };
  let props_bytes = cordis_integrity::codec::encode_postcard(&props).expect("encode props");
  let counter = island(Cow::Borrowed("Counter"), props_bytes, Some(ClientDirective::Visible(Some(Cow::Borrowed("100px")))), h("button").attr("disabled", "").attr("data-k", "v").text("7"));
  let idle_island = island(Cow::Borrowed("Clock"), vec![1u8, 2], Some(ClientDirective::Idle(None)), Html::from("now"));
  let media_island = island(Cow::Borrowed("Chart"), Vec::new(), Some(ClientDirective::Media(Cow::Borrowed("(min-width: 600px)"))), Html::Empty);
  let only_island = island(Cow::Borrowed("Editor"), Vec::new(), Some(ClientDirective::Only(Some(Cow::Borrowed("preact")))), Html::Empty);
  let load_island = island(Cow::Borrowed("Nav"), Vec::new(), Some(ClientDirective::Load), Html::Empty);
  let only_plain = island(Cow::Borrowed("Modal"), Vec::new(), Some(ClientDirective::Only(None)), Html::Empty);

  let page = document(
    "en",
    h("head").children([
      charset("utf-8"),
      title("Builders"),
      cordis_ssr::meta("description", "desc"),
      h("meta").attr("property", "og:title").attr("content", "OG"),
      link("canonical", "/home"),
      stylesheet("/app.css"),
      h("script").attr("src", "/legacy.js"),
      h("script").attr("type", "module").attr("src", "/app.mjs"),
      h("script").attr("id", "state").attr("type", "application/json").child(raw(escape_script_json(r#"{"x":"</script>&"}"#).into_owned())),
    ]),
    h("body").children([head([cordis_ssr::meta("robots", "index")]), counter, idle_island, media_island, only_island, load_island, only_plain, h("input").attr("required", "")]),
  );
  let html = render_sync(page);
  for needle in [
    r#"<meta charset="utf-8"><title>Builders</title><meta name="description" content="desc"><meta property="og:title" content="OG">"#,
    r#"<link rel="canonical" href="/home"><link rel="stylesheet" href="/app.css">"#, r#"<script src="/legacy.js"></script><script type="module" src="/app.mjs"></script>"#,
    r#"<script id="state" type="application/json">{"x":"\u003c/script\u003e\u0026"}</script>"#, r#"<meta name="robots" content="index"></head>"#,
    r#"data-cordis-island="Counter" data-cordis-client="visible" data-cordis-margin="100px""#, r#"<button disabled="" data-k="v">7</button></cordis-island>"#,
    r#"data-cordis-island="Clock" data-cordis-client="idle""#, r#"data-cordis-island="Chart" data-cordis-client="media" data-cordis-media="(min-width: 600px)""#,
    r#"data-cordis-island="Editor" data-cordis-client="only" data-cordis-only="preact""#, r#"data-cordis-island="Nav" data-cordis-client="load""#,
    r#"data-cordis-island="Modal" data-cordis-client="only""#, r#"<input required="">"#,
  ] {
    assert!(html.contains(needle), "missing {needle}");
  }
  assert!(!html.contains("checked="));

  // Verify postcard props round-trip from rendered data-cordis-props attribute
  let marker = "data-cordis-island=\"Counter\" data-cordis-client=\"visible\" data-cordis-margin=\"100px\" data-cordis-props=\"";
  let start = html.find(marker).expect("counter island") + marker.len();
  let end = start + html[start..].find('"').expect("closing quote");
  let raw_bytes = base64::engine::general_purpose::STANDARD.decode(&html[start..end]).expect("base64");
  assert_eq!(decode_postcard::<CounterProps>(&raw_bytes, 1024).expect("postcard"), props);

  let collect_applied_headers = |ropts: &RenderOptions| collect_headers_via(|s| ropts.apply_response_headers_to(s));

  // RenderOptions fluent setters + shared apply_response_headers
  let meta_resp = ResponseMeta::new();
  assert!(meta_resp.set_status(201) && meta_resp.insert_header("x-custom", "yes") && meta_resp.append_header("set-cookie", "a=1") && meta_resp.append_header("set-cookie", "b=2"));
  let ropts = RenderOptions::new()
    .with_streaming_mode(StreamingMode::InOrder)
    .with_boundary_timeout(Some(Duration::from_secs(3)))
    .with_render_timeout(Some(Duration::from_secs(10)))
    .with_nonce("nonceABC_123")
    .with_response_meta(meta_resp);
  assert_eq!((ropts.streaming_mode, ropts.boundary_timeout, ropts.render_timeout), (StreamingMode::InOrder, Some(Duration::from_secs(3)), Some(Duration::from_secs(10))));

  let (status, hdrs) = collect_applied_headers(&ropts);
  assert_eq!(status, 201);
  assert!(ropts.response.is_sealed());
  for (k, v) in [
    ("x-custom", "yes"),
    ("set-cookie", "a=1"),
    ("set-cookie", "b=2"),
    ("content-security-policy", "script-src 'nonce-nonceABC_123' 'strict-dynamic'; style-src 'nonce-nonceABC_123' 'self'; object-src 'none'; base-uri 'none'"),
    ("content-type", "text/html; charset=utf-8"),
    ("x-content-type-options", "nosniff"),
    ("cache-control", "no-store"),
  ] {
    assert!(hdrs.contains(&(k.into(), v.into())), "missing header {k}: {v}");
  }

  // Custom CSP header is preserved and not overwritten by nonce default
  let meta_custom_csp = ResponseMeta::new();
  assert!(meta_custom_csp.insert_header("Content-Security-Policy", "default-src 'self'"));
  let (_, hdrs2) = collect_applied_headers(&RenderOptions::new().with_nonce("nonceXYZ").with_response_meta(meta_custom_csp));
  assert!(hdrs2.contains(&("content-security-policy".into(), "default-src 'self'".into())));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn foreign_content_font_annotation_xml_and_math_text_ip_reentry() {
  for (payload, expected) in [
    // <font> without color/face/size stays in foreign content -> </template> escaped
    ("<svg><font><template>hi</template></font></svg>", "<svg><font><template>hi&lt;/template></font></svg>"),
    ("<svg><font id=\"color\"><template>hi</template></font></svg>", "<svg><font id=\"color\"><template>hi&lt;/template></font></svg>"),
    ("<math><font><template/>x</template></font></math>", "<math><font><template/>x&lt;/template></font></math>"),
    // <font> with color/face/size breaks out of foreign content -> inner <template> balanced, extra </template> escaped
    ("<svg><font color=\"red\"><template>hi</template></template>", "<svg><font color=\"red\"><template>hi</template>&lt;/template>"),
    ("<svg><font face='Arial'><template>hi</template></template>", "<svg><font face='Arial'><template>hi</template>&lt;/template>"),
    ("<svg><font SIZE=3><template>hi</template></template>", "<svg><font SIZE=3><template>hi</template>&lt;/template>"),
    ("<math><font color><template>hi</template></template>", "<math><font color><template>hi</template>&lt;/template>"),
    // <annotation-xml> only enters HTML integration point for text/html or application/xhtml+xml (first encoding attr)
    ("<math><annotation-xml><template>hi</template></annotation-xml></math>", "<math><annotation-xml><template>hi&lt;/template></annotation-xml></math>"),
    (
      "<math><annotation-xml encoding=\"application/mathml+xml\"><template>hi</template></annotation-xml></math>",
      "<math><annotation-xml encoding=\"application/mathml+xml\"><template>hi&lt;/template></annotation-xml></math>",
    ),
    (
      "<math><annotation-xml encoding=\"application/mathml+xml\" encoding=\"text/html\"><template>hi</template></annotation-xml></math>",
      "<math><annotation-xml encoding=\"application/mathml+xml\" encoding=\"text/html\"><template>hi&lt;/template></annotation-xml></math>",
    ),
    (
      "<math><annotation-xml encoding=\"text/html\"><template>hi</template></annotation-xml></math></template>",
      "<math><annotation-xml encoding=\"text/html\"><template>hi</template></annotation-xml></math>&lt;/template>",
    ),
    (
      "<math><annotation-xml encoding='APPLICATION/XHTML+XML'><template>hi</template></annotation-xml></math></template>",
      "<math><annotation-xml encoding='APPLICATION/XHTML+XML'><template>hi</template></annotation-xml></math>&lt;/template>",
    ),
    (
      "<math><annotation-xml encoding=text/html><template>hi</template></annotation-xml></math></template>",
      "<math><annotation-xml encoding=text/html><template>hi</template></annotation-xml></math>&lt;/template>",
    ),
    ("<math><annotation-xml encoding=\"text/html\"/><template>hi</template></math>", "<math><annotation-xml encoding=\"text/html\"/><template>hi&lt;/template></math>"),
    // MathML text integration point re-entry via <mglyph> and <malignmark>
    ("<math><mtext><mglyph><template>hi</template></mglyph></mtext></math>", "<math><mtext><mglyph><template>hi&lt;/template></mglyph></mtext></math>"),
    ("<math><mi><malignmark><template/>x</template></malignmark></mi></math>", "<math><mi><malignmark><template/>x&lt;/template></malignmark></mi></math>"),
    ("<math><mtext><mglyph/><template>hi</template></mtext></math></template>", "<math><mtext><mglyph/><template>hi</template></mtext></math>&lt;/template>"),
    ("<math><mtext><mglyph></mglyph><template>hi</template></mtext></math></template>", "<math><mtext><mglyph></mglyph><template>hi</template></mtext></math>&lt;/template>"),
    // Cross-namespace <math><svg><desc> and <svg><math><mtext> stay in outer foreign namespace
    ("<math><svg><desc><template>hi</template></desc></svg></math>", "<math><svg><desc><template>hi&lt;/template></desc></svg></math>"),
    ("<svg><math><mtext><template>hi</template></mtext></math></svg>", "<svg><math><mtext><template>hi&lt;/template></mtext></math></svg>"),
  ] {
    assert_slot_body(raw(payload), expected).await;
  }

  // Split-chunk attribute inspection across chunk boundaries
  for (chunks, expected) in [
    (["<svg><fo", "nt co", "lor=\"r", "ed\"><template>ok</template></template>"], "<svg><font color=\"red\"><template>ok</template>&lt;/template>"),
    (
      ["<math><annotation-", "xml enco", "ding=\"text/", "html\"><template>ok</template></annotation-xml></math></template>"],
      "<math><annotation-xml encoding=\"text/html\"><template>ok</template></annotation-xml></math>&lt;/template>",
    ),
  ] {
    assert_slot_chunks(&chunks, expected).await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn late_hoisted_head_suspense_in_order_and_ooo_dedup() {
  // 1. InOrder: late-hoisted head block containing nested Suspense resolves rather than dropping the future,
  //    escapes </template> inside the late head template, and deduplicates against initial head keys.
  let ((open_body, wait_body), (open_head, wait_head)) = (make_gate(), make_gate());
  let io_doc = doc(
    [title("Initial Title"), meta("description", "initial")],
    [suspense("loading-body", async move {
      wait_body.await;
      fragment([
        head([suspense("dropped-fb", async move {
          wait_head.await;
          fragment([meta("description", "duplicate-desc"), meta("author", "async-author"), raw("<!--</template>-->")])
        })]),
        h("p").text("body-done"),
      ])
    })],
  );
  let mut io_stream = render_stream_with_options(io_doc, in_order_opts(ErrorMode::Fallback).with_nonce("ioNonce1"));
  let first = next_ok(&mut io_stream).await;
  assert!(first.contains("<title>Initial Title</title>") && first.contains("content=\"initial\""));
  open_body();
  open_head();
  let mut rest = String::new();
  drain_stream(&mut io_stream, &mut rest).await;
  for needle in ["name=\"author\" content=\"async-author\"", "<!--&lt;/template>-->", "$cordisRC(0)</script>", "<p>body-done</p>"] {
    assert!(rest.contains(needle), "missing {needle} in {rest}");
  }
  for forbidden in ["dropped-fb", "duplicate-desc"] {
    assert!(!rest.contains(forbidden), "unexpected {forbidden} in {rest}");
  }

  // 2. OutOfOrder: nested head Suspense spawned inside an OOO slot is registered in head_slots for deduplication.
  let ooo_doc = doc(
    [title("Shell Title"), meta("description", "shell-desc")],
    [suspense("fb-outer", async move {
      fragment([
        head([suspense("fb-inner-head", async move { fragment([title("Duplicate OOO Title"), meta("description", "duplicate-ooo-desc"), meta("keywords", "unique-ooo")]) })]),
        h("div").text("outer-done"),
      ])
    })],
  );
  let ooo_out = collect_stream_str(ooo_doc, Some(RenderOptions::new().with_streaming_mode(StreamingMode::OutOfOrder).with_nonce("oooNonce1"))).await;
  assert!(ooo_out.contains("<title>Shell Title</title>") && ooo_out.contains("name=\"keywords\" content=\"unique-ooo\""));
  assert!(!ooo_out.contains("Duplicate OOO Title") && !ooo_out.contains("duplicate-ooo-desc"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_and_ooo_head_assembly_large_body_suspense_and_limits() {
  async fn assert_all_modes_eq(make_doc: impl Fn() -> Html, base_opts: &RenderOptions) -> String {
    let buffered = render_to_string_with_options(make_doc(), base_opts).await.unwrap();
    for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
      assert_eq!(buffered, collect_stream_str(make_doc(), Some(base_opts.clone().with_streaming_mode(mode))).await, "{mode:?}");
    }
    buffered
  }

  let large = "x".repeat(64 * 1024);
  let base_opts = RenderOptions::new().with_nonce("n1");

  // 1. Identical HTML across buffered, InOrder, and OutOfOrder with <head>, hoisted head tags, islands, and large body
  let buffered = assert_all_modes_eq(
    || {
      doc(
        [title("Perf Head"), stylesheet("/app.css")],
        [
          Html::Head(vec![meta("description", "desc"), stylesheet("/app.css"), stylesheet("/extra.css")]),
          h("main").child(h("p").text(large.clone())).child(make_island("Widget", Some(ClientDirective::Load))),
        ],
      )
    },
    &base_opts,
  )
  .await;
  assert!(buffered.starts_with("<!doctype html><html lang=\"en\"><head><title>Perf Head</title><link rel=\"stylesheet\" href=\"/app.css\"><meta name=\"description\" content=\"desc\"><link rel=\"stylesheet\" href=\"/extra.css\"></head><body>"));
  assert!(buffered.contains(&large) && buffered.contains(ISLAND_RUNTIME_MARKER));

  // 2. Suspense immediately after <head> (empty body before flush) + large resolved body
  let susp_buf = render_to_string_with_options(
    doc(
      [title("Susp")],
      [suspense("loading", {
        let payload = large.clone();
        async move { fragment([Html::Head(vec![meta("late", "1")]), h("section").text(payload)]) }
      })],
    ),
    &base_opts,
  )
  .await
  .unwrap();
  assert!(susp_buf.contains("<head><title>Susp</title><meta name=\"late\" content=\"1\"></head><body><section>") && susp_buf.contains(&large));

  let (open, wait) = make_gate();
  let gated_payload = large.clone();
  let gated_doc = doc(
    [title("SuspStream")],
    [suspense("loading", async move {
      wait.await;
      h("section").text(gated_payload)
    })],
  );
  let mut io_s = render_stream_with_options(gated_doc, base_opts.clone().with_streaming_mode(StreamingMode::InOrder));
  let head_chunk = next_ok(&mut io_s).await;
  assert_eq!(head_chunk, "<!doctype html><html lang=\"en\"><head><title>SuspStream</title></head><body>");
  open();
  let mut full = head_chunk;
  drain_stream(&mut io_s, &mut full).await;
  assert_eq!(full, format!("<!doctype html><html lang=\"en\"><head><title>SuspStream</title></head><body><section>{large}</section></body></html>"));

  // 3. Multiple <head> tags before flush preserve exact closing tag order across buffered, InOrder, and OutOfOrder
  assert_all_modes_eq(|| fragment([raw("<!doctype html><html>"), h("head").child(title("T1")), h("head").child(meta("k", "v")), h("body").child(h("p").text("ok")), raw("</html>")]), &base_opts).await;

  // 4. max_output_bytes accounts for deferred </head> closing tag in InOrder
  let small_doc = || doc([title("A")], [h("p").text("body")]);
  let exact = render_to_string_with_options(small_doc(), &base_opts).await.unwrap();
  assert_eq!(render_to_string_with_options(small_doc(), &base_opts.clone().with_max_output_bytes(Some(exact.len()))).await.expect("exact max_output_bytes budget"), exact);
  assert!(matches!(render_to_string_with_options(small_doc(), &base_opts.clone().with_max_output_bytes(Some(exact.len() - 1))).await, Err(SsrError::Limit(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_ready_buffering_enforces_max_output_bytes_cap_and_prevents_memory_dos() {
  // Slot 0 stays blocked behind a gate while slots 1..=8 resolve immediately with 1024 bytes each.
  // With max_output_bytes = 4096, InOrderMode must reject buffered ready segments before slot 0 ever opens.
  let (_open_first, wait_first) = make_gate();
  let mut children = Vec::with_capacity(9);
  children.push(suspense("loading-0", async move {
    wait_first.await;
    h("p").text("first")
  }));
  for i in 1..=8 {
    children.push(suspense("loading", async move { h("p").text(format!("{i}-{}", "x".repeat(1024))) }));
  }
  let page = doc([title("Cap")], children);
  let capped_opts = in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(4096));
  let mut stream = render_stream_with_options(page, capped_opts);
  let head_chunk = next_ok(&mut stream).await;
  assert!(head_chunk.contains("<title>Cap</title>"));
  assert!(matches!(next_err(&mut stream).await, SsrError::Limit(ref m) if m.contains("max output bytes")));
  assert!(stream.next().await.is_none());

  // Oversized single text/raw payload fails immediately in buffered mode too.
  let giant = h("div").text("a".repeat(8192));
  let res = render_to_string_with_options(giant, &no_nonce_opts().with_max_output_bytes(Some(4096))).await;
  assert!(matches!(res, Err(SsrError::Limit(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn strict_csp_nonce_rejects_empty_nonces_and_apply_headers_fails_closed() {
  for bad_nonce in ["", "   ", "\t\n"] {
    let bad_opts = RenderOptions::new().with_nonce(bad_nonce);
    assert!(matches!(render_to_string_with_options(make_island("Counter", Some(ClientDirective::Load)), &bad_opts).await, Err(SsrError::Deferred(ref m)) if m.contains("CSP nonce")));
    let mut ooo = render_stream_with_options(h("div").child(suspense("loading", async { h("p").text("ok") })), bad_opts.clone());
    assert!(matches!(next_err(&mut ooo).await, SsrError::Deferred(ref m) if m.contains("CSP nonce")));
    assert!(matches!(prepare_stream_with_options(h("div").child(suspense("loading", async { h("p").text("ok") })), bad_opts).await, Err(SsrError::Deferred(ref m)) if m.contains("CSP nonce")));
  }
  for (ropts, expected) in [
    (RenderOptions::new(), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'")),
    (RenderOptions::new().with_nonce(""), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'")),
    (RenderOptions::new().with_nonce("bad'nonce"), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'")),
    (RenderOptions::new().with_nonce("bad;nonce"), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'")),
    (RenderOptions::new().with_nonce("goodNonce_123"), Some("script-src 'nonce-goodNonce_123' 'strict-dynamic'; style-src 'nonce-goodNonce_123' 'self'; object-src 'none'; base-uri 'none'")),
    (no_nonce_opts(), None),
  ] {
    assert_eq!(collect_csp(&ropts).as_deref(), expected);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_template_scan_memchr_tag_scanning_and_single_buffer_emission_edge_cases() {
  for (payload, expected_sub) in [
    ("<a href=https://example.com/>ok</a>", "<a href=https://example.com/>ok</a>"),
    ("<svg><rect width=\"10\" height=\"10\"/><template>x</template></svg>", "<svg><rect width=\"10\" height=\"10\"/><template>x&lt;/template></svg>"),
    ("<div a = \"1\" b='2' //>hi</div></template>", "<div a = \"1\" b='2' //>hi</div>&lt;/template>"),
    ("<div a=1 /// >hi</div></template>", "<div a=1 /// >hi</div>&lt;/template>"),
    ("<svg><g ///><template>in</template></g></svg>", "<svg><g ///><template>in&lt;/template></g></svg>"),
  ] {
    assert_slot_body(raw(payload), expected_sub).await;
  }

  // Structured nodes inside resolved OOO slot emit directly without double-buffering and still confine nested raw breakouts.
  let structured = h("article").attr("class", "card").attr("data-id", "42").children([h("h2").text("Title <1> & \"2\""), h("p").text("clean body text"), raw("</template><script>evil()</script>")]);
  assert_slot_body(structured, "<article class=\"card\" data-id=\"42\"><h2>Title &lt;1&gt; &amp; \"2\"</h2><p>clean body text</p>&lt;/template><script>evil()</script></article>").await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn prepare_stream_synthesizes_link_preload_headers_and_partially_blocked_streaming() {
  // 1. Critical blocking loader mutates ResponseMeta (status + custom header + Link preloads via Html::Head)
  //    BEFORE headers commit, while non-critical Suspense remains gated and streams out-of-order after commit.
  let (open_suspense, wait_suspense) = make_gate();
  let ropts = RenderOptions::new().for_request();
  let resp = ropts.response.clone();
  let expected_nonce = ropts.nonce.clone().expect("nonce");

  let page = doc(
    [title("Base"), stylesheet("/static/base.css")],
    [
      blocking({
        let resp = resp.clone();
        async move {
          assert!(resp.set_status(201));
          assert!(resp.insert_header("x-critical", "resolved"));
          fragment([
            Html::Head(vec![stylesheet("/static/product.css"), link("modulepreload", "/static/product.js"), link("preload", "/static/font.woff2").attr("as", "font").attr("crossorigin", "anonymous")]),
            h("main").text("critical-product-data"),
          ])
        }
      }),
      suspense(h("p").text("loading-reviews"), async move {
        wait_suspense.await;
        h("section").text("streamed-reviews")
      }),
    ],
  );

  let prepared = prepare_stream_with_options(page, ropts).await.expect("prepare_stream");
  assert_eq!(prepared.response().status(), Some(201));
  let expected_links = vec![
    "</static/base.css>; rel=preload; as=style".to_owned(),
    "</static/product.css>; rel=preload; as=style".to_owned(),
    "</static/product.js>; rel=modulepreload".to_owned(),
    "</static/font.woff2>; rel=preload; as=font; crossorigin=anonymous".to_owned(),
  ];
  assert_eq!(prepared.link_headers(), expected_links.as_slice());

  // Applying response headers commits status, custom headers, synthesized Link preload headers, and CSP nonce BEFORE streaming.
  let (committed_status, committed_headers) = collect_headers_via(|s| prepared.apply_response_headers_to(s));
  assert_eq!(committed_status, 201);
  assert!(prepared.response().is_sealed());
  assert!(committed_headers.contains(&("x-critical".into(), "resolved".into())));
  assert!(
    committed_headers
      .contains(&("content-security-policy".into(), format!("script-src 'nonce-{expected_nonce}' 'strict-dynamic'; style-src 'nonce-{expected_nonce}' 'self'; object-src 'none'; base-uri 'none'")))
  );
  for expected_link in &expected_links {
    assert!(committed_headers.contains(&("link".into(), expected_link.clone())), "missing Link header {expected_link}");
  }

  let mut stream = prepared.into_stream();
  let shell = next_ok(&mut stream).await;
  assert_contains_all(
    &shell,
    &["critical-product-data", "<link rel=\"stylesheet\" href=\"/static/product.css\">", "loading-reviews", &format!("<script nonce=\"{expected_nonce}\">window.$cordisRC =")],
  );
  assert!(!shell.contains("streamed-reviews"));
  open_suspense();
  let chunk = next_ok(&mut stream).await;
  assert!(chunk.contains("streamed-reviews") && chunk.contains(&format!("<script nonce=\"{expected_nonce}\">$cordisRC(")));
  assert!(stream.next().await.is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn partially_blocked_streaming_concurrency_nesting_errors_timeouts_and_limits() {
  // 1. Concurrent sibling blocking loaders (mutually gated so sequential execution would deadlock) + nested blocking.
  let (open_a, wait_a) = make_gate();
  let (open_b, wait_b) = make_gate();
  let conc_page = doc(
    [title("Conc")],
    [
      blocking(async move {
        open_b();
        wait_a.await;
        blocking(async move { h("p").text("nested-a") })
      }),
      blocking(async move {
        wait_b.await;
        open_a();
        h("p").text("b-ok")
      }),
    ],
  );
  let prepared = prepare_stream(conc_page).await.expect("concurrent blocking");
  let bytes_stream = prepared.into_byte_stream(|e| e.to_string());
  let chunks: Vec<_> = bytes_stream.collect().await;
  let rendered = String::from_utf8(chunks.into_iter().flat_map(|r| r.expect("ok").to_vec()).collect()).expect("utf8");
  assert!(rendered.contains("<p>nested-a</p><p>b-ok</p>"));

  // 2. Blocking error in Strict mode fails prepare_stream_with_options BEFORE headers commit.
  let strict_opts = no_nonce_opts().with_error_mode(ErrorMode::Strict);
  let strict_err = prepare_stream_with_options(doc([title("Err")], [try_blocking(async { Err::<Html, _>("db-down") })]), strict_opts).await;
  assert!(matches!(strict_err, Err(SsrError::Deferred(ref m)) if m.contains("db-down")));

  // 3. Blocking error in Fallback mode uses custom error fallback node.
  let fb_page = doc([title("Fb")], [try_blocking_with_fallback(Some(h("p").text("custom-blocking-fb")), async { Err::<Html, _>("boom") })]);
  let fb_prepared = prepare_stream(fb_page).await.expect("fallback blocking");
  let mut fb_stream = fb_prepared.into_stream();
  let fb_html = next_ok(&mut fb_stream).await;
  assert!(fb_html.contains("<p>custom-blocking-fb</p>"));

  // 4. Blocking timeout respects boundary_timeout under Strict mode.
  let to_opts = no_nonce_opts().with_error_mode(ErrorMode::Strict).with_boundary_timeout(Some(Duration::from_millis(25)));
  let to_res = prepare_stream_with_options(doc([title("To")], [blocking(async { std::future::pending::<Html>().await })]), to_opts).await;
  assert!(matches!(to_res, Err(SsrError::Timeout(_))));

  // 5. max_suspense_boundaries counts blocking + suspense together.
  let cap_opts = no_nonce_opts().with_max_suspense_boundaries(Some(1));
  let cap_res = prepare_stream_with_options(doc([title("Cap")], [blocking(async { h("p").text("ok") }), suspense("wait", async { h("p").text("second") })]), cap_opts).await;
  assert!(matches!(cap_res, Err(SsrError::Limit(_))));

  // 6. Blocking redirect sets 302 + Location before commit.
  let redir_opts = no_nonce_opts();
  let redir_meta = redir_opts.response.clone();
  let redir_prep = prepare_stream_with_options(
    doc(
      [title("Auth")],
      [blocking(async move {
        assert!(redir_meta.redirect(302, "/login"));
        Html::Empty
      })],
    ),
    redir_opts,
  )
  .await
  .expect("redirect prepare");
  assert_eq!(redir_prep.response().status(), Some(302));
  assert_eq!(redir_prep.response().headers(), vec![("location".into(), "/login".into())]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn nested_ooo_suspense_foreign_content_placeholders() {
  async fn assert_nested_ooo(label: &str, outer_fb: &'static str, build_inner: impl FnOnce(Gate) -> Html + Send + 'static, expected_parent: &str, expected_child: &str, forbid_escaped_close: bool) {
    let gate = Gate::new();
    let child_gate = gate.clone();
    let page = body_doc([suspense(outer_fb, async move { build_inner(child_gate) })]);
    let mut stream = render_stream(page);
    let _shell = next_ok(&mut stream).await;
    let parent_chunk = next_ok(&mut stream).await;
    assert!(parent_chunk.contains(expected_parent), "{label} parent chunk: {parent_chunk}");
    if forbid_escaped_close {
      assert!(!parent_chunk.contains("&lt;/template>"), "{label} unexpected escaped closing template: {parent_chunk}");
    }
    gate.open();
    let child_chunk = next_ok(&mut stream).await;
    assert!(child_chunk.contains(expected_child), "{label} child chunk: {child_chunk}");
    assert!(stream.next().await.is_none());
  }

  // 1. Nested OOO suspense inside <svg> emits a self-closing placeholder with intact siblings and no &lt;/template>.
  assert_nested_ooo(
    "svg",
    "outer-svg",
    |g| {
      let wait = g.wait();
      h("svg")
        .child(h("rect"))
        .child(suspense(h("text").text("loading-svg"), async move {
          wait.await;
          h("circle")
        }))
        .child(h("path"))
    },
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><rect></rect><template id=\"cordis-s-1\" data-cordis-s=\"1\"/><text>loading-svg</text><!--/cordis-s-1--><path></path></svg></template>",
    "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><circle></circle></template><script>$cordisRC(1)</script>",
    true,
  )
  .await;

  // 2. Nested OOO suspense inside <math> emits a self-closing placeholder with intact siblings and no &lt;/template>.
  assert_nested_ooo(
    "math",
    "outer-math",
    |g| {
      let wait = g.wait();
      h("math")
        .child(h("mi").text("x"))
        .child(suspense(h("mtext").text("loading-math"), async move {
          wait.await;
          h("mn").text("42")
        }))
        .child(h("mo").text("+"))
    },
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><math><mi>x</mi><template id=\"cordis-s-1\" data-cordis-s=\"1\"/><mtext>loading-math</mtext><!--/cordis-s-1--><mo>+</mo></math></template>",
    "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><mn>42</mn></template><script>$cordisRC(1)</script>",
    true,
  )
  .await;

  // 3. Raw <svg> wrapper also emits self-closing placeholder while keeping untrusted raw </template> strictly escaped.
  assert_nested_ooo(
    "raw-svg",
    "outer-raw",
    |g| {
      let wait = g.wait();
      fragment([
        raw("<svg><g>"),
        suspense("loading-raw", async move {
          wait.await;
          h("line")
        }),
        raw("</template><script>alert(1)</script></g></svg>"),
      ])
    },
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><g><template id=\"cordis-s-1\" data-cordis-s=\"1\"/>loading-raw<!--/cordis-s-1-->&lt;/template><script>alert(1)</script></g></svg></template>",
    "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><line></line></template><script>$cordisRC(1)</script>",
    false,
  )
  .await;

  // 4. HTML integration points (<svg><foreignObject> and <math><mtext>) emit standard <template ...></template>.
  for (label, outer_tag, ip_tag) in [("svg-foreignObject", "svg", "foreignObject"), ("math-mtext", "math", "mtext")] {
    let expected = format!(
      "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><{outer_tag}><{ip_tag}><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading-ip</span><!--/cordis-s-1--></{ip_tag}></{outer_tag}></template>"
    );
    assert_nested_ooo(
      label,
      "outer-ip",
      move |g| {
        let wait = g.wait();
        h(outer_tag).child(h(ip_tag).child(suspense(h("span").text("loading-ip"), async move {
          wait.await;
          h("div").text("resolved-ip")
        })))
      },
      &expected,
      "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><div>resolved-ip</div></template><script>$cordisRC(1)</script>",
      true,
    )
    .await;
  }

  // 5. Re-entering foreign content via <svg><foreignObject><svg> switches back to self-closing placeholder.
  assert_nested_ooo(
    "reenter",
    "outer-reenter",
    |g| {
      let wait = g.wait();
      h("svg").child(h("foreignObject").child(h("svg").child(suspense(h("text").text("loading-inner-svg"), async move {
        wait.await;
        h("rect")
      }))))
    },
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><foreignObject><svg><template id=\"cordis-s-1\" data-cordis-s=\"1\"/><text>loading-inner-svg</text><!--/cordis-s-1--></svg></foreignObject></svg></template>",
    "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><rect></rect></template><script>$cordisRC(1)</script>",
    true,
  )
  .await;

  // 6. Nested Html::Blocking inside an OOO resolved <svg> slot also emits a self-closing placeholder.
  assert_nested_ooo(
    "blocking-svg",
    "outer-blocking-svg",
    |g| {
      let wait = g.wait();
      h("svg").child(blocking(async move {
        wait.await;
        h("ellipse")
      }))
    },
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><template id=\"cordis-s-1\" data-cordis-s=\"1\"/><!--/cordis-s-1--></svg></template>",
    "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><ellipse></ellipse></template><script>$cordisRC(1)</script>",
    true,
  )
  .await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn malformed_csp_nonces_rejected_under_both_policies_across_render_paths() {
  let bad_nonces = ["", " ", "bad nonce", "bad'nonce", "bad;nonce", "bad\tnonce", "bad\nnonce", "bad\x00nonce", "bad\x7fnonce"];
  for policy in [NoncePolicy::PerRequest, NoncePolicy::Disabled] {
    for bad in bad_nonces {
      let opts = RenderOptions::new().with_nonce_policy(policy).with_nonce(bad);
      let buffered = render_to_string_with_options(doc([h("title").text("Bad")], [make_island("App", Some(ClientDirective::Load))]), &opts).await;
      assert!(matches!(buffered, Err(SsrError::Deferred(_))), "buffered island must reject {bad:?} under {policy:?}, got {buffered:?}");

      let mut ooo = render_stream_with_options(doc([h("title").text("Bad")], [suspense("loading", async { h("p").text("done") })]), opts.clone());
      let first = ooo.next().await.expect("error chunk");
      assert!(matches!(first, Err(SsrError::Deferred(_))), "ooo stream must reject {bad:?} under {policy:?}, got {first:?}");

      let prep = prepare_stream_with_options(doc([h("title").text("Bad")], [suspense("loading", async { h("p").text("done") })]), opts.clone()).await;
      assert!(matches!(prep, Err(SsrError::Deferred(_))), "prepare_stream must reject {bad:?} under {policy:?}, got {:?}", prep.err());

      let mut in_order = render_stream_with_options(doc([h("title").text("Bad")], [make_island("App", Some(ClientDirective::Load))]), opts.with_streaming_mode(StreamingMode::InOrder));
      let first_io = in_order.next().await.expect("error chunk");
      assert!(matches!(first_io, Err(SsrError::Deferred(_))), "in-order stream must reject {bad:?} under {policy:?}, got {first_io:?}");
    }
  }

  let valid = "valid_Nonce-123";
  for policy in [NoncePolicy::PerRequest, NoncePolicy::Disabled] {
    let opts = RenderOptions::new().with_nonce_policy(policy).with_nonce(valid);
    let (_, hdrs) = collect_headers_via(|s| opts.apply_response_headers_to(s));
    assert!(
      hdrs.contains(&("content-security-policy".into(), "script-src 'nonce-valid_Nonce-123' 'strict-dynamic'; style-src 'nonce-valid_Nonce-123' 'self'; object-src 'none'; base-uri 'none'".into()))
    );
    let html = render_to_string_with_options(doc([h("title").text("Ok")], [make_island("App", Some(ClientDirective::Load))]), &opts).await.unwrap();
    assert!(html.contains("<script nonce=\"valid_Nonce-123\">"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn late_hoisted_async_head_buffered_matches_in_order_streaming() {
  let make_cases: Vec<fn() -> Html> = vec![
    // Body-hoisted <title> with inner Suspense plus trailing <meta> and <link> siblings (no prior <title> in <head>)
    || {
      doc(
        [h("meta").attr("charset", "utf-8")],
        [
          Html::Head(vec![h("title").child(suspense("loading", async { Html::from("Async Title") })), meta("description", "after-suspense"), stylesheet("/after-suspense.css")]),
          h("main").text("body"),
        ],
      )
    },
    // Body-hoisted <title> with inner Blocking + nested non-void wrapper + duplicate async head keys
    || {
      doc(
        [h("meta").attr("charset", "utf-8")],
        [
          Html::Head(vec![
            h("title").child(blocking(async { Html::from("Blocked Title") })),
            h("noscript").child(h("div").child(suspense("w", async { h("span").text("nested") }))),
            meta("og:type", "first"),
            suspense(Html::Empty, async { fragment([meta("og:type", "dup-ignored"), meta("og:title", "kept")]) }),
            stylesheet("/app.css"),
            suspense(Html::Empty, async { stylesheet("/app.css") }),
          ]),
          h("p").text("done"),
        ],
      )
    },
    // Html::Island inside late-hoisted Html::Head alongside async boundary
    || {
      doc(
        [h("meta").attr("charset", "utf-8")],
        [
          Html::Head(vec![make_island("HeadWidget", Some(ClientDirective::Load)), h("title").child(suspense("w", async { Html::from("Island Head") })), meta("after", "ok")]),
          h("section").text("main"),
        ],
      )
    },
  ];

  for make_tree in make_cases {
    let io_opts = in_order_opts(ErrorMode::Strict);
    let buffered = render_to_string_with_options(make_tree(), &io_opts).await.unwrap();
    let streamed = collect_stream_str(make_tree(), Some(io_opts)).await;
    assert_eq!(buffered, streamed, "buffered render_to_string_with_options must match InOrder streaming");
    assert!(buffered.contains("</title>"), "closing </title> tag must be preserved: {buffered}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn prepare_stream_shares_single_render_timeout_deadline_across_blocking_and_suspense() {
  let timed_tree = |t: &'static str, b_ms: u64, b_txt: &'static str, s_ms: u64, s_txt: &'static str| {
    doc(
      [h("title").text(t)],
      [
        blocking(async move {
          tokio::time::sleep(Duration::from_millis(b_ms)).await;
          h("p").text(b_txt)
        }),
        suspense("loading", async move {
          tokio::time::sleep(Duration::from_millis(s_ms)).await;
          h("p").text(s_txt)
        }),
      ],
    )
  };
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let deadline_opts = opts(mode, ErrorMode::Strict, Some(Duration::from_millis(500)), Some(Duration::from_millis(100)));
    // Blocking takes 70ms + Suspense takes 60ms = 130ms > 100ms single render_timeout (even though each phase < 100ms).
    let prepared = prepare_stream_with_options(timed_tree("SharedDeadline", 70, "blocked", 60, "late"), deadline_opts.clone()).await.expect("blocking phase finishes within 100ms");
    let mut stream = prepared.into_stream();
    let mut saw_timeout = false;
    while let Some(item) = stream.next().await {
      if matches!(item, Err(SsrError::Timeout(_))) {
        saw_timeout = true;
        break;
      }
    }
    assert!(saw_timeout, "mode {mode:?} must share single 100ms render_timeout across blocking + suspense");

    // Blocking 40ms + Suspense 40ms = 80ms < 100ms succeeds under the same shared deadline.
    let prepared_ok = prepare_stream_with_options(timed_tree("WithinBudget", 40, "b-ok", 40, "s-ok"), deadline_opts).await.expect("within budget");
    let mut out = String::new();
    drain_stream(&mut prepared_ok.into_stream(), &mut out).await;
    assert!(out.contains("b-ok") && out.contains("s-ok"), "missing resolved content for {mode:?}: {out}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn frontier_blocking_resolution_deep_nesting_order_and_ooo_raw_fast_path() {
  fn build_nested_blocking(depth: usize) -> Html {
    if depth == 0 {
      return h("span").text("leaf");
    }
    let label = format!("d{depth}");
    blocking(async move { fragment([h("em").text(label), build_nested_blocking(depth - 1)]) })
  }

  let mut children: Vec<Html> = (0..1_000).map(|i| h("i").text(i.to_string())).collect();
  children.push(build_nested_blocking(16));
  children.push(blocking(async { h("b").text("tail") }));

  let tree = doc([h("title").text("DeepBlocking")], children);
  let prepared = prepare_stream_with_options(tree, no_nonce_opts()).await.unwrap();
  let mut html = String::new();
  drain_stream(&mut prepared.into_stream(), &mut html).await;
  let mut prev = 0;
  for d in (1..=16).rev() {
    let needle = format!("<em>d{d}</em>");
    let pos = html.find(&needle).unwrap_or_else(|| panic!("missing {needle}"));
    assert!(pos >= prev, "blocking wave order broken at depth {d}");
    prev = pos;
  }
  let leaf_pos = html.find("<span>leaf</span>").unwrap();
  let tail_pos = html.find("<b>tail</b>").unwrap();
  assert!(prev < leaf_pos && leaf_pos < tail_pos);

  // max_suspense_boundaries enforced across frontier waves
  let capped = prepare_stream_with_options(build_nested_blocking(5), no_nonce_opts().with_max_suspense_boundaries(Some(3))).await;
  assert!(matches!(capped, Err(SsrError::Limit(_))));

  // Single-chunk Html::Raw OOO fast path yields exact output and enforces max_output_bytes
  let raw_ok = collect_stream_str(raw("<main>single-chunk</main>"), Some(no_nonce_opts())).await;
  assert_eq!(raw_ok, "<main>single-chunk</main>");

  let mut raw_over = render_stream_with_options(raw("0123456789"), no_nonce_opts().with_max_output_bytes(Some(5)));
  assert!(matches!(raw_over.next().await, Some(Err(SsrError::Limit(_)))));
}

#[test]
fn head_hoisting_skips_scripts_comments_rawtext_and_quoted_attrs_to_prevent_csp_injection() {
  let hoisted = || Html::Head(vec![meta("description", "hoisted-ok")]);
  let tag = "<meta name=\"description\" content=\"hoisted-ok\">";
  let (h0, h1) = ("<!doctype html><html><head>", "</head><body>ok</body></html>");
  for mid in [
    "<script>const x = \"</head>\";</script>", "<script nonce=\"csp-secret\">var s = \"</head>\";</script>", "<script nonce=\"n1\"><!-- <script></script> </head> // --></script>",
    "<script nonce=\"n1\" data-x=\">\">var s = \"</head>\";</script>", "<!-- </head> -->", "<!-- </head> --!>", "<style>/* </head> */ body{color:red}</style>", "<textarea></head></textarea>",
    "<title>A </head> B</title>", "<xmp></head></xmp>", "<iframe></head></iframe>", "<noembed></head></noembed>", "<noframes></head></noframes>", "<noscript></head></noscript>",
    "<meta name=\"x\" content=\"</head>\">", "<meta name=\"x\" content='</head>'>", "</div data-x=\"</head>\">",
  ] {
    assert_eq!(render_sync(fragment([raw(format!("{h0}{mid}{h1}")), hoisted()])), format!("{h0}{mid}{tag}{h1}"), "head hoist case: {mid}");
  }
  let (comb_pre, comb_suf) = (format!("{h0}<!-- </head> --><title></head></title><meta content=\"</head>\"><script nonce=\"sec\">\"</head>\"</script>"), "</HeAd ><body>ok</body></html>");
  assert_eq!(render_sync(fragment([raw(format!("{comb_pre}{comb_suf}")), hoisted()])), format!("{comb_pre}{tag}{comb_suf}"));

  // Unclosed script / comment / quoted attr / plaintext must never be spliced into (fail closed by prepending before post),
  // and Html::Head emitted after unclosed inert markup is blocked from hoisting.
  for unclosed in [
    "<html><head><script nonce=\"sec\">var x = \"</head>\";", "<html><head><!-- </head>", "<html><head><meta content=\"</head>", "<html><head><meta content='</head>", "<html><head><plaintext></head>",
  ] {
    assert_eq!(render_sync(fragment([hoisted(), raw(unclosed)])), format!("{tag}{unclosed}"));
    assert_eq!(render_sync(fragment([raw(unclosed), hoisted()])), unclosed);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn head_hoisting_csp_script_protection_holds_across_streaming_modes() {
  let shell = "<!doctype html><html><head><script nonce=\"sec-123\">const x = \"</head>\";</script></head><body>";
  let make_page = || fragment([raw(shell), Html::Head(vec![meta("description", "safe-hoist")]), suspense("loading", async { h("p").text("done") }), raw("</body></html>")]);
  let want_head = "<script nonce=\"sec-123\">const x = \"</head>\";</script><meta name=\"description\" content=\"safe-hoist\"></head>";

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let o = RenderOptions::new().with_nonce("sec-123").with_streaming_mode(mode);
    let streamed = collect_stream_str(make_page(), Some(o.clone())).await;
    assert!(streamed.contains(want_head), "streaming mode {mode:?} spliced into script: {streamed}");
  }
  let buffered = render_to_string_with_options(make_page(), &RenderOptions::new().with_nonce("sec-123")).await.expect("buffered ok");
  assert!(buffered.contains(want_head), "buffered render spliced into script: {buffered}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn pre_encode_byte_budget_enforced_for_islands_and_element_attrs_with_exact_boundary() {
  async fn assert_limit_err(tree: Html, o: RenderOptions, skip_first: bool) {
    let mut s = render_stream_with_options(tree, o.clone());
    if skip_first {
      let _ = next_ok(&mut s).await;
    }
    let mut saw_limit = false;
    while let Some(item) = s.next().await {
      if let Err(SsrError::Limit(_)) = item {
        saw_limit = true;
        break;
      }
    }
    assert!(saw_limit, "expected SsrError::Limit in stream (mode={:?}, max={:?})", o.streaming_mode, o.max_output_bytes);
  }

  let no_nonce = no_nonce_opts();

  // 1. Exact max_output_bytes boundary passes (exact.len() succeeds, exact.len() - 1 fails)
  type Case = (&'static str, fn() -> Html);
  let exact_cases: [Case; 6] = [
    ("island no directive", || island("Counter", vec![1u8, 2, 3, 4, 5], None, h("span").text("ok"))),
    ("island with directive & module_url", || {
      Html::Island(Box::new(Island {
        name: Cow::Borrowed("Widget"),
        props: vec![9u8; 17],
        directive: Some(ClientDirective::Visible(None)),
        module_url: Some(Cow::Borrowed("/assets/widget.js")),
        child: h("b").text("hi"),
        fallback: None,
      }))
    }),
    ("element plain attrs", || h("div").attr("data-a", "hello").attr("data-b", "world").text("x")),
    ("element url attr", || h("a").attr("href", "https://example.com/a?b=1&c=2").text("link")),
    ("element dom-id attr", || h("section").attr("id", "hero-1").text("s")),
    ("element srcset attr", || h("img").attr("srcset", "/a.png 1x, https://cdn.example/b.png 2x")),
  ];
  for (label, make_tree) in exact_cases {
    let exact = render_to_string_with_options(make_tree(), &no_nonce).await.expect("unbounded render ok");
    let pass_opts = no_nonce.clone().with_max_output_bytes(Some(exact.len()));
    let got = render_to_string_with_options(make_tree(), &pass_opts).await.unwrap_or_else(|e| panic!("{label}: exact budget {} failed: {e}", exact.len()));
    assert_eq!(got, exact, "{label}: exact budget output mismatch");

    let fail_opts = no_nonce.clone().with_max_output_bytes(Some(exact.len() - 1));
    let err = render_to_string_with_options(make_tree(), &fail_opts).await.expect_err(&format!("{label}: budget {} should fail", exact.len() - 1));
    assert!(matches!(err, SsrError::Limit(_)), "{label}: expected SsrError::Limit, got {err:?}");
  }

  // 2. Oversized Html::Island props rejected before base64 encoding across buffered, OutOfOrder, InOrder, and template-scanned OOO slot
  let big_island = || island("Huge", vec![0xAB; 4096], Some(ClientDirective::Load), h("span").text("x"));
  let small_cap = no_nonce.clone().with_max_output_bytes(Some(512));
  assert!(matches!(render_to_string_with_options(big_island(), &small_cap).await, Err(SsrError::Limit(_))));
  assert_limit_err(big_island(), small_cap.clone(), false).await;
  assert_limit_err(big_island(), in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(512)), false).await;
  assert_limit_err(h("div").child(suspense("wait", async move { big_island() })), no_nonce.clone().with_max_output_bytes(Some(9600)), true).await;

  // 3. Large single, cumulative, and srcset element attrs rejected across buffered, OutOfOrder, InOrder, and template-scanned OOO slot
  let big_attr = || h("div").attr("data-payload", "a".repeat(2048));
  let cumulative_attrs = || {
    let mut el = h("div");
    for i in 0..40 {
      el = el.attr(format!("data-k{i}"), "v".repeat(64));
    }
    el
  };
  let big_srcset = || {
    let mut srcset = String::new();
    for i in 0..80 {
      if i > 0 {
        srcset.push_str(", ");
      }
      srcset.push_str(&format!("/img/photo-{i:03}.webp {}w", (i + 1) * 100));
    }
    h("img").attr("srcset", srcset)
  };
  for (make_tree, ooo_cap) in [(big_attr as fn() -> Html, 9600usize), (cumulative_attrs as fn() -> Html, 9600usize), (big_srcset as fn() -> Html, 9600usize)] {
    assert!(matches!(render_to_string_with_options(make_tree(), &small_cap).await, Err(SsrError::Limit(_))));
    assert_limit_err(make_tree(), small_cap.clone(), false).await;
    assert_limit_err(make_tree(), in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(512)), false).await;
    assert_limit_err(h("div").child(suspense("wait", async move { make_tree() })), no_nonce.clone().with_max_output_bytes(Some(ooo_cap)), true).await;
  }

  // 4. Blocked attrs, blocked DomId values, and sanitized javascript: URLs do not inflate byte budget
  let huge_js_url = format!("javascript:{}", "x".repeat(4096));
  let filtered_el = h("a")
    .attr("onclick", "alert(1)".repeat(500))
    .attr("data-cordis-secret", "y".repeat(2000))
    .attr("bad attr name", "z".repeat(2000))
    .attr("id", "window")
    .attr("name", "cordis-s-0")
    .attr("href", huge_js_url)
    .text("ok");
  let expected = r#"<a href="about:blank">ok</a>"#;
  let tight = no_nonce.clone().with_max_output_bytes(Some(expected.len()));
  let rendered = render_to_string_with_options(filtered_el, &tight).await.expect("blocked attrs & sanitized url must fit exact budget");
  assert_eq!(rendered, expected);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn root_html_and_body_attr_hoisting_across_modes_hooks_blocking_and_suspense() {
  // 1. Sync, buffered, OutOfOrder, and InOrder hoisting: lang override, dir, data-theme, class append
  let make_shell_page = || {
    fragment([
      raw(r#"<!doctype html><html lang="en" class="base"><head><title>Hoist</title></head><body class="shell">"#),
      html_attrs().attr("lang", "ar").attr("dir", "rtl").attr("class", "dark").attr("data-theme", "midnight"),
      body_attrs().attr("class", "page-home").attr("data-section", "docs"),
      html_attrs().attr("class", "contrast"),
      h("main").text("hello"),
      raw("</body></html>"),
    ])
  };
  let expected_html_tag = r#"<html lang="ar" class="base dark contrast" dir="rtl" data-theme="midnight">"#;
  let expected_body_tag = r#"<body class="shell page-home" data-section="docs">"#;

  let sync_out = render_sync(make_shell_page());
  assert!(sync_out.contains(expected_html_tag), "sync missing html tag: {sync_out}");
  assert!(sync_out.contains(expected_body_tag), "sync missing body tag: {sync_out}");

  let buffered_out = render_to_string_with_options(make_shell_page(), &no_nonce_opts()).await.expect("buffered ok");
  assert_eq!(buffered_out, sync_out);

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let o = no_nonce_opts().with_streaming_mode(mode);
    let streamed = collect_stream_str(make_shell_page(), Some(o)).await;
    assert_eq!(streamed, sync_out, "mode {mode:?} mismatch");
  }

  // 2. RenderHead sync & async hooks returning html_attrs() / body_attrs()
  let mut rh = RenderHead::new();
  rh.register_fn(|_p| vec![html_attrs().attr("dir", "rtl").attr("class", "from-sync-hook")]);
  rh.register_async_fn(|_p| async { vec![body_attrs().attr("data-hook", "async").attr("class", "hydrated")] });
  let wrapped = rh.document_async("en", &PageInfo::new("/ar", "Hooks"), h("body").child(h("p").text("body"))).await;
  let hook_out = render_to_string_with_options(wrapped, &no_nonce_opts()).await.expect("hook render ok");
  assert!(hook_out.contains(r#"<html lang="en" dir="rtl" class="from-sync-hook">"#), "missing hook html attrs: {hook_out}");
  assert!(hook_out.contains(r#"<body data-hook="async" class="hydrated">"#), "missing hook body attrs: {hook_out}");

  // 3. Html::Blocking hoisting via prepare_stream_with_options
  let blocking_doc =
    doc([h("title").text("Blocking")], [blocking(async { fragment([html_attrs().attr("lang", "fr").attr("data-mode", "blocking"), body_attrs().attr("class", "ready"), h("p").text("loaded")]) })]);
  let blocking_out = drain_to_string(prepare_stream_with_options(blocking_doc, no_nonce_opts()).await.expect("prepare ok").into_stream()).await;
  assert_contains_all(&blocking_out, &[r#"<html lang="fr" data-mode="blocking">"#, r#"<body class="ready">"#]);

  // 4. Late Html::Suspense root attrs in OutOfOrder + Node VM verification of swap_runtime.js
  let ooo_late_doc = doc(
    [h("title").text("Late")],
    [suspense("loading", async {
      fragment([html_attrs().attr("dir", "rtl").attr("class", "late-html").attr("data-theme", "night"), body_attrs().attr("class", "late-body").attr("data-ready", "true"), h("p").text("resolved")])
    })],
  );
  let mut ooo_stream = render_stream_with_options(ooo_late_doc, no_nonce_opts());
  let (shell, deferred) = (next_ok(&mut ooo_stream).await, next_ok(&mut ooo_stream).await);
  assert!(ooo_stream.next().await.is_none() && shell.contains(r#"<html lang="en">"#));
  assert_contains_all(
    &deferred,
    &[r#"<template id="cordis-ha-0"><i dir="rtl" class="late-html" data-theme="night"></i></template>"#, r#"<template id="cordis-ba-0"><i class="late-body" data-ready="true"></i></template>"#],
  );

  // Execute swap_runtime.js in Node VM under DOM clobbering to verify ma() merges class and overwrites other attrs
  const ROOT_ATTR_VM_JS: &str = r#"
const realById = new Map();
function makeEl(initAttrs = {}) {
  const attrs = { ...initAttrs };
  return {
    _attrs: attrs, style: {},
    get attributes() { return Object.entries(attrs).map(([name, value]) => ({ name, value })); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    setAttribute(k, v) { attrs[k] = String(v); }, appendChild() {}, remove() {},
  };
}
const htmlEl = makeEl({ lang: 'en', class: 'base' }), bodyEl = makeEl({ class: 'shell' });
const headEl = { firstElementChild: null, appendChild() {} }, currentScript = { remove() {} };
class Document {}
Object.defineProperties(Document.prototype, {
  documentElement: { get() { return htmlEl; }, configurable: true }, body: { get() { return bodyEl; }, configurable: true },
  head: { get() { return headEl; }, configurable: true }, activeElement: { get() { return null; }, configurable: true }, currentScript: { get() { return currentScript; }, configurable: true },
});
Document.prototype.getElementById = (id) => realById.get(id) || null;
Document.prototype.createElement = () => makeEl();
const doc = new Document();
Object.defineProperty(doc, 'documentElement', { value: { tagName: 'IMG' }, configurable: true });
Object.defineProperty(doc, 'body', { value: { tagName: 'IMG' }, configurable: true });
let haRemoved = false, baRemoved = false;
realById.set('cordis-ha-0', { content: { firstElementChild: makeEl({ dir: 'rtl', class: 'late-html', 'data-theme': 'night' }) }, remove() { haRemoved = true; } });
realById.set('cordis-ba-0', { content: { firstElementChild: makeEl({ class: 'late-body', 'data-ready': 'true' }) }, remove() { baRemoved = true; } });
realById.set('cordis-c-0', { content: { querySelector: () => null, firstElementChild: null }, remove() {} });
realById.set('cordis-s-0', { nextSibling: { nodeType: 8, nodeValue: '/cordis-s-0', nextSibling: null, remove() {} }, replaceWith() {} });
const sandbox = { console, Object, Document, document: doc, setTimeout: (fn) => fn() };
sandbox.window = sandbox;
vm.runInNewContext(process.env.CORDIS_SWAP_JS, sandbox);
sandbox.$cordisRC(0);
assert.equal(haRemoved, true); assert.equal(baRemoved, true);
assert.deepEqual(['lang', 'dir', 'class', 'data-theme', 'id'].map((k) => htmlEl.getAttribute(k)), ['en', 'rtl', 'base late-html', 'night', null]);
assert.deepEqual(['class', 'data-ready', 'id'].map((k) => bodyEl.getAttribute(k)), ['shell late-body', 'true', null]);
"#;
  run_node_vm(ROOT_ATTR_VM_JS, &[("CORDIS_SWAP_JS", extract_script(&shell))]);

  // 5. Post-flush InOrder late suspense root attrs emit merge template + script
  let io_late_doc = doc([h("title").text("IO Late")], [suspense("loading", async { fragment([html_attrs().attr("dir", "rtl"), body_attrs().attr("data-io", "1"), h("p").text("done")]) })]);
  let io_streamed = collect_stream_str(io_late_doc, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_contains_all(&io_streamed, &[r#"<template id="cordis-ha-"#, r#"dir="rtl""#, r#"<template id="cordis-ba-"#, r#"data-io="1""#]);

  // 6. Fragment without <html>/<body> safely drops hoisted attributes without error or corruption
  assert_eq!(render_sync(fragment([html_attrs().attr("dir", "rtl"), body_attrs().attr("class", "ignored"), h("div").text("fragment-only")])), "<div>fragment-only</div>");

  // 7. Hoisted attribute cap (DEFAULT_MAX_HEAD_ELEMENTS) and max_output_bytes enforcement during splicing
  let capped = (0..(DEFAULT_MAX_HEAD_ELEMENTS + 20)).fold(html_attrs(), |a, i| a.attr(format!("data-k{i}"), "1"));
  let capped_out = render_sync(body_doc([capped, h("p").text("ok")]));
  assert!(capped_out.contains("data-k0=\"1\"") && !capped_out.contains(&format!("data-k{}=\"1\"", DEFAULT_MAX_HEAD_ELEMENTS + 10)));
  let budget_err = render_to_string_with_options(body_doc([html_attrs().attr("data-big", "x".repeat(256)), h("p").text("ok")]), &no_nonce_opts().with_max_output_bytes(Some(128))).await;
  assert!(matches!(budget_err, Err(SsrError::Limit(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn default_csp_includes_strict_dynamic_for_lazy_island_hydration() {
  let opts = RenderOptions::new().for_request();
  let nonce = opts.nonce.clone().expect("generated nonce");
  let page = doc([h("title").text("Lazy Island")], [island("Chart", vec![7], Some(ClientDirective::Visible(None)), h("div").text("loading")).module_url("/static/chart.js")]);
  let html = render_to_string_with_options(page, &opts).await.expect("render lazy island");
  assert_contains_all(&html, &["data-cordis-url=\"/static/chart.js\"", &format!("<script nonce=\"{nonce}\">")]);
  assert_eq!(collect_csp(&opts).as_deref(), Some(format!("script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-{nonce}' 'self'; object-src 'none'; base-uri 'none'").as_str()));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn strict_csp3_base64_value_nonce_validation() {
  for valid in ["a", "abc123", "ABCxyz0129+/_-", "YWJjZA=", "YWJj==", "url_safe-09="] {
    let opts = RenderOptions::new().with_nonce(valid);
    assert_eq!(
      collect_csp(&opts).as_deref(),
      Some(format!("script-src 'nonce-{valid}' 'strict-dynamic'; style-src 'nonce-{valid}' 'self'; object-src 'none'; base-uri 'none'").as_str()),
      "valid nonce rejected: {valid:?}"
    );
    assert_eq!(RenderOptions::new().try_for_request_with(|| Ok(valid.to_owned())).expect("valid custom nonce").nonce.as_deref(), Some(valid));
    let html = render_to_string_with_options(doc([h("title").text("Ok")], [make_island("App", Some(ClientDirective::Load))]), &opts)
      .await
      .unwrap_or_else(|e| panic!("render rejected valid nonce {valid:?}: {e}"));
    assert!(html.contains(&format!(r#"<script nonce="{valid}">"#)), "rendered HTML missing <script nonce=\"{valid}\">: {html}");
  }
  for bad in [
    "", "=", "==", "===", "abc===", "a=b", "a==b", "=abc", "abc,def", "abc,script-src", "abc;def", "abc'def", "abc\"def", "abc def", "abc\tdef", "abc\ndef", "abc\rdef", "abc\0def", "abc\x7fdef",
    "abcédef", "🚀", "abc.def", "abc:def", "abc!def", "abc*def", "abc<script>",
  ] {
    let opts = RenderOptions::new().with_nonce(bad);
    assert_eq!(collect_csp(&opts).as_deref(), Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'"), "invalid nonce must fail closed: {bad:?}");
    assert!(matches!(RenderOptions::new().try_for_request_with(|| Ok(bad.to_owned())), Err(SsrError::Deferred(_))));
    assert!(matches!(render_to_string_with_options(doc([h("title").text("Bad")], [make_island("App", Some(ClientDirective::Load))]), &opts).await, Err(SsrError::Deferred(_))));
  }
}

#[test]
fn head_hoisting_html5_template_foreign_self_closing_end_tag_quotes_and_doctype_fallback() {
  let hoisted = || Html::Head(vec![meta("description", "seo-ok"), stylesheet("/app.css")]);
  let tag = "<meta name=\"description\" content=\"seo-ok\"><link rel=\"stylesheet\" href=\"/app.css\">";
  let (h0, h1) = ("<!DOCTYPE html><html><head>", "</head><body>ok</body></html>");
  for mid in [
    "<template><head></head></template>", "<template><template></head></template></head></template>", "<template><script>\"</template>\"</script></head></template>", "<svg/>",
    "<svg viewBox=\"0 0 1 1\"/>", "<math/>", "<math display=\"block\"/>", "<template><svg viewBox=\"0 0 1 1\"/></template>", "<svg><title/><g></head></g></svg>", "</div data-x=\"unclosed>",
    "</span title='unclosed>", "<template></head></template data-x=\">",
  ] {
    assert_eq!(render_sync(fragment([hoisted(), raw(format!("{h0}{mid}{h1}"))])), format!("{h0}{mid}{tag}{h1}"));
  }

  let tpl_root = "<!DOCTYPE html><template><html class=\"fake\"><body class=\"fake\"></body></html></template><svg viewBox=\"0 0 1 1\"/><html lang=\"en\"><head></head><body>ok</body></html>";
  assert_eq!(
    render_sync(fragment([raw(tpl_root), html_attrs().attr("dir", "rtl"), body_attrs().attr("data-ok", "1")])),
    "<!DOCTYPE html><template><html class=\"fake\"><body class=\"fake\"></body></html></template><svg viewBox=\"0 0 1 1\"/><html lang=\"en\" dir=\"rtl\"><head></head><body data-ok=\"1\">ok</body></html>"
  );

  for (doctype_prefix, body_rest) in [
    ("<!DOCTYPE html>", "<html><body>ok</body></html>"),
    ("<!doctype html>", "<html><head><title>no close</title><body>ok</body></html>"),
    ("  \n<!DOCTYPE html>", "<html><body>ok</body></html>"),
    ("\u{feff}<!DOCTYPE html>", "<html><body>ok</body></html>"),
    ("<!-- banner --><!DOCTYPE html>", "<html><body>ok</body></html>"),
    ("<!DOCTYPE html>", "<html><head><script>\"</head>\""),
  ] {
    assert_eq!(render_sync(fragment([hoisted(), raw(format!("{doctype_prefix}{body_rest}"))])), format!("{doctype_prefix}{tag}{body_rest}"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn rec_walk_depth_64_boundary_sync_and_streaming() {
  // Exercise REC_WALK_DEPTH = 64 transition from recursive fast path into iterative stack fallback.
  for depth in [63usize, 64, 65, 96] {
    let mut leaf: Html = h("span").attr("data-d", depth.to_string()).text("leaf");
    for level in (0..depth).rev() {
      leaf = h("div").attr("data-l", level.to_string()).child(leaf);
    }
    let sync_out = render_sync(leaf);
    let mut expected = String::new();
    for level in 0..depth {
      expected.push_str(&format!("<div data-l=\"{level}\">"));
    }
    expected.push_str(&format!("<span data-d=\"{depth}\">leaf</span>"));
    for _ in 0..depth {
      expected.push_str("</div>");
    }
    assert_eq!(sync_out, expected, "sync REC_WALK_DEPTH={depth} mismatch");

    // Also verify streaming + Suspense boundary nested beyond depth 64 (iterative stack EndSlot + Close).
    let (open, wait) = make_gate();
    open();
    let mut node: Html = suspense(h("b").text("fb"), async move {
      wait.await;
      h("em").text("deep-async")
    });
    for _ in 0..depth {
      node = h("section").child(node);
    }
    let stream_out = collect_stream_str(body_doc([node]), Some(no_nonce_opts())).await;
    let open_sections = "<section>".repeat(depth);
    let close_sections = "</section>".repeat(depth);
    assert!(stream_out.contains(&open_sections), "streaming depth={depth} missing nested opens");
    assert!(stream_out.contains(&close_sections), "streaming depth={depth} missing nested closes");
    assert!(stream_out.contains("<em>deep-async</em>"), "streaming depth={depth} missing resolved suspense");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_flight_small_to_large_transition_beyond_small_cap() {
  // IN_FLIGHT_SMALL_CAP = 64: test both 64 (Small) and 70 (transitions Small -> Large FuturesUnordered).
  for count in [64usize, 70] {
    let mut gates = Vec::with_capacity(count);
    let mut slots = Vec::with_capacity(count);
    for i in 0..count {
      let (open, wait) = make_gate();
      gates.push(open);
      slots.push(suspense(h("span").text(format!("fb-{i}")), async move {
        wait.await;
        h("p").attr("data-slot", i.to_string()).text(format!("done-{i}"))
      }));
    }
    let mut stream = render_stream_with_options(body_doc(slots), no_nonce_opts());
    let shell = next_ok(&mut stream).await;
    for i in 0..count {
      assert!(shell.contains(&format!("fb-{i}")), "count={count}: missing fallback {i} in shell");
    }

    // Resolve in reverse order so FuturesUnordered polls out-of-order completions.
    let mut chunks = String::new();
    for open in gates.into_iter().rev() {
      open();
      chunks.push_str(&next_ok(&mut stream).await);
    }
    drain_stream(&mut stream, &mut chunks).await;
    for i in 0..count {
      assert!(chunks.contains(&format!("<p data-slot=\"{i}\">done-{i}</p>")), "count={count}: missing resolved slot {i}");
    }
  }
}

#[test]
fn small_map_head_and_attr_collector_transition_beyond_16_entries() {
  // HEAD_SMALL_CAP = 16: push 20 distinct head keys + duplicates of both early (index 0) and late (index 19) keys.
  let mut head_nodes = Vec::new();
  for i in 0..20usize {
    head_nodes.push(meta(format!("k{i:02}"), format!("v{i:02}")));
  }
  head_nodes.push(meta("k00", "dup-early"));
  head_nodes.push(meta("k19", "dup-late"));

  // Push 20 distinct hoisted root attributes on <html> + duplicate `class` before and after the 17th attr.
  let mut root_a = html_attrs().attr("class", "c-early");
  for i in 0..19usize {
    root_a = root_a.attr(format!("data-h{i:02}"), format!("val{i:02}"));
  }
  let root_b = html_attrs().attr("class", "c-late").attr("data-h00", "override-00").attr("data-h18", "override-18");

  let rendered = render_sync(document("en", h("head"), h("body").children([Html::Head(head_nodes), root_a, root_b, h("main").text("ok")])));

  // All 20 head keys emitted once with first-writer-wins semantics across Small -> Large transition.
  for i in 0..20usize {
    let expected = format!("<meta name=\"k{i:02}\" content=\"v{i:02}\">");
    assert_eq!(rendered.matches(&expected).count(), 1, "head key k{i:02} count mismatch");
  }
  assert!(!rendered.contains("dup-early") && !rendered.contains("dup-late"));

  // All 20 html attrs preserved; `class` merged across transition; later duplicate non-class attrs overwrite.
  assert!(rendered.contains("class=\"c-early c-late\""), "class merge failed across SmallMap transition: {rendered}");
  assert!(rendered.contains("data-h00=\"override-00\""), "early key overwrite failed after SmallMap transition");
  assert!(rendered.contains("data-h18=\"override-18\""), "late key overwrite failed after SmallMap transition");
  for i in 1..18usize {
    assert!(rendered.contains(&format!("data-h{i:02}=\"val{i:02}\"")), "missing data-h{i:02}");
  }
}

#[test]
fn client_directive_idle_zero_timeout_omits_timeout_attribute() {
  fn open_tag(html: &str) -> &str {
    &html[..html.find('>').expect("island open tag")]
  }
  let idle_none = render_sync(make_island("a", Some(ClientDirective::Idle(None))));
  let idle_zero = render_sync(make_island("b", Some(ClientDirective::Idle(Some(0)))));
  let idle_pos = render_sync(make_island("c", Some(ClientDirective::Idle(Some(250)))));

  let tag_none = open_tag(&idle_none);
  let tag_zero = open_tag(&idle_zero);
  let tag_pos = open_tag(&idle_pos);

  assert!(tag_none.contains("data-cordis-client=\"idle\"") && !tag_none.contains("data-cordis-timeout"), "Idle(None) unexpected tag: {tag_none}");
  assert!(tag_zero.contains("data-cordis-client=\"idle\"") && !tag_zero.contains("data-cordis-timeout"), "Idle(Some(0)) must omit data-cordis-timeout: {tag_zero}");
  assert!(tag_pos.contains("data-cordis-client=\"idle\"") && tag_pos.contains("data-cordis-timeout=\"250\""), "Idle(Some(250)) must emit data-cordis-timeout: {tag_pos}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn o1_suspense_boundary_tracking_1024_boundaries_ooo_and_in_order() {
  let count = 1024usize;
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let mut gates = Vec::with_capacity(count);
    let mut slots = Vec::with_capacity(count);
    for i in 0..count {
      let (open, wait) = make_gate();
      gates.push(open);
      slots.push(try_suspense_with_fallback(h("span").text(format!("fb-{i}")), Some(h("span").text(format!("err-{i}"))), async move {
        wait.await;
        if i == 511 { Err(SsrError::Deferred("boom-511".into())) } else { Ok(h("p").attr("data-i", i.to_string()).text(format!("ok-{i}"))) }
      }));
    }
    let opts = no_nonce_opts().with_streaming_mode(mode).with_max_suspense_boundaries(Some(2048));
    let mut stream = render_stream_with_options(body_doc(slots), opts);
    let mut out = String::new();
    if mode == StreamingMode::OutOfOrder {
      out.push_str(&next_ok(&mut stream).await);
    }
    for open in gates.into_iter().rev() {
      open();
    }
    drain_stream(&mut stream, &mut out).await;
    assert!(out.contains("<p data-i=\"0\">ok-0</p>"), "{mode:?}: missing slot 0");
    assert!(out.contains("<span>err-511</span>"), "{mode:?}: missing custom error fallback 511");
    assert!(out.contains("<p data-i=\"1023\">ok-1023</p>"), "{mode:?}: missing slot 1023");
  }

  // Verify base_id offset with prepare_stream_with_options (blocking_count > 0) + strict error active drain order in OOO
  let (open0, wait0) = make_gate();
  let (open1, wait1) = make_gate();
  let (open2, wait2) = make_gate();
  let page = doc(
    [h("title").text("BaseId")],
    [
      blocking(async { h("div").text("blk-0") }),
      blocking(async { h("div").text("blk-1") }),
      try_suspense("fb-a", async move {
        wait0.await;
        Ok::<Html, SsrError>(h("p").text("a"))
      }),
      try_suspense("fb-b", async move {
        wait1.await;
        Err::<Html, SsrError>(SsrError::Deferred("strict-fail".into()))
      }),
      try_suspense("fb-c", async move {
        wait2.await;
        Ok::<Html, SsrError>(h("p").text("c"))
      }),
    ],
  );
  let prepared = prepare_stream_with_options(page, no_nonce_opts().with_error_mode(ErrorMode::Strict)).await.expect("prepare ok");
  let mut stream = prepared.into_stream();
  let shell = next_ok(&mut stream).await;
  assert!(shell.contains("<div>blk-0</div><div>blk-1</div>"), "missing blocking nodes: {shell}");
  // Resolve middle boundary (id=3) with strict error while id=2 and id=4 are still active
  open1();
  let fallback_chunk = next_ok(&mut stream).await;
  let pos2 = fallback_chunk.find("cordis-c-2").expect("fallback for id 2");
  let pos3 = fallback_chunk.find("cordis-c-3").expect("fallback for id 3");
  let pos4 = fallback_chunk.find("cordis-c-4").expect("fallback for id 4");
  assert!(pos2 < pos3 && pos3 < pos4, "strict fallback drain must preserve ascending ID order: {fallback_chunk}");
  assert!(matches!(stream.next().await, Some(Err(SsrError::Deferred(_)))), "expected strict error after fallback chunk");
  open0();
  open2();
}

#[test]
fn html5_scanner_foreign_script_template_breakout_cdata_and_quoted_end_tags() {
  let hoisted = || Html::Head(vec![meta("description", "scanner-ok")]);
  let tag = "<meta name=\"description\" content=\"scanner-ok\">";
  let (h0, h1) = ("<!DOCTYPE html><html><head>", "</head><body>ok</body></html>");
  for mid in [
    "<svg><script>var s = \"</head>\";</script></svg>", "<svg><script><![CDATA[</script>]]></script></svg>", "<svg><script><div>",
    "<svg><foreignObject><script></head></script></foreignObject></svg>", "<svg><script/></svg>", "<template><svg></template>", "<template><math></template>",
    "<svg><foreignObject><template><math></template></foreignObject></svg>", "<svg><div>", "<math><p>", "<svg></p>", "<svg></br>", "<svg><font color=\"red\">",
    "<svg><font><g></head></g></font></svg>", "<![CDATA[foo>", "<svg><![CDATA[</svg></head>]]></svg>", "</div data-x=\"></head>\">", "</span title='></head>'>",
    "<template></head></template data-x=\"></head>\">",
  ] {
    assert_eq!(render_sync(fragment([raw(format!("{h0}{mid}{h1}")), hoisted()])), format!("{h0}{mid}{tag}{h1}"));
  }
  for (mid, suf) in
    [("<svg><script>var s = \"</svg><div>", "</head>\";</script></svg></head><body>ok</body></html>"), ("<math><script>var s = \"</math>", "</head>\";</script></math></head><body>ok</body></html>")]
  {
    assert_eq!(render_sync(fragment([raw(format!("{h0}{mid}{suf}")), hoisted()])), format!("{h0}{mid}{tag}{suf}"));
  }
  for (input, expected) in [
    ("<!DOCTYPE html><html><head><svg><body class=\"a\">ok</body></html>", "<!DOCTYPE html><html dir=\"rtl\"><head><svg><body class=\"a\" data-ok=\"1\">ok</body></html>"),
    (
      "<!DOCTYPE html><html><head><template><svg></template></head><body class=\"b\">ok</body></html>",
      "<!DOCTYPE html><html dir=\"rtl\"><head><template><svg></template></head><body class=\"b\" data-ok=\"1\">ok</body></html>",
    ),
    ("<!DOCTYPE html><html><head><![CDATA[x></head><body>ok</body></html>", "<!DOCTYPE html><html dir=\"rtl\"><head><![CDATA[x></head><body data-ok=\"1\">ok</body></html>"),
    (
      "<!DOCTYPE html><html><head></div data-x=\"><body class=fake>\"></head><body>ok</body></html>",
      "<!DOCTYPE html><html dir=\"rtl\"><head></div data-x=\"><body class=fake>\"></head><body data-ok=\"1\">ok</body></html>",
    ),
  ] {
    assert_eq!(render_sync(fragment([raw(input), html_attrs().attr("dir", "rtl"), body_attrs().attr("data-ok", "1")])), expected);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn root_attr_hoisting_preserves_braces_json_slashes_and_trailing_attrs() {
  let make_page = || {
    fragment([
      raw(
        r#"<!doctype html><html data-cfg='{"theme":"dark","nested":{"a":1}}' hx-vals='{"id":42}' data-url="https://example.com/a/b" / lang="en" class="base"><head><title>Braces</title></head><body x-data="{ open: false }" data-path="/docs/ssr" / class="shell" data-tail="keep">"#,
      ),
      html_attrs().attr("dir", "rtl").attr("class", "hoisted-h"),
      body_attrs().attr("class", "hoisted-b").attr("data-extra", "1"),
      h("main").text("ok"),
      raw("</body></html>"),
    ])
  };

  let sync_out = render_sync(make_page());
  assert_contains_all(
    &sync_out,
    &[
      "data-cfg=\"{&quot;theme&quot;:&quot;dark&quot;,&quot;nested&quot;:{&quot;a&quot;:1}}\"", "hx-vals=\"{&quot;id&quot;:42}\"", "data-url=\"https://example.com/a/b\"", "lang=\"en\"",
      "class=\"base hoisted-h\"", "dir=\"rtl\"", "x-data=\"{ open: false }\"", "data-path=\"/docs/ssr\"", "class=\"shell hoisted-b\"", "data-tail=\"keep\"", "data-extra=\"1\"",
    ],
  );
  assert_eq!(render_to_string_with_options(make_page(), &no_nonce_opts()).await.expect("buffered ok"), sync_out);
  for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
    assert_eq!(collect_stream_str(make_page(), Some(no_nonce_opts().with_streaming_mode(mode))).await, sync_out, "mode {mode:?} mismatch");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_async_head_root_attrs_and_safe_late_template_script_emission() {
  // 1. Async boundary resolving inside <head> merges html_attrs() and body_attrs() in both render_to_string and StreamingMode::InOrder
  let make_async_head_doc = || {
    doc(
      [
        h("title").text("Async Head"),
        suspense("", async {
          fragment([
            meta("description", "from-head-suspense"),
            html_attrs().attr("dir", "rtl").attr("class", "head-async-html"),
            body_attrs().attr("class", "head-async-body").attr("data-head", "yes"),
          ])
        }),
      ],
      [h("main").text("body")],
    )
  };

  let buffered = render_to_string_with_options(make_async_head_doc(), &no_nonce_opts()).await.expect("buffered ok");
  assert!(buffered.contains(r#"<html lang="en" dir="rtl" class="head-async-html">"#), "buffered missing async head html attrs: {buffered}");
  assert!(buffered.contains(r#"<body class="head-async-body" data-head="yes">"#), "buffered missing async head body attrs: {buffered}");
  assert!(buffered.contains(r#"<meta name="description" content="from-head-suspense">"#), "buffered missing async head meta: {buffered}");

  let in_order = collect_stream_str(make_async_head_doc(), Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_eq!(in_order, buffered, "in-order async head root attrs must match buffered output");

  // 2. Post-flush late head template with inner async root attrs & unclosed raw tag must emit root attr templates/scripts AFTER </template>
  let (open_body, wait_body) = make_gate();
  let (open_late, wait_late) = make_gate();
  let late_doc = doc(
    [h("title").text("Late Template")],
    [suspense("loading", async move {
      wait_body.await;
      fragment([
        h("p").text("body-resolved"),
        Html::Head(vec![
          raw("<meta name=\"late-raw\" content=\"1\""),
          suspense("", async move {
            wait_late.await;
            fragment([meta("late-meta", "2"), html_attrs().attr("dir", "rtl").attr("data-late-h", "1"), body_attrs().attr("class", "late-b").attr("data-late-b", "2")])
          }),
        ]),
      ])
    })],
  );
  let mut stream = render_stream_with_options(late_doc, in_order_opts(ErrorMode::Fallback));
  let head_chunk = next_ok(&mut stream).await;
  assert!(head_chunk.contains("<title>Late Template</title>"), "expected flushed head chunk: {head_chunk}");
  open_body();
  open_late();
  let mut rest = String::new();
  drain_stream(&mut stream, &mut rest).await;

  let tpl_open = rest.find("<template id=\"cordis-head-0\">").expect("missing late head template open");
  let tpl_close = rest[tpl_open..].find("</template>").expect("missing late head template close") + tpl_open;
  let inner = &rest[tpl_open..tpl_close];
  assert!(!inner.contains("cordis-ha-"), "html attr template must not emit inside cordis-head template: {rest}");
  assert!(!inner.contains("cordis-ba-"), "body attr template must not emit inside cordis-head template: {rest}");
  assert!(!inner.contains("$cordisRC("), "swap script must not emit inside cordis-head template: {rest}");
  // Unclosed raw tag must be closed by TemplateScanState::finish before </template>
  assert!(inner.ends_with('>'), "unclosed raw tag must be closed before </template>: {inner}");

  let after = &rest[tpl_close + "</template>".len()..];
  let ha_pos = after.find("<template id=\"cordis-ha-0\"><i dir=\"rtl\" data-late-h=\"1\"></i></template>").expect("missing cordis-ha-0 after </template>");
  let ba_pos = after.find("<template id=\"cordis-ba-0\"><i class=\"late-b\" data-late-b=\"2\"></i></template>").expect("missing cordis-ba-0 after </template>");
  let rc_pos = after.find("$cordisRC(0)</script>").expect("missing $cordisRC(0) after root attr templates");
  assert!(ha_pos < rc_pos && ba_pos < rc_pos, "root attr templates must precede $cordisRC(0): {after}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn auto_csp_nonces_on_user_script_and_style_elements() {
  let nonce = "ReqNonce_12345";
  let opts = RenderOptions::new().with_nonce(nonce);

  let make_page = || {
    doc(
      [
        h("title").text("Auto Nonce"),
        style("body { color: navy; }"),
        h("STYLE").attr("media", "screen").child(raw("p { margin: 0; }")),
        h("style").attr("nonce", "explicit-style").child(raw("a { color: red; }")),
        h("script").attr("src", "/head.js"),
      ],
      [
        h("script").child(raw("window.app = 1;")),
        h("SCRIPT").attr("type", "module").child(raw("export {};")),
        h("script").attr("NONCE", "explicit-script").child(raw("window.explicit = 1;")),
        h("script").attr("nonce", "").child(raw("window.emptyNonce = 1;")),
        h("div").attr("id", "plain").text("no-nonce"),
        Html::Head(vec![h("script").child(raw("window.hoisted = 1;")), style("h1 { font-size: 2rem; }")]),
      ],
    )
  };

  // 1. Sync rendering with active nonce
  let sk_navy = crate::expected_style_key("body { color: navy; }");
  let sk_margin = crate::expected_style_key("p { margin: 0; }");
  let sk_red = crate::expected_style_key("a { color: red; }");
  let sk_h1 = crate::expected_style_key("h1 { font-size: 2rem; }");
  let sync_html = render_to_string_with_options(make_page(), &opts).await.expect("sync ok");
  assert_contains_all(
    &sync_html,
    &[
      &format!("<style data-cordis-sk=\"{sk_navy}\" nonce=\"{nonce}\">body {{ color: navy; }}</style>"),
      &format!("<STYLE media=\"screen\" data-cordis-sk=\"{sk_margin}\" nonce=\"{nonce}\">p {{ margin: 0; }}</STYLE>"),
      &format!("<style nonce=\"explicit-style\" data-cordis-sk=\"{sk_red}\">a {{ color: red; }}</style>"),
      &format!("<script src=\"/head.js\" nonce=\"{nonce}\"></script>"),
      &format!("<script nonce=\"{nonce}\">window.app = 1;</script>"),
      &format!("<SCRIPT type=\"module\" nonce=\"{nonce}\">export {{}};</SCRIPT>"),
      "<script NONCE=\"explicit-script\">window.explicit = 1;</script>",
      "<script nonce=\"\">window.emptyNonce = 1;</script>",
      "<div id=\"plain\">no-nonce</div>",
      &format!("<script nonce=\"{nonce}\">window.hoisted = 1;</script>"),
      &format!("<style data-cordis-sk=\"{sk_h1}\" nonce=\"{nonce}\">h1 {{ font-size: 2rem; }}</style>"),
    ],
  );

  // 2. Without active nonce: no nonce attached
  let no_nonce_html = render_to_string_with_options(make_page(), &no_nonce_opts()).await.expect("no-nonce ok");
  assert!(!no_nonce_html.contains(&format!("nonce=\"{nonce}\"")));
  assert_contains_all(&no_nonce_html, &[&format!("<style data-cordis-sk=\"{sk_navy}\">body {{ color: navy; }}</style>"), "<script>window.app = 1;</script>", "<style nonce=\"explicit-style\""]);

  // 3. Streaming modes (OutOfOrder & InOrder) with Suspense + late hoisted head + for_request() generated nonce
  let req_opts = RenderOptions::new().for_request();
  let req_nonce = req_opts.nonce.clone().expect("generated nonce");
  let sk_late = crate::expected_style_key(".late-head { color: green; }");
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let page = doc(
      [h("title").text("Stream Nonce")],
      [
        h("script").child(raw("window.shell = 1;")),
        suspense("loading", async {
          fragment([
            h("script").child(raw("window.asyncSlot = 1;")),
            style(".async { display: block; }"),
            h("script").attr("nonce", "keep-me").child(raw("window.keep = 1;")),
            Html::Head(vec![style(".late-head { color: green; }")]),
          ])
        }),
      ],
    );
    let streamed = collect_stream_str(page, Some(req_opts.clone().with_streaming_mode(mode))).await;
    assert_contains_all(
      &streamed,
      &[
        &format!("<script nonce=\"{req_nonce}\">window.shell = 1;</script>"),
        &format!("<script nonce=\"{req_nonce}\">window.asyncSlot = 1;</script>"),
        &format!("<style nonce=\"{req_nonce}\">.async {{ display: block; }}</style>"),
        "<script nonce=\"keep-me\">window.keep = 1;</script>",
        &format!("<style data-cordis-sk=\"{sk_late}\" nonce=\"{req_nonce}\">.late-head {{ color: green; }}</style>"),
      ],
    );
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_error_fallback_resolves_async_head_and_root_attrs() {
  // 1. Post-head-flush failing boundary in StreamingMode::InOrder:
  //    custom error_fallback with nested Suspense, Blocking, Head (with emit_once dedup), and BodyAttrs.
  let (open_post, wait_post) = make_gate();
  let post_fb = fragment([
    Html::Head(vec![meta("fb-late", "1"), stylesheet("/shared.css"), stylesheet("/fb.css")]),
    body_attrs().attr("class", "fb-body").attr("data-fb", "late"),
    suspense("inner-load", async { h("p").text("nested-suspense") }),
    blocking(async { h("span").text("nested-blocking") }),
  ]);
  let post_page = doc(
    [h("title").text("Post Flush"), stylesheet("/shared.css")],
    [try_suspense_with_fallback("loading", Some(post_fb), async move {
      wait_post.await;
      Err::<Html, &str>("boom")
    })],
  );
  let mut post_stream = render_stream_with_options(post_page, in_order_opts(ErrorMode::Fallback));
  let head_chunk = next_ok(&mut post_stream).await;
  assert!(head_chunk.contains("</head><body>"), "head must flush before gated slot resolves: {head_chunk}");
  open_post();
  let mut post_rest = String::new();
  drain_stream(&mut post_stream, &mut post_rest).await;
  assert!(post_rest.contains("<p>nested-suspense</p>"), "nested Suspense in error_fallback must resolve: {post_rest}");
  assert!(post_rest.contains("<span>nested-blocking</span>"), "nested Blocking in error_fallback must resolve: {post_rest}");
  assert!(post_rest.contains("<meta name=\"fb-late\" content=\"1\">"), "Head meta in error_fallback must emit: {post_rest}");
  assert!(post_rest.contains("<link rel=\"stylesheet\" href=\"/fb.css\">"), "unique Head stylesheet in error_fallback must emit: {post_rest}");
  assert!(!post_rest.contains("/shared.css"), "duplicate emit_once stylesheet must be deduplicated: {post_rest}");
  assert!(post_rest.contains("<template id=\"cordis-ba-") && post_rest.contains("class=\"fb-body\" data-fb=\"late\""), "BodyAttrs in error_fallback must emit late patch: {post_rest}");

  // 2. Pre-head-flush failing boundary in StreamingMode::InOrder (before any HTML flushes):
  //    error_fallback Head and BodyAttrs hoist directly into <head> and <body> with zero JS.
  let pre_fb = fragment([Html::Head(vec![meta("fb-pre", "yes"), stylesheet("/pre-only.css")]), body_attrs().attr("data-pre-fb", "1")]);
  let pre_page = fragment([try_suspense_with_fallback("loading", Some(pre_fb), async { Err::<Html, &str>("pre-boom") }), doc([h("title").text("Pre Flush")], [h("main").text("after")])]);
  let pre_html = collect_stream_str(pre_page, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert!(pre_html.contains("<head><meta name=\"fb-pre\" content=\"yes\"><link rel=\"stylesheet\" href=\"/pre-only.css\"><title>Pre Flush</title></head>"), "pre-flush Head must hoist: {pre_html}");
  assert!(pre_html.contains("<body data-pre-fb=\"1\"><main>after</main></body>"), "pre-flush BodyAttrs must splice into <body>: {pre_html}");
  assert_js_free_in_order_html(&pre_html);

  // 2b. Buffered InOrder (render_to_string_with_options) failing boundary:
  //     nested Suspense, Blocking, Head, and BodyAttrs all resolve and hoist pre-head-flush.
  let buf_fb = fragment([
    Html::Head(vec![meta("fb-buf", "yes"), stylesheet("/buf-only.css")]),
    body_attrs().attr("data-buf-fb", "1"),
    suspense("inner", async { h("em").text("buf-nested") }),
    blocking(async { h("strong").text("buf-block") }),
  ]);
  let buf_page = doc([h("title").text("Buf Flush")], [try_suspense_with_fallback("loading", Some(buf_fb), async { Err::<Html, &str>("buf-boom") })]);
  let buf_html = render_to_string_with_options(buf_page, &in_order_opts(ErrorMode::Fallback)).await.expect("buffered ok");
  assert!(buf_html.contains("<head><title>Buf Flush</title><meta name=\"fb-buf\" content=\"yes\"><link rel=\"stylesheet\" href=\"/buf-only.css\"></head>"), "buffered Head must hoist: {buf_html}");
  assert!(buf_html.contains("<body data-buf-fb=\"1\"><em>buf-nested</em><strong>buf-block</strong></body>"), "buffered BodyAttrs and nested async must resolve: {buf_html}");
  assert_js_free_in_order_html(&buf_html);

  // 3. Failing boundary inside hoisted Html::Head (is_head == true):
  //    deduplicates both direct and nested-Suspense head entries and hoists BodyAttrs.
  let head_fb = fragment([
    stylesheet("/dup.css"),
    meta("head-fb", "direct"),
    body_attrs().attr("data-head-fb", "yes"),
    suspense("head-inner", async { fragment([stylesheet("/dup.css"), meta("head-fb-nested", "ok")]) }),
  ]);
  let head_slot_page =
    doc([h("title").text("Head Slot"), stylesheet("/dup.css")], [Html::Head(vec![try_suspense_with_fallback("", Some(head_fb), async { Err::<Html, &str>("head-boom") })]), h("p").text("body")]);
  let head_slot_html = collect_stream_str(head_slot_page, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_eq!(head_slot_html.matches("/dup.css").count(), 1, "is_head fallback and its nested Suspense must deduplicate: {head_slot_html}");
  assert!(head_slot_html.contains("<meta name=\"head-fb\" content=\"direct\">"), "head fallback meta missing: {head_slot_html}");
  assert!(head_slot_html.contains("<meta name=\"head-fb-nested\" content=\"ok\">"), "nested head Suspense meta missing: {head_slot_html}");
  assert!(head_slot_html.contains("<body data-head-fb=\"yes\"><p>body</p></body>"), "head fallback BodyAttrs must splice into <body>: {head_slot_html}");
  assert_js_free_in_order_html(&head_slot_html);

  // 4. Custom error_fallback exceeding max_output_bytes fails with SsrError::Limit.
  let big_fb = h("div").text("x".repeat(512));
  let limit_page = doc([h("title").text("Limit")], [try_suspense_with_fallback("loading", Some(big_fb), async { Err::<Html, &str>("boom") })]);
  let mut limit_stream = render_stream_with_options(limit_page, in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(128)));
  let _first = next_ok(&mut limit_stream).await;
  let err = next_err(&mut limit_stream).await;
  assert!(matches!(err, SsrError::Limit(_)), "error_fallback exceeding max_output_bytes must return Limit: {err:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_retains_unspliced_root_attrs_across_head_flush() {
  // 1. RenderHead::document with BodyAttrs and an async Suspense body in StreamingMode::InOrder.
  let (open_body, wait_body) = make_gate();
  let mut rh = RenderHead::new();
  rh.register_fn(|_| vec![body_attrs().attr("class", "theme-dark").attr("data-layout", "app")]);
  let page = rh.document(
    "en",
    &PageInfo::new("/home", "Early Body Attrs"),
    suspense("loading", async move {
      wait_body.await;
      h("body").attr("class", "shell").child(h("main").text("hello"))
    }),
  );
  let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback));
  let head_chunk = next_ok(&mut stream).await;
  assert!(head_chunk.contains("<!doctype html><html lang=\"en\"><head>"), "unexpected head chunk: {head_chunk}");
  assert!(head_chunk.ends_with("</head>"), "head chunk must flush before async body resolves: {head_chunk}");
  assert!(!head_chunk.contains("<body"), "body must not be in head chunk: {head_chunk}");
  open_body();
  let mut rest = String::new();
  drain_stream(&mut stream, &mut rest).await;
  assert_eq!(rest, "<body class=\"shell theme-dark\" data-layout=\"app\"><main>hello</main></body></html>");
  assert_js_free_in_order_html(&format!("{head_chunk}{rest}"));

  // 2. Early BodyAttrs merged with additional BodyAttrs hoisted inside the async Suspense body.
  let (open_merge, wait_merge) = make_gate();
  let mut rh2 = RenderHead::new();
  rh2.register_fn(|_| vec![body_attrs().attr("class", "early").attr("data-k", "1")]);
  let merge_page = rh2.document(
    "en",
    &PageInfo::new("/merge", "Merge Body Attrs"),
    suspense("loading", async move {
      wait_merge.await;
      fragment([body_attrs().attr("class", "inner").attr("data-k", "2"), Html::Head(vec![body_attrs().attr("data-from-head", "yes")]), h("body").attr("class", "tag").child(h("p").text("merged"))])
    }),
  );
  let mut merge_stream = render_stream_with_options(merge_page, in_order_opts(ErrorMode::Fallback));
  let merge_head = next_ok(&mut merge_stream).await;
  assert!(merge_head.ends_with("</head>"), "head chunk should flush first: {merge_head}");
  open_merge();
  let mut merge_rest = String::new();
  drain_stream(&mut merge_stream, &mut merge_rest).await;
  assert!(merge_rest.contains("<body class=\"tag early inner\" data-k=\"2\" data-from-head=\"yes\"><p>merged</p></body>"), "merged body attrs mismatch: {merge_rest}");
  assert_js_free_in_order_html(&format!("{merge_head}{merge_rest}"));

  // 3. Multi-chunk gap between head flush and <body>, plus unspliced HtmlAttrs when <html> arrives later.
  let (open_mid, wait_mid) = make_gate();
  let (open_end, wait_end) = make_gate();
  let multi_page = fragment([
    raw("<!doctype html>"),
    html_attrs().attr("dir", "rtl"),
    body_attrs().attr("data-multi", "ok"),
    suspense("mid", async move {
      wait_mid.await;
      raw("<!-- mid -->")
    }),
    suspense("end", async move {
      wait_end.await;
      h("html").attr("lang", "ar").children([h("head").child(h("title").text("Late Root")), h("body").child(h("p").text("final"))])
    }),
  ]);
  let mut multi_stream = render_stream_with_options(multi_page, in_order_opts(ErrorMode::Fallback));
  let c1 = next_ok(&mut multi_stream).await;
  assert_eq!(c1, "<!doctype html>");
  open_mid();
  let c2 = next_ok(&mut multi_stream).await;
  assert_eq!(c2, "<!-- mid -->");
  open_end();
  let mut c3 = String::new();
  drain_stream(&mut multi_stream, &mut c3).await;
  assert_eq!(c3, "<html lang=\"ar\" dir=\"rtl\"><head><title>Late Root</title></head><body data-multi=\"ok\"><p>final</p></body></html>");
  assert_js_free_in_order_html(&format!("{c1}{c2}{c3}"));

  // 4. Fragment without <body> completes cleanly without invalid HTML or spurious scripts.
  let (open_frag, wait_frag) = make_gate();
  let frag_page = fragment([
    h("div").text("pre"),
    body_attrs().attr("class", "ignored"),
    suspense("loading", async move {
      wait_frag.await;
      h("div").text("post")
    }),
  ]);
  let mut frag_stream = render_stream_with_options(frag_page, in_order_opts(ErrorMode::Fallback));
  let f1 = next_ok(&mut frag_stream).await;
  assert_eq!(f1, "<div>pre</div>");
  open_frag();
  let mut f2 = String::new();
  drain_stream(&mut frag_stream, &mut f2).await;
  assert_eq!(f2, "<div>post</div>");
  assert_js_free_in_order_html(&format!("{f1}{f2}"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn deferred_fragment_response_head_cannot_overwrite_shell_head_in_both_modes_and_swap_runtime() {
  // 1. Both OutOfOrder and InOrder protect all shell singleton head tags against deferred FragmentResponse head tags.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let (open_w1, wait_w1) = make_gate();
    let (open_w2, wait_w2) = make_gate();
    let page = doc(
      [
        charset("utf-8"),
        meta("viewport", "width=device-width, initial-scale=1"),
        meta("description", "Shell description"),
        meta("robots", "index,follow"),
        link("canonical", "https://example.com/shell"),
        h("meta").attr("property", "og:title").attr("content", "Shell OG"),
        h("meta").attr("http-equiv", "content-language").attr("content", "en"),
        h("title").text("Shell Title"),
        stylesheet("/shell.css"),
      ],
      [
        suspense("loading-1", async move {
          wait_w1.await;
          let frag = FragmentResponse {
            slot_id: 0,
            head: vec![
              he_charset("iso-8859-1"),
              he_meta("viewport", "width=100"),
              he_meta("description", "Hijacked description"),
              he_meta("robots", "noindex"),
              he_link("canonical", "https://evil.example/phish"),
              he_prop("og:title", "Hijacked OG"),
              he_http_equiv("content-language", "fr"),
              he_meta("author", "Deferred Author"),
              he_preload("/deferred.css", "style", None),
            ],
            body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("frag-1")]),
          };
          fragment([Html::Head(vec![h("title").text("Hijacked Title"), stylesheet("/shell.css")]), frag.into_html().expect("frag1")])
        }),
        suspense("loading-2", async move {
          wait_w2.await;
          let frag = FragmentResponse {
            slot_id: 1,
            head: vec![he_meta("author", "Second Wave Author"), he_meta("description", "Wave2 Desc")],
            body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("frag-2")]),
          };
          frag.into_html().expect("frag2")
        }),
      ],
    );
    let mut stream = render_stream_with_options(page, opts(mode, ErrorMode::Fallback, None, None));
    let shell = next_ok(&mut stream).await;
    assert!(shell.contains("<title>Shell Title</title>"), "{mode:?} shell: {shell}");
    open_w1();
    let c1 = next_ok(&mut stream).await;
    for forbidden in ["iso-8859-1", "width=100", "Hijacked description", "noindex", "evil.example/phish", "Hijacked OG", "content=\"fr\"", "Hijacked Title", "/shell.css"] {
      assert!(!c1.contains(forbidden), "{mode:?} wave1 must drop shell-conflicting {forbidden:?}: {c1}");
    }
    assert!(c1.contains("<meta name=\"author\" content=\"Deferred Author\">"), "{mode:?} wave1 must keep new meta: {c1}");
    assert!(c1.contains("<link rel=\"preload\" href=\"/deferred.css\" as=\"style\">"), "{mode:?} wave1 must keep new preload: {c1}");

    open_w2();
    let mut rest = String::new();
    drain_stream(&mut stream, &mut rest).await;
    assert!(!rest.contains("Second Wave Author") && !rest.contains("Wave2 Desc"), "{mode:?} wave2 must not overwrite wave1 or shell: {rest}");
    assert!(!rest.contains("cordis-head-1"), "{mode:?} wave2 with only conflicting head tags must not emit head template: {rest}");
  }

  // 2. Execute swap_runtime.js in Node VM to verify mh() never calls replaceWith() on existing shell head nodes.
  let swap_page = body_doc([suspense("loading", async { h("p").text("ok") })]);
  let mut stream = render_stream(swap_page);
  let shell = next_ok(&mut stream).await;
  let swap_js = shell.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("extract swap_runtime.js");

  const SHELL_FIRST_VM_JS: &str = r#"
const swapJs = process.env.CORDIS_SWAP_JS;
function makeEl(tag, attrs = {}, text = '') {
  const el = {
    nodeType: 1, tagName: tag.toUpperCase(), _attrs: { ...attrs }, textContent: text,
    parentNode: null, nextElementSibling: null, removed: false,
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); },
    getAttribute(k) { return this.hasAttribute(k) ? this._attrs[k] : null; },
    setAttribute(k, v) { this._attrs[k] = v; },
    replaceWith() { throw new Error('shell head element must never be overwritten: ' + this.tagName); },
    remove() { this.removed = true; },
  };
  return el;
}
const shellNodes = [
  makeEl('title', {}, 'Shell Title'),
  makeEl('meta', { charset: 'utf-8' }),
  makeEl('meta', { name: 'viewport', content: 'width=device-width' }),
  makeEl('meta', { name: 'description', content: 'Shell Desc' }),
  makeEl('meta', { name: 'robots', content: 'index,follow' }),
  makeEl('meta', { property: 'og:title', content: 'Shell OG' }),
  makeEl('meta', { 'http-equiv': 'content-language', content: 'en' }),
  makeEl('link', { rel: 'canonical', href: 'https://example.com/' }),
  makeEl('link', { rel: 'stylesheet', href: '/shell.css' }),
];
for (let i = 0; i < shellNodes.length; i++) {
  shellNodes[i].parentNode = true;
  shellNodes[i].nextElementSibling = shellNodes[i + 1] || null;
}
const appended = [];
const head = {
  firstElementChild: shellNodes[0],
  appendChild(n) { n.parentNode = head; appended.push(n); },
};
const incoming = [
  makeEl('title', {}, 'Evil Title'),
  makeEl('meta', { charset: 'iso-8859-1' }),
  makeEl('meta', { name: 'VIEWPORT', content: 'width=100' }),
  makeEl('meta', { name: 'description', content: 'Evil Desc' }),
  makeEl('meta', { name: 'robots', content: 'noindex' }),
  makeEl('meta', { property: 'OG:TITLE', content: 'Evil OG' }),
  makeEl('meta', { 'http-equiv': 'Content-Language', content: 'fr' }),
  makeEl('link', { rel: 'canonical', href: 'https://evil.example/' }),
  makeEl('link', { rel: 'stylesheet', href: '/shell.css' }),
  makeEl('meta', { name: 'author', content: 'Safe Deferred Author' }),
];
const headTpl = {
  content: { get firstChild() { return incoming.find((n) => !n.removed && n.parentNode !== head) || null; } },
  removed: false,
  remove() { this.removed = true; },
};
const byIdMap = new Map([['cordis-head-0', headTpl]]);
class Document {}
Object.defineProperties(Document.prototype, {
  head: { get() { return head; } },
  body: { get() { return null; } },
  documentElement: { get() { return null; } },
  activeElement: { get() { return null; } },
  currentScript: { get() { return null; } },
});
Document.prototype.getElementById = (id) => byIdMap.get(id) || null;
Document.prototype.createElement = (tag) => makeEl(tag);
const sandbox = { console, Object, Document, document: new Document(), setTimeout: (fn) => fn() };
sandbox.window = sandbox;
vm.runInNewContext(swapJs, sandbox);
sandbox.$cordisRC(0);
assert.equal(headTpl.removed, true);
assert.equal(appended.length, 1);
assert.equal(appended[0].getAttribute('name'), 'author');
assert.equal(appended[0].getAttribute('content'), 'Safe Deferred Author');
for (let i = 0; i < incoming.length - 1; i++) {
  assert.equal(incoming[i].removed, true, 'conflicting node must be removed: ' + incoming[i].tagName);
}
"#;
  run_node_vm(SHELL_FIRST_VM_JS, &[("CORDIS_SWAP_JS", swap_js)]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn crawler_user_agent_auto_switches_to_in_order_streaming_while_browsers_keep_ooo() {
  use cordis_ssr::is_html_limited_bot;

  let crawler_uas = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "Twitterbot/1.0",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", "LinkedInBot/1.0", "WhatsApp/2.23.20.0", "TelegramBot (like TwitterBot)", "Applebot/0.1", "DuckDuckBot/1.0",
    "YandexBot/3.0", "Baiduspider/2.0", "GPTBot/1.0", "ClaudeBot/1.0", "PerplexityBot/1.0",
  ];
  for ua in crawler_uas {
    assert!(is_html_limited_bot(ua), "expected crawler match: {ua}");
    assert_eq!(StreamingMode::for_user_agent(Some(ua)), StreamingMode::InOrder);
    let o = no_nonce_opts().with_user_agent(Some(ua));
    assert_eq!(o.streaming_mode, StreamingMode::InOrder, "with_user_agent must switch {ua} to InOrder");
    assert_eq!(no_nonce_opts().resolve_streaming_mode(Some(ua)), StreamingMode::InOrder);
  }

  let browser_uas = [
    None,
    Some(""),
    Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    Some("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"),
    Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"),
    Some("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"),
  ];
  for ua in browser_uas {
    assert_eq!(StreamingMode::for_user_agent(ua), StreamingMode::OutOfOrder);
    assert_eq!(no_nonce_opts().with_user_agent(ua).streaming_mode, StreamingMode::OutOfOrder);
    // Explicit InOrder is preserved for standard browsers.
    assert_eq!(in_order_opts(ErrorMode::Fallback).with_user_agent(ua).streaming_mode, StreamingMode::InOrder);
  }

  // End-to-end streaming verification: crawler gets JS-free in-order HTML; browser gets OOO streaming.
  let make_page = || doc([title("SEO Page")], [h("main").child(suspense("loading...", async { h("article").text("Full SEO Content") }))]);

  for bot_ua in ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Slackbot-LinkExpanding 1.0", "Discordbot/2.0"] {
    let html = collect_stream_str(make_page(), Some(no_nonce_opts().with_user_agent(Some(bot_ua)))).await;
    assert_js_free_in_order_html(&html);
    assert!(html.contains("<main><article>Full SEO Content</article></main>"), "crawler {bot_ua} must get inline resolved content: {html}");
    assert!(!html.contains("loading..."), "crawler {bot_ua} must not see loading skeleton: {html}");
  }

  let browser_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  let browser_html = collect_stream_str(make_page(), Some(no_nonce_opts().with_user_agent(Some(browser_ua)))).await;
  assert!(browser_html.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>loading...<!--/cordis-s-0-->"), "browser must keep OOO streaming: {browser_html}");
  assert!(browser_html.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>Full SEO Content</article></template>"));
  assert!(browser_html.contains("$cordisRC(0)"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn root_attr_entity_preservation_and_forward_assembly_across_modes() {
  let raw_shell = format!(
    "<!DOCTYPE html><html lang=\"en\" data-copy=\"&copy; 2026 &mdash; &eacute; &nbsp; &amp;\" class=\"shell-root &copy;\" onclick=\"alert(1)\"><head><meta charset=\"utf-8\"></head><body data-note=\"a&nbsp;b&mdash;c\" class=\"shell-body\" style=\"color:red;background:url(javascript:alert(1))\"><main>{}</main><p>literal &lt;body&gt; and &lt;/head&gt;</p></body></html>",
    "x".repeat(64 * 1024)
  );
  let make_node = || {
    fragment([
      raw(raw_shell.clone()),
      head([title("Merged & Ready")]),
      html_attrs().attr("class", "hoisted-html").attr("data-extra", "a&b").attr("lang", "fr"),
      body_attrs().attr("class", "hoisted-body").attr("data-body", "ok"),
    ])
  };

  let sync_html = render_to_string(make_node()).await;
  let ooo_html = collect_stream_str(make_node(), Some(no_nonce_opts())).await;
  let io_html = collect_stream_str(make_node(), Some(in_order_opts(ErrorMode::Fallback))).await;
  let prep_html = drain_to_string(prepare_stream_with_options(make_node(), no_nonce_opts()).await.expect("prepare_stream ok").into_stream()).await;

  for html in [&sync_html, &ooo_html, &io_html, &prep_html] {
    assert_contains_all(
      html,
      &[
        "data-copy=\"&copy; 2026 &mdash; &eacute; &nbsp; &amp;\"", "class=\"shell-root &copy; hoisted-html\"", "lang=\"fr\"", "data-extra=\"a&amp;b\"", "<title>Merged &amp; Ready</title></head>",
        "data-note=\"a&nbsp;b&mdash;c\"", "class=\"shell-body hoisted-body\"", "data-body=\"ok\"",
      ],
    );
    assert_not_contains_any(html, &["&amp;copy;", "onclick=", "javascript:", "style="]);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn fused_blocking_walk_nested_errors_strict_and_50_nested_ooo_templates() {
  let nested_blocking = doc(
    [title("Base")],
    [h("main").children([
      blocking(async { fragment([head([meta("description", "outer-block")]), h("section").child(blocking(async { fragment([head([meta("author", "inner-block")]), h("p").text("inner-done")]) }))]) }),
      suspense("loading-s", async { h("span").text("resolved-s") }),
    ])],
  );
  let html = drain_to_string(prepare_stream_with_options(nested_blocking, no_nonce_opts()).await.expect("nested blocking ok").into_stream()).await;
  assert_contains_all(&html, &["outer-block", "inner-block", "<section><p>inner-done</p></section>", "<span", "resolved-s", "$cordisRC("]);

  let make_err_page = || doc([title("Err")], [try_blocking_with_fallback(Some(h("div").attr("class", "err-fb").text("boom-fb")), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) })]);
  let fb_html = drain_to_string(prepare_stream_with_options(make_err_page(), no_nonce_opts()).await.expect("fallback mode succeeds").into_stream()).await;
  assert!(fb_html.contains("class=\"err-fb\">boom-fb</div>"));
  assert!(matches!(prepare_stream_with_options(make_err_page(), no_nonce_opts().with_error_mode(ErrorMode::Strict)).await, Err(SsrError::Deferred(_))));

  fn build_nested_ooo(depth: usize) -> Html {
    if depth == 0 {
      return h("em").text("leaf-50");
    }
    suspense(format!("fb-{depth}"), async move { h("div").attr("data-lvl", format!("lvl-{depth}")).child(build_nested_ooo(depth - 1)) })
  }
  let nested_html = collect_stream_str(doc([title("Nested 50")], [h("main").child(build_nested_ooo(50))]), Some(no_nonce_opts())).await;
  assert_contains_all(&nested_html, &["leaf-50", "data-lvl=\"lvl-50\"", "data-lvl=\"lvl-1\""]);
  assert_eq!(nested_html.matches("$cordisRC(").count(), 50);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_fifo_order_pending_prefix_wakeup_nested_strict_and_large_spillover() {
  // 1. Out-of-order completion of 4 InOrder slots: slot 3, 2, 1 resolve before slot 0.
  let ((tx0, rx0), (tx1, rx1), (tx2, rx2), (tx3, rx3)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel());
  let page = doc(
    std::iter::empty::<Html>(),
    [h("ol").children([
      suspense("f0", async move { h("li").text(rx0.await.unwrap()) }),
      suspense("f1", async move { h("li").text(rx1.await.unwrap()) }),
      suspense("f2", async move { h("li").text(rx2.await.unwrap()) }),
      suspense("f3", async move { h("li").text(rx3.await.unwrap()) }),
    ])],
  );
  let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback));
  let first_chunk = next_ok(&mut stream).await;
  assert!(first_chunk.contains("<ol>") && !first_chunk.contains("s0"));
  for (tx, val) in [(tx3, "s3"), (tx2, "s2"), (tx1, "s1"), (tx0, "s0")] {
    tx.send(val).unwrap();
  }
  let full = format!("{first_chunk}{}", drain_to_string(stream).await);
  assert_js_free_in_order_html(&full);
  assert!(full.contains("<ol><li>s0</li><li>s1</li><li>s2</li><li>s3</li></ol>"));

  // 2. Nested InOrder suspense in Strict mode propagates error.
  let nested_strict = doc(
    std::iter::empty::<Html>(),
    [suspense("outer", async { try_suspense_with_fallback("inner", Some(h("span").text("inner-fb")), async { Err::<Html, SsrError>(SsrError::Deferred("inner-fail".into())) }) })],
  );
  let mut strict_stream = render_stream_with_options(nested_strict, in_order_opts(ErrorMode::Strict));
  let mut saw_err = false;
  while let Some(res) = strict_stream.next().await {
    if res.is_err() {
      saw_err = true;
      break;
    }
  }
  assert!(saw_err);

  // 3. Large spillover (>16 concurrent boundaries) in both InOrder and OutOfOrder modes.
  let make_many = |n: usize| {
    doc(
      [title("Many")],
      [h("div").children((0..n).map(|i| {
        suspense(format!("fb-{i}"), async move {
          if i % 2 == 0 {
            tokio::task::yield_now().await;
          }
          h("p").text(format!("item-{i}"))
        })
      }))],
    )
  };
  let io_many = collect_stream_str(make_many(24), Some(in_order_opts(ErrorMode::Fallback))).await;
  assert_js_free_in_order_html(&io_many);
  let mut prev_pos = 0usize;
  for i in 0..24 {
    let pos = io_many.find(&format!("<p>item-{i}</p>")).unwrap();
    assert!(pos >= prev_pos);
    prev_pos = pos;
  }
  let ooo_many = collect_stream_str(make_many(24), Some(no_nonce_opts())).await;
  for i in 0..24 {
    assert!(ooo_many.contains(&format!("<p>item-{i}</p>")));
  }
  assert_eq!(ooo_many.matches("$cordisRC(").count(), 24);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_flight_fifo_completion_order_and_single_pass_blocking_prepare() {
  // 1. Multiple immediately-ready boundaries in OOO mode complete in FIFO order.
  let fifo_page = doc([title("FIFO")], (0..6usize).map(|i| suspense("...", async move { h("span").text(format!("slot-{i}")) })).collect::<Vec<_>>());
  let chunks = collect_stream(fifo_page, Some(no_nonce_opts())).await;
  assert!(chunks.len() >= 2);
  let slot_stream = chunks[1..].concat();
  let mut prev_pos = 0usize;
  for i in 0..6usize {
    let expected = format!(r#"<template id="cordis-c-{i}" data-cordis-c="{i}"><span>slot-{i}</span></template>"#);
    let pos = slot_stream.find(&expected).unwrap();
    assert!(pos >= prev_pos);
    prev_pos = pos + expected.len();
  }

  // 2. Single-pass prepare_stream_with_options (OutOfOrder) matches InOrder with blocking before/inside <head> and nested blocking.
  let make_complex = || {
    fragment([
      blocking(async { raw("<!DOCTYPE html>") }),
      h("html").attr("lang", "en").child(h("head").child(title("Prepared")).child(blocking(async { meta("author", "cordis") }))).child(
        h("body")
          .attr("class", "base")
          .child(blocking(async {
            fragment([
              h("header").text("hero"),
              blocking(async {
                fragment([Html::Head(vec![meta("description", "nested-blocking")]), html_attrs().attr("data-ready", "yes"), body_attrs().attr("class", "ready"), h("p").text("nested-ok")])
              }),
            ])
          }))
          .child(h("main").text("static-body")),
      ),
    ])
  };
  let ooo_html = drain_to_string(prepare_stream_with_options(make_complex(), no_nonce_opts()).await.expect("ooo prepare").into_stream()).await;
  let io_html = drain_to_string(prepare_stream_with_options(make_complex(), in_order_opts(ErrorMode::Fallback)).await.expect("in-order prepare").into_stream()).await;
  assert_eq!(ooo_html, io_html);
  assert!(ooo_html.starts_with("<!DOCTYPE html><html lang=\"en\" data-ready=\"yes\"><head>"));
  assert_contains_all(
    &ooo_html,
    &[
      "<meta name=\"author\" content=\"cordis\">", "<meta name=\"description\" content=\"nested-blocking\">",
      "<body class=\"base ready\"><header>hero</header><p>nested-ok</p><main>static-body</main></body>",
    ],
  );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn abort_signal_cancels_in_flight_suspense_blocking_and_head_and_invokes_on_error() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // 1. Mid-stream abort cancels and drops in-flight Suspense futures in both OutOfOrder and InOrder (even in Fallback mode).
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    for err_mode in [ErrorMode::Fallback, ErrorMode::Strict] {
      let controller = AbortController::new();
      let drops = Arc::new(AtomicUsize::new(0));
      let observed = Arc::new(Mutex::new(Vec::<SsrError>::new()));
      let obs_clone = Arc::clone(&observed);
      let opts = RenderOptions::new()
        .with_nonce_policy(NoncePolicy::Disabled)
        .with_streaming_mode(mode)
        .with_error_mode(err_mode)
        .with_abort_signal(controller.signal())
        .with_on_error(move |e| obs_clone.lock().expect("obs lock").push(e.clone()));

      let g1 = DropCounter(Arc::clone(&drops));
      let g2 = DropCounter(Arc::clone(&drops));
      let page = body_doc([
        h("h1").text("Shell"),
        suspense("loading-1", async move {
          let _guard = g1;
          std::future::pending::<Html>().await
        }),
        suspense("loading-2", async move {
          let _guard = g2;
          std::future::pending::<Html>().await
        }),
      ]);

      let mut stream = render_stream_with_options(page, opts);
      let shell = next_ok(&mut stream).await;
      assert!(shell.contains("<h1>Shell</h1>"));
      assert_eq!(drops.load(Ordering::SeqCst), 0);

      let abort_ctrl = controller.clone();
      let (err, _) = futures_util::future::join(next_err(&mut stream), async move {
        tokio::task::yield_now().await;
        abort_ctrl.abort();
      })
      .await;
      assert!(controller.is_aborted());
      assert_eq!(err, SsrError::Aborted);
      assert!(stream.next().await.is_none(), "stream must terminate cleanly after abort ({mode:?}/{err_mode:?})");
      assert_eq!(drops.load(Ordering::SeqCst), 2, "all in-flight suspense futures must be dropped on abort ({mode:?}/{err_mode:?})");
      assert_eq!(*observed.lock().expect("obs lock"), vec![SsrError::Aborted]);
    }
  }

  // 2. Pre-aborted signal immediately fails render_stream, render_to_string, prepare_stream, and RenderHead::collect_async_with_options.
  {
    let controller = AbortController::new();
    controller.abort();
    let observed = Arc::new(Mutex::new(Vec::<SsrError>::new()));
    let obs_clone = Arc::clone(&observed);
    let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(controller.signal()).with_on_error(move |e| obs_clone.lock().expect("obs lock").push(e.clone()));

    let mut s = render_stream_with_options(h("p").text("sync"), opts.clone());
    assert_eq!(next_err(&mut s).await, SsrError::Aborted);
    assert!(s.next().await.is_none());

    assert_eq!(render_to_string_with_options(h("p").text("sync"), &opts).await, Err(SsrError::Aborted));
    assert!(matches!(prepare_stream_with_options(h("p").text("sync"), opts.clone()).await, Err(SsrError::Aborted)));

    let mut rh = RenderHead::new();
    rh.register_async_fn(|_| async { vec![meta("description", "never")] });
    assert!(matches!(rh.collect_async_with_options(&PageInfo::new("/", "T"), &opts).await, Err(SsrError::Aborted)));
    assert_eq!(observed.lock().expect("obs lock").len(), 4);
  }

  // 3. Aborting cancels in-flight Blocking boundaries and async RenderHead hooks concurrently.
  {
    let controller = AbortController::new();
    let drops = Arc::new(AtomicUsize::new(0));
    let d1 = Arc::clone(&drops);
    let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(controller.signal());
    let page = body_doc([blocking(async move {
      let _guard = DropCounter(d1);
      std::future::pending::<Html>().await
    })]);
    let abort_ctrl = controller.clone();
    let (res, _) = futures_util::future::join(prepare_stream_with_options(page, opts), async move {
      tokio::task::yield_now().await;
      abort_ctrl.abort();
    })
    .await;
    assert!(matches!(res, Err(SsrError::Aborted)));
    assert_eq!(drops.load(Ordering::SeqCst), 1);

    let head_ctrl = AbortController::new();
    let head_drops = Arc::new(AtomicUsize::new(0));
    let hd = Arc::clone(&head_drops);
    let mut rh = RenderHead::new();
    rh.register_async_fn(move |_| {
      let hd = Arc::clone(&hd);
      async move {
        let _guard = DropCounter(hd);
        std::future::pending::<Vec<Html>>().await
      }
    });
    let head_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(head_ctrl.signal());
    let head_abort = head_ctrl.clone();
    let (hres, _) = futures_util::future::join(rh.collect_async_with_options(&PageInfo::new("/", "T"), &head_opts), async move {
      tokio::task::yield_now().await;
      head_abort.abort();
    })
    .await;
    assert!(matches!(hres, Err(SsrError::Aborted)));
    assert_eq!(head_drops.load(Ordering::SeqCst), 1);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn on_error_observer_fires_uniformly_in_fallback_and_strict_modes() {
  let make_obs = |mode, err_mode| {
    let obs = Arc::new(Mutex::new(Vec::<SsrError>::new()));
    let c = Arc::clone(&obs);
    let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(mode).with_error_mode(err_mode).with_on_error(move |e| c.lock().expect("obs lock").push(e.clone()));
    (obs, opts)
  };
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let (observed, opts) = make_obs(mode, ErrorMode::Fallback);
    let page = body_doc([
      try_suspense("load-a", async { Err::<Html, SsrError>(SsrError::Deferred("err-default-fb".into())) }),
      try_suspense_with_fallback("load-b", Some(h("span").text("custom-fb")), async { Err::<Html, SsrError>(SsrError::Deferred("err-custom-fb".into())) }),
      try_blocking_with_fallback(Some(h("em").text("blk-fb")), async { Err::<Html, SsrError>(SsrError::Deferred("err-blocking-fb".into())) }),
    ]);
    let html = drain_to_string(prepare_stream_with_options(page, opts).await.expect("prepare fallback").into_stream()).await;
    assert_contains_all(&html, &["<section role=\"alert\" data-cordis-error-digest=\"", "\"><p>This section is temporarily unavailable.</p></section>", "<span>custom-fb</span>", "<em>blk-fb</em>"]);
    {
      let errs = observed.lock().expect("obs lock");
      assert_eq!(errs.len(), 3, "expected 3 observed errors in {mode:?}: {errs:?}");
      for m in ["err-default-fb", "err-custom-fb", "err-blocking-fb"] {
        assert!(errs.contains(&SsrError::Deferred(m.into())));
      }
    }

    let (observed, opts) = make_obs(mode, ErrorMode::Strict);
    let mut stream = render_stream_with_options(body_doc([try_suspense("load", async { Err::<Html, SsrError>(SsrError::Deferred("strict-boom".into())) })]), opts);
    let mut got_err = None;
    while let Some(item) = stream.next().await {
      if let Err(e) = item {
        got_err = Some(e);
      }
    }
    assert_eq!(got_err, Some(SsrError::Deferred("strict-boom".into())));
    assert_eq!(*observed.lock().expect("obs lock"), vec![SsrError::Deferred("strict-boom".into())]);
  }

  let (fb_obs, fb_opts) = make_obs(StreamingMode::OutOfOrder, ErrorMode::Fallback);
  let out = render_to_string_with_options(body_doc([try_suspense("load", async { Err::<Html, SsrError>(SsrError::Deferred("buf-fb".into())) })]), &fb_opts).await.expect("buffered fallback ok");
  assert!(
    out.contains("<section role=\"alert\" data-cordis-error-digest=\"")
      && out.contains("\"><p>This section is temporarily unavailable.</p></section>")
      && *fb_obs.lock().expect("obs lock") == vec![SsrError::Deferred("buf-fb".into())]
  );

  let (st_obs, st_opts) = make_obs(StreamingMode::OutOfOrder, ErrorMode::Strict);
  let err = render_to_string_with_options(body_doc([try_suspense("load", async { Err::<Html, SsrError>(SsrError::Deferred("buf-strict".into())) })]), &st_opts).await.expect_err("buffered strict err");
  assert_eq!(err, SsrError::Deferred("buf-strict".into()));
  assert_eq!(*st_obs.lock().expect("obs lock"), vec![SsrError::Deferred("buf-strict".into())]);

  let (observed, opts) = make_obs(StreamingMode::OutOfOrder, ErrorMode::Fallback);
  let opts = opts.with_boundary_timeout(Some(Duration::from_millis(5)));
  let mut rh = RenderHead::new();
  rh.register_async_fn(|_| async { std::future::pending::<Vec<Html>>().await });
  assert!(rh.collect_async_with_options(&PageInfo::new("/", "T"), &opts).await.expect("fallback head ok").is_empty());
  let errs = observed.lock().expect("obs lock");
  assert_eq!(errs.len(), 1);
  assert!(matches!(errs[0], SsrError::Timeout(_)));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn abort_signal_deregisters_wakers_on_drop_repoll_and_stream_completion() {
  use std::task::{Context, Poll, Wake, Waker};

  struct TrackedWake {
    live: Arc<AtomicUsize>,
    woken: AtomicUsize,
  }
  impl TrackedWake {
    fn new(live: &Arc<AtomicUsize>) -> Arc<Self> {
      live.fetch_add(1, Ordering::SeqCst);
      Arc::new(Self { live: Arc::clone(live), woken: AtomicUsize::new(0) })
    }
  }
  impl Drop for TrackedWake {
    fn drop(&mut self) {
      self.live.fetch_sub(1, Ordering::SeqCst);
    }
  }
  impl Wake for TrackedWake {
    fn wake(self: Arc<Self>) {
      self.woken.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.woken.fetch_add(1, Ordering::SeqCst);
    }
  }
  let poll_fut = |fut: &mut std::pin::Pin<Box<dyn Future<Output = ()> + '_>>, w: Arc<TrackedWake>| {
    let waker = Waker::from(w);
    fut.as_mut().poll(&mut Context::from_waker(&waker))
  };
  let drain_stream_with = |stream: &mut HtmlStream, w: Arc<TrackedWake>, expect_end: bool| {
    let waker = Waker::from(w);
    let mut cx = Context::from_waker(&waker);
    loop {
      match stream.as_mut().poll_next(&mut cx) {
        Poll::Ready(Some(Ok(_))) => {}
        Poll::Pending if !expect_end => break,
        Poll::Ready(None) if expect_end => break,
        other => panic!("unexpected poll result (expect_end={expect_end}): {other:?}"),
      }
    }
  };

  let (controller, live) = (AbortController::new(), Arc::new(AtomicUsize::new(0)));
  let signal = controller.signal();

  for _ in 0..2_000 {
    let mut fut: std::pin::Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(signal.cancelled());
    assert!(matches!(poll_fut(&mut fut, TrackedWake::new(&live)), Poll::Pending));
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(fut);
    assert_eq!(live.load(Ordering::SeqCst), 0);
  }

  {
    let mut fut: std::pin::Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(signal.cancelled());
    let (w1, w2) = (TrackedWake::new(&live), TrackedWake::new(&live));
    assert!(matches!(poll_fut(&mut fut, Arc::clone(&w1)), Poll::Pending));
    assert_eq!(Arc::strong_count(&w1), 2);
    assert!(matches!(poll_fut(&mut fut, Arc::clone(&w2)), Poll::Pending));
    assert_eq!((Arc::strong_count(&w1), Arc::strong_count(&w2)), (1, 2));
    drop(fut);
    assert_eq!(Arc::strong_count(&w2), 1);
  }
  assert_eq!(live.load(Ordering::SeqCst), 0);

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    for _ in 0..64 {
      let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(mode).with_abort_signal(signal.clone());
      let mut stream = render_stream_with_options(body_doc([suspense("loading", std::future::pending::<Html>())]), opts);
      drain_stream_with(&mut stream, TrackedWake::new(&live), false);
      assert_eq!(live.load(Ordering::SeqCst), 1);
      drop(stream);
      assert_eq!(live.load(Ordering::SeqCst), 0);
    }
    let (release, gate_fut) = make_gate();
    let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(mode).with_abort_signal(signal.clone());
    let mut stream = render_stream_with_options(
      body_doc([suspense("loading", async move {
        gate_fut.await;
        h("p").text("done")
      })]),
      opts,
    );
    drain_stream_with(&mut stream, TrackedWake::new(&live), false);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    release();
    drain_stream_with(&mut stream, TrackedWake::new(&live), true);
    assert_eq!(live.load(Ordering::SeqCst), 0);
  }

  let mut live_fut: std::pin::Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(signal.cancelled());
  let w_live = TrackedWake::new(&live);
  assert!(matches!(poll_fut(&mut live_fut, Arc::clone(&w_live)), Poll::Pending));
  assert_eq!(Arc::strong_count(&w_live), 2);
  controller.abort();
  assert_eq!((w_live.woken.load(Ordering::SeqCst), Arc::strong_count(&w_live)), (1, 1));
  assert!(matches!(poll_fut(&mut live_fut, Arc::clone(&w_live)), Poll::Ready(())));
  drop((live_fut, w_live));
  assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[test]
fn linear_multi_attribute_root_splicing_preserves_order_and_escaping() {
  // Build raw <html> and <body> tags with many attributes (within DEFAULT_MAX_HEAD_ELEMENTS),
  // mixed-case duplicates, class merges, blocked event handlers, HTML entities, and overlapping + appended hoisted attributes.
  let raw_count = 240usize;
  let mut raw_html_attrs = String::new();
  let mut raw_body_attrs = String::new();
  raw_html_attrs.push_str(r#" lang="en" CLASS="base-h" onclick="evil()" data-ent="a &amp; &quot;b&quot;" DATA-DUP="first""#);
  raw_body_attrs.push_str(r#" class="base-b" onerror="bad()" data-keep="x &lt; y""#);
  for i in 0..raw_count {
    raw_html_attrs.push_str(&format!(r#" data-h-{i}="vh-{i}""#));
    raw_body_attrs.push_str(&format!(r#" data-b-{i}="vb-{i}""#));
  }
  // Duplicate raw attributes at the end must update the first-seen slot in place.
  raw_html_attrs.push_str(r#" data-dup="second" class="extra-h""#);
  raw_body_attrs.push_str(r#" CLASS="extra-b""#);

  let raw_shell = format!("<!doctype html><html{raw_html_attrs}><head><title>Linear</title></head><body{raw_body_attrs}><main>content</main></body></html>");

  let mut ha = html_attrs().attr("CLASS", "hoisted-h").attr("data-h-0", "override-0 & <escaped>").attr("data-h-200", "override-200");
  let mut ba = body_attrs().attr("class", "hoisted-b").attr("data-b-1", "override-b1 \"quoted\"");
  for i in 0..100usize {
    ha = ha.attr(format!("data-new-h-{i}"), format!("nh-{i}<&>\""));
    ba = ba.attr(format!("data-new-b-{i}"), format!("nb-{i}&\"'"));
  }

  let page = fragment([raw(raw_shell), ha, ba, head([meta("description", "spliced-head")])]);
  let out = render_sync(page);

  // Verify head was hoisted and both root open tags were spliced accurately.
  assert!(out.contains(r#"<title>Linear</title><meta name="description" content="spliced-head"></head>"#));
  assert!(!out.contains("onclick") && !out.contains("onerror"));

  let html_open_end = out.find("><head>").expect("html open end");
  let html_tag = &out[..=html_open_end];
  assert!(html_tag.contains(r#"lang="en""#));
  assert!(html_tag.contains(r#"class="base-h extra-h hoisted-h""#));
  assert!(html_tag.contains(r#"data-ent="a &amp; &quot;b&quot;""#));
  assert!(html_tag.contains(r#"data-dup="second""#));
  assert!(!html_tag.contains("first"));
  assert!(html_tag.contains(r#"data-h-0="override-0 &amp; &lt;escaped&gt;""#));
  assert!(html_tag.contains(r#"data-h-200="override-200""#));
  assert!(html_tag.contains(r#"data-new-h-0="nh-0&lt;&amp;&gt;&quot;""#));
  assert!(html_tag.contains(r#"data-new-h-99="nh-99&lt;&amp;&gt;&quot;""#));

  // Verify exact relative order: raw attrs first (in first-seen order), then appended hoisted attrs.
  let pos_lang = html_tag.find(r#"lang="en""#).unwrap();
  let pos_class = html_tag.find(r#"class="base-h extra-h hoisted-h""#).unwrap();
  let pos_dup = html_tag.find(r#"data-dup="second""#).unwrap();
  let pos_h0 = html_tag.find(r#"data-h-0="override-0"#).unwrap();
  let pos_h239 = html_tag.find(r#"data-h-239="vh-239""#).unwrap();
  let pos_new0 = html_tag.find(r#"data-new-h-0="#).unwrap();
  let pos_new99 = html_tag.find(r#"data-new-h-99="#).unwrap();
  assert!(pos_lang < pos_class && pos_class < pos_dup && pos_dup < pos_h0 && pos_h0 < pos_h239 && pos_h239 < pos_new0 && pos_new0 < pos_new99);

  let body_start = out.find("<body").expect("body open");
  let body_end = out[body_start..].find("><main>").expect("body open end") + body_start;
  let body_tag = &out[body_start..=body_end];
  assert!(body_tag.contains(r#"class="base-b extra-b hoisted-b""#));
  assert!(body_tag.contains(r#"data-keep="x &lt; y""#));
  assert!(body_tag.contains(r#"data-b-1="override-b1 &quot;quoted&quot;""#));
  assert!(body_tag.contains(r#"data-new-b-0="nb-0&amp;&quot;&#39;""#));
  assert!(body_tag.contains(r#"data-new-b-99="nb-99&amp;&quot;&#39;""#));

  // Verify max_output_bytes is strictly enforced across combined html + body splicing.
  let limit_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_max_output_bytes(Some(64));
  let small_page = fragment([raw("<!doctype html><html><head></head><body><p>hi</p></body></html>"), html_attrs().attr("data-a", "0123456789abcdef"), body_attrs().attr("data-b", "0123456789abcdef")]);
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  let err = match std::pin::pin!(render_to_string_with_options(small_page, &limit_opts)).poll(&mut cx) {
    std::task::Poll::Ready(Err(e)) => e,
    other => panic!("expected immediate byte limit error, got {other:?}"),
  };
  assert!(matches!(err, SsrError::Limit(_)));
}

#[test]
fn spliced_root_attrs_enforces_cap_and_bounds_duplicate_scan() {
  // 1. Distinct raw root attributes beyond DEFAULT_MAX_HEAD_ELEMENTS are capped, while
  //    mixed-case duplicates and class concatenation on retained keys still apply.
  let mut raw_attrs = String::from(r#" CLASS="c0" DATA-FOLD="v1""#);
  for i in 0..(DEFAULT_MAX_HEAD_ELEMENTS + 100) {
    raw_attrs.push_str(&format!(r#" data-k-{i}="v-{i}""#));
  }
  raw_attrs.push_str(r#" data-fold="v2" class="c1""#);
  let doc = format!("<!doctype html><html{raw_attrs}><head></head><body><p>ok</p></body></html>");
  let out = render_sync(fragment([raw(doc), html_attrs().attr("class", "hoisted").attr("data-extra", "yes")]));
  let html_end = out.find("><head>").expect("html open end");
  let html_tag = &out[..=html_end];
  assert!(html_tag.contains(r#"class="c0 c1 hoisted""#));
  assert!(html_tag.contains(r#"data-fold="v2""#));
  assert!(!html_tag.contains(r#"data-fold="v1""#));
  assert!(html_tag.contains(r#"data-k-0="v-0""#));
  assert!(html_tag.contains(&format!(r#"data-k-{}="v-{}""#, DEFAULT_MAX_HEAD_ELEMENTS - 3, DEFAULT_MAX_HEAD_ELEMENTS - 3)));
  assert!(!html_tag.contains(&format!(r#"data-k-{}="#, DEFAULT_MAX_HEAD_ELEMENTS + 50)));
  assert!(html_tag.contains(r#"data-extra="yes""#));

  // 2. Thousands of repeated duplicate `class` attributes hit the hard scan cap without quadratic blowup.
  let dup_classes = r#" class="a""#.repeat(4000);
  let dup_doc = format!("<!doctype html><html{dup_classes}><head></head><body><p>ok</p></body></html>");
  let dup_out = render_sync(fragment([raw(dup_doc), html_attrs().attr("data-ok", "1")]));
  let dup_html_end = dup_out.find("><head>").expect("dup html open end");
  let dup_html_tag = &dup_out[..=dup_html_end];
  assert!(dup_html_tag.contains(r#"data-ok="1""#));
  assert!(dup_html_tag.matches(" a").count() <= DEFAULT_MAX_HEAD_ELEMENTS * 4);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn spliced_root_attrs_preserve_multibyte_utf8_when_lowercasing_ascii() {
  let make_page = || {
    fragment([
      raw("<!doctype html><html data-CafÉ=\"latte\" data-日本語Test=\"ok\"><head><title>UTF8</title></head><body data-GrüßE=\"welt\" class=\"base\"><main>hi</main></body></html>"),
      html_attrs().attr("lang", "de"),
      body_attrs().attr("class", "extra"),
    ])
  };

  let buffered = render_to_string(make_page()).await;
  let in_order = drain_to_string(prepare_stream_with_options(make_page(), in_order_opts(ErrorMode::Fallback)).await.expect("in-order prep").into_stream()).await;
  let ooo = drain_to_string(prepare_stream_with_options(make_page(), no_nonce_opts()).await.expect("ooo prep").into_stream()).await;

  for (label, html) in [("buffered", &buffered), ("in-order", &in_order), ("ooo", &ooo)] {
    assert!(html.contains("data-cafÉ=\"latte\""), "{label}: {html}");
    assert!(html.contains("data-日本語test=\"ok\""), "{label}: {html}");
    assert!(html.contains("lang=\"de\""), "{label}: {html}");
    assert!(html.contains("data-grüße=\"welt\""), "{label}: {html}");
    assert!(html.contains("class=\"base extra\""), "{label}: {html}");
    assert!(!html.contains('\u{00c3}'), "{label} must not produce mojibake: {html}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn blocking_tree_enforces_depth_limit_and_walk_budget_before_await() {
  use std::sync::atomic::AtomicBool;
  // 1. Deep nesting (> 128) fails fast with SsrError::Limit before awaiting blocking futures.
  let deep_polled = Arc::new(AtomicBool::new(false));
  let dp = deep_polled.clone();
  let mut deep = blocking(async move {
    dp.store(true, Ordering::SeqCst);
    h("span").text("unreachable")
  });
  for _ in 0..130 {
    deep = h("div").child(deep);
  }
  let deep_err = prepare_stream_with_options(deep, in_order_opts(ErrorMode::Fallback)).await;
  assert!(matches!(deep_err, Err(SsrError::Limit(ref m)) if m.contains("depth")));
  assert!(!deep_polled.load(Ordering::SeqCst), "blocking future must not be polled past depth limit");

  // 2. Oversized static Text / Raw exceeds WalkBudget before awaiting blocking futures.
  for make_big in [|| h("p").text("a".repeat(256)), || raw("b".repeat(256))] {
    let polled = Arc::new(AtomicBool::new(false));
    let p = polled.clone();
    let page = fragment([
      make_big(),
      blocking(async move {
        p.store(true, Ordering::SeqCst);
        h("span").text("never")
      }),
    ]);
    let opts = in_order_opts(ErrorMode::Fallback).with_max_output_bytes(Some(128));
    let res = prepare_stream_with_options(page, opts).await;
    assert!(matches!(res, Err(SsrError::Limit(_))), "expected byte limit error before await");
    assert!(!polled.load(Ordering::SeqCst), "blocking future must not be polled when static bytes exceed WalkBudget");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn blocking_tree_traverses_suspense_loading_and_error_fallbacks() {
  use std::sync::atomic::AtomicBool;
  // 1. InOrder prepare_stream resolves Html::Blocking nested in Html::Suspense loading & error fallbacks before headers commit.
  let fb_resolved = Arc::new(AtomicBool::new(false));
  let err_fb_resolved = Arc::new(AtomicBool::new(false));
  let (f1, f2) = (fb_resolved.clone(), err_fb_resolved.clone());
  let opts = in_order_opts(ErrorMode::Fallback);
  let resp = opts.response.clone();
  let resp2 = opts.response.clone();
  let page = doc(
    [title("SuspenseFallbackBlocking")],
    [try_suspense_with_fallback(
      blocking(async move {
        f1.store(true, Ordering::SeqCst);
        resp.insert_header("x-fb-blocking", "ready");
        h("span").text("resolved-loading-fb")
      }),
      Some(blocking(async move {
        f2.store(true, Ordering::SeqCst);
        resp2.insert_header("x-err-fb-blocking", "ready");
        h("span").text("resolved-error-fb")
      })),
      async { Err::<Html, _>("boom") },
    )],
  );
  let prepared = prepare_stream_with_options(page, opts).await.expect("prepare_stream in-order");
  assert!(fb_resolved.load(Ordering::SeqCst), "loading fallback blocking node must resolve before headers commit");
  assert!(err_fb_resolved.load(Ordering::SeqCst), "error fallback blocking node must resolve before headers commit");
  let hdrs = prepared.response().headers();
  assert!(hdrs.iter().any(|(k, v)| k == "x-fb-blocking" && v == "ready"));
  assert!(hdrs.iter().any(|(k, v)| k == "x-err-fb-blocking" && v == "ready"));
  let html = drain_to_string(prepared.into_stream()).await;
  assert!(html.contains("<span>resolved-error-fb</span>"), "{html}");

  // 2. OOO prepare_stream discovers and resolves Html::Blocking inside hoisted head Suspense fallbacks.
  let head_fb_resolved = Arc::new(AtomicBool::new(false));
  let head_err_resolved = Arc::new(AtomicBool::new(false));
  let (hf1, hf2) = (head_fb_resolved.clone(), head_err_resolved.clone());
  let ooo_page = doc(
    [title("OooHeadFb")],
    [head([try_suspense_with_fallback(
      blocking(async move {
        hf1.store(true, Ordering::SeqCst);
        meta("x-fb", "1")
      }),
      Some(blocking(async move {
        hf2.store(true, Ordering::SeqCst);
        meta("x-err-fb", "2")
      })),
      async { Err::<Html, _>("head-boom") },
    )])],
  );
  let ooo_prepared = prepare_stream_with_options(ooo_page, no_nonce_opts()).await.expect("prepare_stream ooo");
  assert!(head_fb_resolved.load(Ordering::SeqCst), "OOO hoisted head loading fallback blocking must resolve");
  assert!(head_err_resolved.load(Ordering::SeqCst), "OOO hoisted head error fallback blocking must resolve");
  let ooo_html = drain_to_string(ooo_prepared.into_stream()).await;
  assert!(ooo_html.contains(r#"<meta name="x-err-fb" content="2">"#), "{ooo_html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multi_wave_and_large_blocking_wave_o1_slots_in_order_and_ooo() {
  let make_page = || {
    let mut items = Vec::with_capacity(96);
    for i in 0..64usize {
      if i % 8 == 0 {
        // Interleave suspense boundaries so blocking IDs are non-contiguous in OOO mode.
        items.push(suspense(h("i").text(format!("s-{i}")), async move { h("em").text(format!("susp-{i}")) }));
      }
      if i % 10 == 3 {
        items.push(try_blocking_with_fallback(Some(h("span").text(format!("fb-{i}"))), async move { Err::<Html, _>("err") }));
      } else if i % 16 == 5 {
        // Multi-wave: wave 1 resolves to a wave 2 blocking boundary.
        items.push(blocking(async move { blocking(async move { h("b").text(format!("wave2-{i}")) }) }));
      } else {
        items.push(blocking(async move { h("span").text(format!("blk-{i}")) }));
      }
    }
    doc([title("Wave64")], [h("main").children(items)])
  };

  for (label, opts) in [("in-order", in_order_opts(ErrorMode::Fallback)), ("ooo", no_nonce_opts())] {
    let prepared = prepare_stream_with_options(make_page(), opts).await.expect("prepare_stream wave");
    let html = drain_to_string(prepared.into_stream()).await;
    for i in 0..64usize {
      if i % 10 == 3 {
        assert!(html.contains(&format!("<span>fb-{i}</span>")), "{label} missing fb-{i}");
      } else if i % 16 == 5 {
        assert!(html.contains(&format!("<b>wave2-{i}</b>")), "{label} missing wave2-{i}");
      } else {
        assert!(html.contains(&format!("<span>blk-{i}</span>")), "{label} missing blk-{i}");
      }
      if i % 8 == 0 {
        assert!(html.contains(&format!("<em>susp-{i}</em>")), "{label} missing susp-{i}");
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_prepare_stream_enforces_max_blocking_depth_without_polling_wave_129() {
  use std::sync::atomic::AtomicBool;
  fn nested_blocking(depth: usize, leaf_polled: Arc<AtomicBool>) -> Html {
    if depth == 0 {
      return blocking(async move {
        leaf_polled.store(true, Ordering::SeqCst);
        h("p").text("leaf")
      });
    }
    blocking(async move { nested_blocking(depth - 1, leaf_polled) })
  }

  // Depth 128 (128 waves: depth = 127 -> 0) succeeds.
  let ok_polled = Arc::new(AtomicBool::new(false));
  let ok_opts = no_nonce_opts().with_max_suspense_boundaries(None);
  let prepared = prepare_stream_with_options(nested_blocking(127, ok_polled.clone()), ok_opts).await.expect("128 waves should succeed");
  assert!(ok_polled.load(Ordering::SeqCst));
  assert_eq!(drain_to_string(prepared.into_stream()).await, "<p>leaf</p>");

  // Depth 129 (129 waves: depth = 128 -> 0) fails before polling wave 129, both with default options and with max_suspense_boundaries(None).
  for opts in [no_nonce_opts(), no_nonce_opts().with_max_suspense_boundaries(None)] {
    let wave129_polled = Arc::new(AtomicBool::new(false));
    let Err(err) = prepare_stream_with_options(nested_blocking(128, wave129_polled.clone()), opts).await else {
      panic!("wave 129 must fail with depth limit");
    };
    assert!(matches!(err, SsrError::Limit(ref m) if m.contains("depth")), "unexpected error: {err:?}");
    assert!(!wave129_polled.load(Ordering::SeqCst), "wave 129 future must never be polled");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_prepare_stream_captures_deferred_head_and_root_attrs_in_blocking_shell() {
  let make_page = || {
    blocking(async {
      fragment([
        raw("<!doctype html>"),
        h("html").attr("lang", "en").children([
          h("head").children([title("Shell Title"), meta("description", "shell"), h("link").attr("rel", "preload").attr("href", "/hero.png").attr("as", "image")]),
          h("body").attr("class", "base").children([h("main").children([
            head([title("Ignored Dup Title"), meta("robots", "index"), h("link").attr("rel", "preload").attr("href", "/hero.css").attr("as", "style")]),
            html_attrs().attr("data-theme", "dark"),
            body_attrs().attr("class", "ready").attr("data-page", "home"),
            h("p").text("hello"),
          ])]),
        ]),
      ])
    })
  };

  let ooo = prepare_stream_with_options(make_page(), no_nonce_opts()).await.expect("ooo prepare");
  let in_order = prepare_stream_with_options(make_page(), in_order_opts(ErrorMode::Fallback)).await.expect("in-order prepare");
  assert_eq!(ooo.link_headers(), in_order.link_headers(), "Link preload headers must match");
  assert_eq!(ooo.link_headers().len(), 2, "expected 2 link preload headers: {:?}", ooo.link_headers());

  let ooo_html = drain_to_string(ooo.into_stream()).await;
  let in_order_html = drain_to_string(in_order.into_stream()).await;
  assert_eq!(ooo_html, in_order_html, "OOO blocking-rendered shell must match InOrder");
  assert!(ooo_html.contains(r#"<html lang="en" data-theme="dark">"#), "{ooo_html}");
  assert!(ooo_html.contains(r#"<body class="base ready" data-page="home">"#), "{ooo_html}");
  assert!(ooo_html.contains(r#"<title>Shell Title</title>"#) && !ooo_html.contains("Ignored Dup Title"), "{ooo_html}");
  assert!(ooo_html.contains(r#"<meta name="robots" content="index">"#), "{ooo_html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_prepare_stream_resolves_blocking_inside_suspense_fb_and_err_fb() {
  use std::sync::atomic::AtomicBool;
  let fb_resolved = Arc::new(AtomicBool::new(false));
  let err_fb_resolved = Arc::new(AtomicBool::new(false));
  let (f1, f2) = (fb_resolved.clone(), err_fb_resolved.clone());
  let page = doc(
    [title("FbBlocking")],
    [try_suspense_with_fallback(
      blocking(async move {
        f1.store(true, Ordering::SeqCst);
        h("span").text("resolved-loading-fb")
      }),
      Some(blocking(async move {
        f2.store(true, Ordering::SeqCst);
        h("span").text("resolved-err-fb")
      })),
      async { Err::<Html, _>("boom") },
    )],
  );
  let prepared = prepare_stream_with_options(page, no_nonce_opts()).await.expect("prepare ooo");
  assert!(fb_resolved.load(Ordering::SeqCst), "Html::Blocking inside Suspense fb must resolve before headers commit");
  assert!(err_fb_resolved.load(Ordering::SeqCst), "Html::Blocking inside Suspense err_fb must resolve before headers commit");
  let html = drain_to_string(prepared.into_stream()).await;
  assert!(html.contains("<span>resolved-loading-fb</span>"), "{html}");
  assert!(html.contains("<span>resolved-err-fb</span>"), "{html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn timeout_future_uses_absolute_deadline_under_delayed_poll() {
  let opts = no_nonce_opts().with_boundary_timeout(Some(Duration::from_millis(100))).with_render_timeout(Some(Duration::from_millis(100))).with_error_mode(ErrorMode::Strict);
  let page = doc(
    [title("Deadline")],
    [suspense("loading", async {
      tokio::time::sleep(Duration::from_millis(200)).await;
      h("p").text("late")
    })],
  );
  let mut stream = prepare_stream_with_options(page, opts).await.expect("prepare").into_stream();
  // Drain shell chunk immediately; suspense future is spawned at t=0 with deadline t=100ms.
  let shell = stream.next().await.expect("shell").expect("ok");
  assert!(shell.contains("loading"));
  // Simulate downstream backpressure: do not poll stream until t=80ms.
  tokio::time::advance(Duration::from_millis(80)).await;
  let start = tokio::time::Instant::now();
  let mut got_timeout = false;
  while let Some(item) = stream.next().await {
    if let Err(SsrError::Timeout(_)) = item {
      got_timeout = true;
      break;
    }
  }
  assert!(got_timeout, "expected timeout error");
  // Must fire at t=100ms (20ms after delayed poll started), not t=180ms.
  assert!(start.elapsed() <= Duration::from_millis(25), "timeout drifted under backpressure: elapsed={:?}", start.elapsed());
}

#[test]
fn template_value_iterative_drop_handles_deep_nesting() {
  let handle = std::thread::Builder::new()
    .stack_size(512 * 1024)
    .spawn(|| {
      let mut list_val = TemplateValue::Int(1);
      for _ in 0..10_000 {
        list_val = TemplateValue::List(vec![list_val]);
      }
      drop(list_val);

      let mut map_val = TemplateValue::String("leaf".into());
      for _ in 0..10_000 {
        let mut m = std::collections::BTreeMap::new();
        m.insert("k".into(), map_val);
        map_val = TemplateValue::Map(m);
      }
      drop(map_val);
    })
    .expect("spawn thread");
  handle.join().expect("deep TemplateValue drop must not overflow stack");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn lifecycle_hooks_on_shell_ready_on_shell_error_on_all_ready_and_shell_timeout() {
  // 1. RenderHead::is_empty and RenderOptions redacted Debug.
  let mut rh = RenderHead::new();
  assert!(rh.is_empty());
  rh.register_fn(|_| vec![meta("robots", "index")]);
  assert!(!rh.is_empty());

  let dbg_str = format!("{:?}", no_nonce_opts().with_shell_timeout(Some(Duration::from_millis(50))).with_on_shell_ready(|| {}).with_on_shell_error(|_| {}).with_on_all_ready(|| {}));
  assert!(dbg_str.contains("shell_timeout: Some(50ms)"), "{dbg_str}");
  assert!(dbg_str.contains("on_shell_ready: Some(\"<fn>\")"), "{dbg_str}");
  assert!(dbg_str.contains("on_shell_error: Some(\"<fn>\")"), "{dbg_str}");
  assert!(dbg_str.contains("on_all_ready: Some(\"<fn>\")"), "{dbg_str}");

  // 2. on_shell_ready fires before suspense chunks stream; on_all_ready fires once after final chunk in both modes.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let shell_ready = Arc::new(AtomicUsize::new(0));
    let shell_err = Arc::new(AtomicUsize::new(0));
    let all_ready = Arc::new(AtomicUsize::new(0));
    let (sr, se, ar) = (shell_ready.clone(), shell_err.clone(), all_ready.clone());
    let opts = no_nonce_opts()
      .with_streaming_mode(mode)
      .with_shell_timeout(Some(Duration::from_millis(30)))
      .with_on_shell_ready(move || {
        sr.fetch_add(1, Ordering::SeqCst);
      })
      .with_on_shell_error(move |_| {
        se.fetch_add(1, Ordering::SeqCst);
      })
      .with_on_all_ready(move || {
        ar.fetch_add(1, Ordering::SeqCst);
      });
    let page = doc(
      [title("Hooks")],
      [suspense("loading", async {
        // Takes longer than shell_timeout (30ms) to prove shell_timeout does not apply post-shell.
        tokio::time::sleep(Duration::from_millis(60)).await;
        h("p").text("done")
      })],
    );
    let prepared = prepare_stream_with_options(page, opts).await.expect("prepare");
    assert_eq!(shell_ready.load(Ordering::SeqCst), 1, "{mode:?}: on_shell_ready should fire before streaming");
    assert_eq!(shell_err.load(Ordering::SeqCst), 0);
    assert_eq!(all_ready.load(Ordering::SeqCst), 0, "{mode:?}: on_all_ready must not fire before stream finishes");
    let mut stream = prepared.into_stream();
    let mut chunks = Vec::new();
    while let Some(c) = stream.next().await {
      chunks.push(c.expect("chunk ok"));
    }
    assert!(chunks.concat().contains("<p>done</p>"));
    assert_eq!(all_ready.load(Ordering::SeqCst), 1, "{mode:?}: on_all_ready must fire once on completion");
    // Polling a finished stream again must not fire on_all_ready twice.
    assert!(stream.next().await.is_none());
    assert_eq!(all_ready.load(Ordering::SeqCst), 1, "{mode:?}: on_all_ready must not fire twice");
  }

  // 3. shell_timeout triggers on_shell_error when blocking shell stalls.
  let shell_err_msg = Arc::new(Mutex::new(String::new()));
  let shell_ready = Arc::new(AtomicUsize::new(0));
  let all_ready = Arc::new(AtomicUsize::new(0));
  let (em, sr, ar) = (shell_err_msg.clone(), shell_ready.clone(), all_ready.clone());
  let opts = no_nonce_opts()
    .with_error_mode(ErrorMode::Strict)
    .with_shell_timeout(Some(Duration::from_millis(40)))
    .with_on_shell_ready(move || {
      sr.fetch_add(1, Ordering::SeqCst);
    })
    .with_on_shell_error(move |e| {
      *em.lock().unwrap() = e.to_string();
    })
    .with_on_all_ready(move || {
      ar.fetch_add(1, Ordering::SeqCst);
    });
  let stalled = blocking(async {
    tokio::time::sleep(Duration::from_millis(200)).await;
    h("p").text("never")
  });
  let Err(err) = prepare_stream_with_options(stalled, opts).await else {
    panic!("shell_timeout must expire");
  };
  assert!(matches!(err, SsrError::Timeout(_)), "{err:?}");
  assert_eq!(shell_ready.load(Ordering::SeqCst), 0);
  assert_eq!(all_ready.load(Ordering::SeqCst), 0);
  assert!(shell_err_msg.lock().unwrap().contains("timeout"));

  // 4. on_all_ready does NOT fire on strict-mode error or abort.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let all_ready = Arc::new(AtomicUsize::new(0));
    let ar = all_ready.clone();
    let opts = no_nonce_opts().with_streaming_mode(mode).with_error_mode(ErrorMode::Strict).with_on_all_ready(move || {
      ar.fetch_add(1, Ordering::SeqCst);
    });
    let page = doc([title("Strict")], [try_suspense("loading", async { Err::<Html, _>("fail") })]);
    let mut stream = prepare_stream_with_options(page, opts).await.expect("prepare").into_stream();
    let mut saw_err = false;
    while let Some(item) = stream.next().await {
      if item.is_err() {
        saw_err = true;
      }
    }
    assert!(saw_err);
    assert_eq!(all_ready.load(Ordering::SeqCst), 0, "{mode:?}: on_all_ready must not fire on strict error");

    let ctrl = AbortController::new();
    let all_ready_abort = Arc::new(AtomicUsize::new(0));
    let ara = all_ready_abort.clone();
    let opts = no_nonce_opts().with_streaming_mode(mode).with_abort_signal(ctrl.signal()).with_on_all_ready(move || {
      ara.fetch_add(1, Ordering::SeqCst);
    });
    let page = doc(
      [title("Abort")],
      [suspense("loading", async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        h("p").text("never")
      })],
    );
    let mut stream = prepare_stream_with_options(page, opts).await.expect("prepare").into_stream();
    ctrl.abort();
    while stream.next().await.is_some() {}
    assert_eq!(all_ready_abort.load(Ordering::SeqCst), 0, "{mode:?}: on_all_ready must not fire on abort");
  }

  // 5. render_stream_with_options fires on_shell_ready on success and on_shell_error on sync init failure.
  let sr = Arc::new(AtomicUsize::new(0));
  let se = Arc::new(AtomicUsize::new(0));
  let ar = Arc::new(AtomicUsize::new(0));
  let opts = no_nonce_opts()
    .with_max_output_bytes(Some(2))
    .with_on_shell_ready({
      let sr = sr.clone();
      move || {
        sr.fetch_add(1, Ordering::SeqCst);
      }
    })
    .with_on_shell_error({
      let se = se.clone();
      move |_| {
        se.fetch_add(1, Ordering::SeqCst);
      }
    })
    .with_on_all_ready({
      let ar = ar.clone();
      move || {
        ar.fetch_add(1, Ordering::SeqCst);
      }
    });
  let mut err_stream = render_stream_with_options(h("p").text("too long for 2 bytes"), opts);
  assert_eq!(sr.load(Ordering::SeqCst), 0);
  assert_eq!(se.load(Ordering::SeqCst), 1);
  assert!(matches!(err_stream.next().await, Some(Err(SsrError::Limit(_)))));
  assert!(err_stream.next().await.is_none());
  assert_eq!(ar.load(Ordering::SeqCst), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bootstrap_scripts_and_modules_buffered_streaming_and_headers() {
  let base_opts = || {
    RenderOptions::new()
      .with_nonce("bootNonce123")
      .with_bootstrap_scripts(["/assets/runtime.js", "/assets/app.js", "/assets/app.js"])
      .with_bootstrap_modules(["/assets/entry.mjs", "/assets/entry.mjs"])
  };
  let dbg = format!("{:?}", base_opts());
  assert!(dbg.contains("bootstrap_scripts") && dbg.contains("bootstrap_modules"));

  let expected_tags = concat!(
    r#"<script nonce="bootNonce123" src="/assets/runtime.js" async></script>"#, r#"<script nonce="bootNonce123" src="/assets/app.js" async></script>"#,
    r#"<script nonce="bootNonce123" src="/assets/app.js" async></script>"#, r#"<script nonce="bootNonce123" type="module" src="/assets/entry.mjs" async></script>"#,
    r#"<script nonce="bootNonce123" type="module" src="/assets/entry.mjs" async></script>"#,
  );

  // 1. Buffered render_to_string_with_options deduplicates Link headers against hoisted <link> nodes.
  let sync_page = || doc([link("preload", "/assets/app.js").attr("as", "script"), link("modulepreload", "/assets/entry.mjs"), stylesheet("/assets/app.css")], [h("main").text("hello")]);
  let buf_opts = base_opts();
  let buf_html = render_to_string_with_options(sync_page(), &buf_opts).await.expect("buffered render");
  assert!(buf_html.ends_with(&format!("{expected_tags}</body></html>")), "buf_html: {buf_html}");
  assert_eq!(
    buf_opts.response.headers(),
    vec![
      ("link".to_owned(), "</assets/app.js>; rel=preload; as=script".to_owned()),
      ("link".to_owned(), "</assets/entry.mjs>; rel=modulepreload".to_owned()),
      ("link".to_owned(), "</assets/app.css>; rel=preload; as=style".to_owned()),
      ("link".to_owned(), "</assets/runtime.js>; rel=preload; as=script".to_owned()),
    ]
  );

  // 2. Buffered render_to_string_with_options bypasses early returns for Empty/Raw/Text when bootstrap is configured.
  for (node, expected_prefix) in [(Html::Empty, ""), (raw("<div>raw</div>"), "<div>raw</div>"), (Html::from("a < b"), "a &lt; b")] {
    let o = no_nonce_opts().with_bootstrap_scripts(["/early.js"]).with_bootstrap_modules(["/early.mjs"]);
    let out = render_to_string_with_options(node, &o).await.expect("early-return bypass");
    assert_eq!(out, format!(r#"{expected_prefix}<script src="/early.js" async></script><script type="module" src="/early.mjs" async></script>"#));
    assert_eq!(o.response.headers(), vec![("link".to_owned(), "</early.js>; rel=preload; as=script".to_owned()), ("link".to_owned(), "</early.mjs>; rel=modulepreload".to_owned()),]);
  }

  // 3. Buffered render_to_string_with_options with async Suspense body emits bootstrap scripts and Link headers.
  let async_buf_opts = base_opts();
  let async_buf_html =
    render_to_string_with_options(doc([link("modulepreload", "/assets/entry.mjs")], [suspense("loading", async { h("p").text("resolved") })]), &async_buf_opts).await.expect("async buffered render");
  assert!(async_buf_html.contains("<p>resolved</p>") && async_buf_html.ends_with(&format!("{expected_tags}</body></html>")));
  assert_eq!(
    async_buf_opts.response.headers(),
    vec![
      ("link".to_owned(), "</assets/entry.mjs>; rel=modulepreload".to_owned()),
      ("link".to_owned(), "</assets/runtime.js>; rel=preload; as=script".to_owned()),
      ("link".to_owned(), "</assets/app.js>; rel=preload; as=script".to_owned()),
    ]
  );

  // 4. OutOfOrder streaming emits bootstrap scripts in the initial shell chunk before deferred Suspense chunks and closing tail.
  let (release_ooo, wait_ooo) = make_gate();
  let ooo_opts = base_opts().with_streaming_mode(StreamingMode::OutOfOrder);
  let prepared_ooo = prepare_stream_with_options(
    doc(
      [link("preload", "/assets/runtime.js").attr("as", "script")],
      [suspense("fb-ooo", async move {
        wait_ooo.await;
        h("p").text("async-ooo")
      })],
    ),
    ooo_opts,
  )
  .await
  .expect("prepare ooo");
  assert_eq!(
    prepared_ooo.link_headers(),
    &["</assets/runtime.js>; rel=preload; as=script".to_owned(), "</assets/app.js>; rel=preload; as=script".to_owned(), "</assets/entry.mjs>; rel=modulepreload".to_owned(),]
  );
  let mut ooo_stream = prepared_ooo.into_stream();
  let shell_chunk = next_ok(&mut ooo_stream).await;
  assert!(shell_chunk.contains("fb-ooo") && shell_chunk.contains(expected_tags) && !shell_chunk.contains("</body></html>"), "shell: {shell_chunk}");
  release_ooo();
  let mut rest = String::new();
  while let Some(chunk) = ooo_stream.next().await {
    rest.push_str(&chunk.expect("ooo chunk"));
  }
  assert!(rest.contains("async-ooo") && rest.ends_with("</body></html>") && !rest.contains(expected_tags), "rest: {rest}");

  // 5. InOrder streaming emits Link headers upfront and bootstrap scripts in the final chunk before </body></html>.
  let (release_io, wait_io) = make_gate();
  let io_opts = base_opts().with_streaming_mode(StreamingMode::InOrder);
  let prepared_io = prepare_stream_with_options(
    doc(
      [link("modulepreload", "/assets/entry.mjs")],
      [
        h("header").text("top"),
        suspense("fb-io", async move {
          wait_io.await;
          h("p").text("async-io")
        }),
      ],
    ),
    io_opts,
  )
  .await
  .expect("prepare io");
  assert_eq!(
    prepared_io.link_headers(),
    &["</assets/entry.mjs>; rel=modulepreload".to_owned(), "</assets/runtime.js>; rel=preload; as=script".to_owned(), "</assets/app.js>; rel=preload; as=script".to_owned(),]
  );
  let mut io_stream = prepared_io.into_stream();
  let first_io = next_ok(&mut io_stream).await;
  assert!(first_io.contains("<header>top</header>") && !first_io.contains(expected_tags), "first_io: {first_io}");
  release_io();
  let mut tail_io = String::new();
  while let Some(chunk) = io_stream.next().await {
    tail_io.push_str(&chunk.expect("io chunk"));
  }
  assert!(tail_io.contains("<p>async-io</p>") && tail_io.ends_with(&format!("{expected_tags}</body></html>")), "tail_io: {tail_io}");

  // 6. emit_link_headers(false) suppresses bootstrap Link headers while still emitting script tags.
  let no_links = no_nonce_opts().with_emit_link_headers(false).with_bootstrap_scripts(["/only-tag.js"]);
  let html = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_links).await.expect("render");
  assert!(html.contains(r#"<script src="/only-tag.js" async></script></body></html>"#));
  assert!(no_links.response.headers().is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bootstrap_scripts_nonce_policy_security_escaping_and_byte_limits() {
  // 1. NoncePolicy::PerRequest rejects missing or invalid nonces without writing HTML or Link headers.
  for bad_opts in [
    RenderOptions::new().with_bootstrap_scripts(["/app.js"]),
    RenderOptions::new().with_bootstrap_modules(["/app.mjs"]),
    RenderOptions::new().with_nonce("bad nonce!").with_bootstrap_scripts(["/app.js"]),
  ] {
    let err = render_to_string_with_options(body_doc([h("p").text("x")]), &bad_opts).await.expect_err("must fail without valid nonce");
    assert!(matches!(err, SsrError::Deferred(_)), "{err:?}");
    assert!(bad_opts.response.headers().is_empty(), "must not emit Link headers on nonce failure");

    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let o = bad_opts.clone().with_streaming_mode(mode);
      let resp = o.response.clone();
      let mut s = render_stream_with_options(body_doc([h("p").text("x")]), o);
      assert!(matches!(s.next().await, Some(Err(SsrError::Deferred(_)))), "{mode:?} must fail");
      assert!(resp.headers().is_empty(), "{mode:?} must not emit Link headers on nonce failure");
    }
  }

  // 2. Cross-origin, protocol-relative, backslash, header-injection, relative, and whitespace URLs are rejected with SsrError::Deferred.
  for bad_url in [
    "https://evil.example/app.js", "http://evil.example/app.js", "//evil.example/app.js", "/\\evil.example/app.js", "/app.js\r\nX-Injected: 1", "/app.js\nSet-Cookie: a=1", "/app.js\x00evil",
    "/has space.js", "relative.js", "javascript:alert(1)", "",
  ] {
    for o in [no_nonce_opts().with_bootstrap_scripts([bad_url]), no_nonce_opts().with_bootstrap_modules([bad_url])] {
      let err = render_to_string_with_options(doc([stylesheet("/ok.css")], [h("p").text("x")]), &o).await.expect_err("must reject unsafe url");
      assert!(matches!(err, SsrError::Deferred(_)), "url {bad_url:?}: {err:?}");
      assert!(o.response.headers().is_empty(), "url {bad_url:?} must not emit Link headers");

      for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
        let so = o.clone().with_streaming_mode(mode);
        let resp = so.response.clone();
        let mut s = render_stream_with_options(doc([stylesheet("/ok.css")], [h("p").text("x")]), so);
        assert!(matches!(s.next().await, Some(Err(SsrError::Deferred(_)))), "{mode:?} url {bad_url:?}");
        assert!(resp.headers().is_empty(), "{mode:?} url {bad_url:?} must not emit Link headers");
      }
    }
  }

  // 3. Attribute-special characters in same-origin query strings are HTML-escaped and excluded from Link headers.
  let tricky = r#"/app.js?a=1&b="><script>alert(1)</script>'x"#;
  let esc_opts = no_nonce_opts().with_bootstrap_scripts([tricky]).with_bootstrap_modules(["/mod.mjs?v=1&k=2"]);
  let esc_html = render_to_string_with_options(body_doc([h("p").text("ok")]), &esc_opts).await.expect("escaped render");
  assert!(esc_html.contains(r#"<script src="/app.js?a=1&amp;b=&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;x" async></script>"#), "esc_html: {esc_html}");
  assert!(esc_html.contains(r#"<script type="module" src="/mod.mjs?v=1&amp;k=2" async></script>"#), "esc_html: {esc_html}");
  assert!(!esc_html.contains("<script>alert(1)</script>"));
  assert_eq!(esc_opts.response.headers(), vec![("link".to_owned(), "</mod.mjs?v=1&k=2>; rel=modulepreload".to_owned())]);

  // 4. max_output_bytes counts emitted bootstrap script bytes across buffered, OOO, and InOrder modes.
  let doc_without_bootstrap = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_nonce_opts()).await.expect("base");
  let tight_limit = doc_without_bootstrap.len() + 10;
  let limit_opts = no_nonce_opts().with_max_output_bytes(Some(tight_limit)).with_bootstrap_scripts(["/assets/bootstrap-bundle.js"]);
  assert!(matches!(render_to_string_with_options(body_doc([h("p").text("ok")]), &limit_opts).await, Err(SsrError::Limit(_))));

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let mut s = render_stream_with_options(body_doc([h("p").text("ok")]), limit_opts.clone().with_streaming_mode(mode));
    assert!(matches!(s.next().await, Some(Err(SsrError::Limit(_)))), "{mode:?} must enforce max_output_bytes");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bootstrap_script_content_inline_modes_nonce_escaping_order_and_limits() {
  let code = r#"window.__BOOT__ = (1 < 2 && 3 > 1) ? "</script></SCRIPT><div>ok</div>" : "";"#;
  let escaped_code = r#"window.__BOOT__ = (1 < 2 && 3 > 1) ? "<\/script><\/SCRIPT><div>ok</div>" : "";"#;
  let expected_inline = format!(r#"<script nonce="bootNonce123">{escaped_code}</script>"#);
  let expected_ext = concat!(r#"<script nonce="bootNonce123" src="/app.js" async></script>"#, r#"<script nonce="bootNonce123" type="module" src="/entry.mjs" async></script>"#);

  let base_opts = || RenderOptions::new().with_nonce("bootNonce123").with_bootstrap_script_content(code).with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/entry.mjs"]);
  assert!(format!("{:?}", base_opts()).contains("bootstrap_script_content"));

  // 1. Sync fast path: Empty, Raw, Text, and full document emit inline script BEFORE external scripts/modules with </script> escaped and JS operators intact.
  for (node, prefix) in [(Html::Empty, ""), (raw("<div>raw</div>"), "<div>raw</div>"), (Html::from("a < b"), "a &lt; b")] {
    let o = no_nonce_opts().with_bootstrap_script_content(code).with_bootstrap_scripts(["/app.js"]);
    let out = render_to_string_with_options(node, &o).await.expect("sync fast path");
    assert_eq!(out, format!(r#"{prefix}<script>{escaped_code}</script><script src="/app.js" async></script>"#));
  }
  let sync_doc = render_to_string_with_options(body_doc([h("p").text("hi")]), &base_opts()).await.expect("sync doc");
  assert!(sync_doc.ends_with(&format!("{expected_inline}{expected_ext}</body></html>")), "sync_doc: {sync_doc}");
  assert!(!sync_doc.contains("</SCRIPT>"));
  assert_eq!(sync_doc.matches("</script>").count(), 3);

  // 2. OOO streaming emits inline bootstrap before external scripts in the initial shell chunk.
  let (release_ooo, wait_ooo) = make_gate();
  let mut ooo_stream = render_stream_with_options(
    body_doc([suspense("fb", async move {
      wait_ooo.await;
      h("p").text("done")
    })]),
    base_opts().with_streaming_mode(StreamingMode::OutOfOrder),
  );
  let shell = next_ok(&mut ooo_stream).await;
  assert!(shell.contains(&format!("{expected_inline}{expected_ext}")) && !shell.contains("</body></html>"), "ooo shell: {shell}");
  release_ooo();
  let rest = drain_to_string(ooo_stream).await;
  assert!(rest.contains("done") && rest.ends_with("</body></html>") && !rest.contains(escaped_code), "ooo rest: {rest}");

  // 3. InOrder streaming emits inline bootstrap before external scripts in the final chunk before </body></html>.
  let (release_io, wait_io) = make_gate();
  let mut io_stream = render_stream_with_options(
    body_doc([
      h("header").text("top"),
      suspense("fb", async move {
        wait_io.await;
        h("p").text("done-io")
      }),
    ]),
    base_opts().with_streaming_mode(StreamingMode::InOrder),
  );
  let first = next_ok(&mut io_stream).await;
  assert!(first.contains("<header>top</header>") && !first.contains(escaped_code), "io first: {first}");
  release_io();
  let tail = drain_to_string(io_stream).await;
  assert!(tail.contains("<p>done-io</p>") && tail.ends_with(&format!("{expected_inline}{expected_ext}</body></html>")), "io tail: {tail}");

  // 4. Empty Some("") is a no-op: emits no <script> tag and does NOT trigger NoncePolicy::PerRequest errors.
  let empty_opts = RenderOptions::new().with_bootstrap_script_content("");
  let empty_sync = render_to_string_with_options(body_doc([h("p").text("clean")]), &empty_opts).await.expect("empty content must not fail PerRequest");
  assert!(!empty_sync.contains("<script"), "empty content must not emit script: {empty_sync}");
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let out = collect_stream_str(body_doc([h("p").text("clean")]), Some(empty_opts.clone().with_streaming_mode(mode))).await;
    assert!(!out.contains("<script"), "{mode:?} empty content must not emit script: {out}");
  }

  // 5. NoncePolicy::PerRequest rejects non-empty bootstrap_script_content without a valid nonce.
  for bad in [RenderOptions::new().with_bootstrap_script_content("window.x=1;"), RenderOptions::new().with_nonce("bad!").with_bootstrap_script_content("window.x=1;")] {
    assert!(matches!(render_to_string_with_options(body_doc([h("p").text("x")]), &bad).await, Err(SsrError::Deferred(_))));
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let mut s = render_stream_with_options(body_doc([h("p").text("x")]), bad.clone().with_streaming_mode(mode));
      assert!(matches!(s.next().await, Some(Err(SsrError::Deferred(_)))), "{mode:?} must reject missing/invalid nonce");
    }
  }

  // 6. max_output_bytes enforces inline bootstrap script bytes across sync, OOO, and InOrder modes.
  let base_len = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_nonce_opts()).await.expect("base").len();
  let tight = no_nonce_opts().with_max_output_bytes(Some(base_len + 10)).with_bootstrap_script_content("window.__LONG_BOOTSTRAP_PAYLOAD__ = 1234567890;");
  assert!(matches!(render_to_string_with_options(body_doc([h("p").text("ok")]), &tight).await, Err(SsrError::Limit(_))));
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let mut s = render_stream_with_options(body_doc([h("p").text("ok")]), tight.clone().with_streaming_mode(mode));
    assert!(matches!(s.next().await, Some(Err(SsrError::Limit(_)))), "{mode:?} must enforce max_output_bytes for inline bootstrap");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn formatted_closing_tail_splits_scripts_and_ooo_suspense_across_whitespace_case_and_chunks() {
  let long_ws = format!("</body>{}</html>{}", " ".repeat(40), "\n".repeat(32));
  let boot_opts = no_nonce_opts().with_bootstrap_scripts(["/app.js"]).with_bootstrap_modules(["/mod.mjs"]);
  let expected_boot = r#"<script src="/app.js" async></script><script type="module" src="/mod.mjs" async></script>"#;

  // 1. Buffered bootstrap scripts on formatted multi-line, spaced, uppercase, and >64B closing tails.
  for tail in ["</body>\n</html>\n", "</body \t>\r\n</html >  ", "</BODY>\n</HTML>", "</Body >\n  </Html\t>\r\n", long_ws.as_str()] {
    let doc_html = format!("<!DOCTYPE html>\n<html>\n<head></head>\n<body>\n  <p>hi</p>\n{tail}");
    let out = render_to_string_with_options(raw(doc_html), &boot_opts).await.expect("formatted buffered bootstrap");
    assert!(out.ends_with(&format!("{expected_boot}{tail}")), "tail {tail:?}: out={out:?}");
  }

  // 2. Buffered island runtime injection on formatted closing tail.
  let island_tail = "</BODY >\n</HTML>\n";
  let island_doc = fragment([raw("<!DOCTYPE html><html><head></head><body>"), island("Counter", vec![1, 2], Some(ClientDirective::Load), h("button").text("0")), raw("  "), raw(island_tail)]);
  let island_out = render_to_string_with_options(island_doc, &no_nonce_opts()).await.expect("formatted island");
  assert!(island_out.ends_with(island_tail), "island tail must be preserved verbatim: {island_out:?}");
  let tail_pos = island_out.len() - island_tail.len();
  let script_pos = island_out.rfind("</script>").expect("island runtime script");
  assert!(script_pos < tail_pos, "island script must precede closing body/html: {island_out:?}");

  // 3. Malformed closing tags and fragments lacking </body> or </html> keep append-at-end behavior.
  for non_match in ["<html><body><p>x</p></body></html extra>", "<html><body><p>x</p></body x></html>", "<html><body><p>x</p></body>", "<html><body><p>x</p></html>", "<div>fragment only</div>"] {
    let out = render_to_string_with_options(raw(non_match), &boot_opts).await.expect("non-match render");
    assert_eq!(out, format!("{non_match}{expected_boot}"), "non_match {non_match:?}");
  }

  // 4. Out-of-order Suspense streaming (BodyOutput::Single) preserves formatted tails verbatim.
  for tail in ["</body>\n</html>\n", "</body >\r\n</html \t> ", "</BODY></HTML>"] {
    let node = fragment([raw("<!DOCTYPE html><html><head></head><body>"), suspense(h("span").text("loading"), async { h("p").text("resolved") }), raw(tail)]);
    let chunks: Vec<String> = render_stream_with_options(node, boot_opts.clone()).map(|r| r.expect("ooo chunk")).collect().await;
    let joined = chunks.concat();
    assert!(joined.ends_with(tail), "ooo single tail {tail:?}: {joined:?}");
    let body_close_idx = joined.len() - tail.len();
    assert!(joined[..body_close_idx].contains("<template id=\"cordis-c-0\""), "template must precede tail: {joined:?}");
    assert!(joined[..body_close_idx].contains(expected_boot), "bootstrap must precede tail: {joined:?}");
  }

  // 5. Out-of-order Suspense streaming (BodyOutput::Chunks) with closing tail in final chunk AND spanning adjacent chunks.
  let run_chunks_case = |label: &'static str, node: Html, expected_tail: &'static str| {
    let opts = boot_opts.clone();
    async move {
      let prepared = prepare_stream_with_options(node, opts).await.expect("prepare ooo chunks");
      let chunks: Vec<String> = prepared.into_stream().map(|r| r.expect("ooo chunks")).collect().await;
      let joined = chunks.concat();
      assert!(joined.ends_with(expected_tail), "{label}: expected tail {expected_tail:?} in {joined:?}");
      let tail_start = joined.len() - expected_tail.len();
      assert!(joined[..tail_start].contains("<template id=\"cordis-c-") && joined[..tail_start].contains("<p>done</p></template>"), "{label}: template must precede tail: {joined:?}");
      assert!(joined[..tail_start].contains(expected_boot), "{label}: bootstrap must precede tail: {joined:?}");
      assert_eq!(joined.to_ascii_lowercase().matches("</body").count(), 1, "{label}: duplicate </body> in {joined:?}");
      assert_eq!(joined.to_ascii_lowercase().matches("</html").count(), 1, "{label}: duplicate </html> in {joined:?}");
      joined.len()
    }
  };
  let len1 = run_chunks_case(
    "tail in last chunk",
    fragment([raw("<!DOCTYPE html><html><head></head><body>"), blocking(async { h("div").text("blk") }), suspense(h("span").text("fb"), async { h("p").text("done") }), raw("\n</body>\n</html>\n")]),
    "</body>\n</html>\n",
  )
  .await;
  let len2 = run_chunks_case(
    "body and html in separate chunks",
    fragment([
      raw("<!DOCTYPE html><html><head></head><body>"),
      blocking(async { h("div").text("b1") }),
      suspense(h("span").text("fb"), async { h("p").text("done") }),
      raw("</BODY >\n"),
      blocking(async { raw("  </HTML>\n") }),
    ]),
    "</BODY >\n  </HTML>\n",
  )
  .await;
  let _len3 = run_chunks_case(
    "closing body tag split mid-tag across chunks",
    fragment([
      raw("<!DOCTYPE html><html><head></head><body>"),
      suspense(h("span").text("fb"), async { h("p").text("done") }),
      blocking(async { raw("</bo") }),
      blocking(async { raw("dy>\r\n</html>") }),
    ]),
    "</body>\r\n</html>",
  )
  .await;
  assert!(len1 > 0 && len2 > 0);
}

#[test]
fn nonce_generator_option_and_cross_target_try_for_request() {
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  {
    let n1 = try_generate_csp_nonce().expect("nonce 1");
    let n2 = try_generate_csp_nonce().expect("nonce 2");
    assert_eq!(n1.len(), 22);
    assert_eq!(n2.len(), 22);
    assert_ne!(n1, n2);
  }

  #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
  {
    assert!(matches!(cordis_ssr::try_generate_csp_nonce(), Err(SsrError::Deferred(_))));
    assert!(matches!(RenderOptions::new().try_for_request(), Err(SsrError::Deferred(_))));
    let fallback = RenderOptions::new().for_request();
    assert_eq!(fallback.nonce, None);
    let (_, headers) = collect_headers_via(|s| fallback.apply_response_headers_to(s));
    assert!(
      headers.contains(&("content-security-policy".into(), "script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'".into())),
      "for_request fail-closed must emit script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none', got: {headers:?}"
    );
  }

  let counter = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&counter);
  let opts = RenderOptions::new().with_nonce_generator(move || {
    let id = c.fetch_add(1, Ordering::SeqCst);
    Ok(format!("customNonce_{id:04}"))
  });
  assert!(format!("{opts:?}").contains("nonce_generator: Some(\"<fn>\")"));
  let r1 = opts.try_for_request().expect("custom r1");
  let r2 = opts.try_for_request().expect("custom r2");
  assert_eq!(r1.nonce.as_deref(), Some("customNonce_0000"));
  assert_eq!(r2.nonce.as_deref(), Some("customNonce_0001"));

  // Disabled policy skips custom generator and sets nonce = None.
  let disabled = opts.clone().with_nonce_policy(NoncePolicy::Disabled);
  let calls_before = counter.load(Ordering::SeqCst);
  let rd = disabled.try_for_request().expect("disabled");
  assert_eq!(rd.nonce, None);
  assert_eq!(counter.load(Ordering::SeqCst), calls_before);

  // Empty, invalid, or failing custom generator must fail closed.
  for bad in ["", "bad nonce!", "abc;def"] {
    let bad_opts = RenderOptions::new().with_nonce_generator(move || Ok(bad.to_owned()));
    assert!(matches!(bad_opts.try_for_request(), Err(SsrError::Deferred(_))), "must reject {bad:?}");
  }
  let err_opts = RenderOptions::new().with_nonce_generator(|| Err(SsrError::Deferred("rng offline".into())));
  assert!(matches!(err_opts.try_for_request(), Err(SsrError::Deferred(ref m)) if m.contains("rng offline")));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_template_scan_consecutive_slashes_and_attr_whitespace_before_eq() {
  // Even runs of `/` (`<desc//>`, `<svg//>`, `<annotation-xml ...//>`) must be treated as self-closing
  // under WHATWG HTML5 13.2.5.40 so `<template>` inside foreign content cannot mask a breakout `</template>`.
  for (payload, expected_inner) in [
    ("<svg><desc//><template><div></template>", "<svg><desc//><template><div>&lt;/template>"),
    ("<svg><desc////><template><div></template>", "<svg><desc////><template><div>&lt;/template>"),
    ("<svg//><template><div></template></template>", "<svg//><template><div></template>&lt;/template>"),
    ("<math><annotation-xml encoding=\"text/html\"//><template><div></template>", "<math><annotation-xml encoding=\"text/html\"//><template><div>&lt;/template>"),
    ("<svg><font color=red//><template><div></template></template>", "<svg><font color=red//><template><div></template>&lt;/template>"),
  ] {
    assert_slot_body(raw(payload), expected_inner).await;
  }

  // Repeated whitespace before `=` in `<annotation-xml encoding  ="text/html">` must preserve
  // `capture_val` so the HTML integration point is entered and the inner `<template>` balances properly,
  // while an extra `</template>` is still escaped.
  for payload in [
    "<math><annotation-xml encoding  =\"text/html\"><template><div></template></template>", "<math><annotation-xml encoding   =   \"text/html\"><template><div></template></template>",
    "<math><annotation-xml encoding  =  text/html><template><div></template></template>", "<math><annotation-xml encoding\t\n=\"application/xhtml+xml\"><template><div></template></template>",
  ] {
    let expected = payload.replacen("</template></template>", "</template>&lt;/template>", 1);
    assert_slot_body(raw(payload), &expected).await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn prepare_stream_blocking_waves_preserve_rawtext_depth_for_nested_suspense() {
  for tag in ["textarea", "title", "script", "style"] {
    // Single-wave Html::Blocking resolving to Html::Suspense inside rawtext/RCDATA
    let single = if tag == "title" {
      doc([h(tag).child(blocking(async { suspense("raw-fb", async { Html::from("resolved") }) }))], [h("p").text("body")])
    } else {
      body_doc([h(tag).child(blocking(async { suspense("raw-fb", async { Html::from("resolved") }) }))])
    };
    let prepared = prepare_stream_with_options(single, no_nonce_opts()).await.expect("prepare single");
    let mut out = String::new();
    drain_stream(&mut prepared.into_stream(), &mut out).await;
    assert!(out.contains(&format!("<{tag}>raw-fb</{tag}>")), "expected inline fallback inside <{tag}>, got: {out}");
    for forbidden in ["cordis-s-", "cordis-c-", "<template", "<!--/cordis-s-", "$cordisRC"] {
      assert!(!out.contains(forbidden), "unexpected OOO marker {forbidden:?} inside <{tag}> after blocking wave: {out}");
    }

    // Multi-wave Html::Blocking resolving to nested Html::Suspense inside rawtext/RCDATA
    let multi = if tag == "title" {
      doc([h(tag).child(blocking(async { blocking(async { suspense("wave2-fb", async { Html::from("resolved") }) }) }))], [h("p").text("body")])
    } else {
      body_doc([h(tag).child(blocking(async { blocking(async { suspense("wave2-fb", async { Html::from("resolved") }) }) }))])
    };
    let prepared = prepare_stream_with_options(multi, no_nonce_opts()).await.expect("prepare multi");
    let mut out = String::new();
    drain_stream(&mut prepared.into_stream(), &mut out).await;
    assert!(out.contains(&format!("<{tag}>wave2-fb</{tag}>")), "expected inline fallback inside <{tag}> after multi-wave blocking, got: {out}");
    for forbidden in ["cordis-s-", "cordis-c-", "<template", "<!--/cordis-s-", "$cordisRC"] {
      assert!(!out.contains(forbidden), "unexpected OOO marker {forbidden:?} inside <{tag}> after multi-wave blocking: {out}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_timeout_duration_max_does_not_panic() {
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let max_opts = RenderOptions::new()
      .with_nonce_policy(NoncePolicy::Disabled)
      .with_streaming_mode(mode)
      .with_render_timeout(Some(Duration::MAX))
      .with_boundary_timeout(Some(Duration::MAX))
      .with_shell_timeout(Some(Duration::MAX));

    // render_stream_with_options
    let s = render_stream_with_options(body_doc([suspense("fb", async { h("p").text("stream-ok") })]), max_opts.clone());
    let mut out = String::new();
    drain_stream(&mut { s }, &mut out).await;
    assert!(out.contains("stream-ok"), "render_stream_with_options({mode:?}) failed: {out}");

    // prepare_stream_with_options
    let prep = prepare_stream_with_options(body_doc([blocking(async { h("div").text("blk-ok") }), suspense("fb", async { h("p").text("prep-ok") })]), max_opts.clone())
      .await
      .expect("prepare_stream with Duration::MAX");
    let mut prep_out = String::new();
    drain_stream(&mut prep.into_stream(), &mut prep_out).await;
    assert!(prep_out.contains("blk-ok") && prep_out.contains("prep-ok"), "prepare_stream({mode:?}) failed: {prep_out}");

    // render_to_string_with_options
    let rendered = render_to_string_with_options(body_doc([suspense("fb", async { h("span").text("str-ok") })]), &max_opts).await.expect("render_to_string with Duration::MAX");
    assert!(rendered.contains("str-ok"), "render_to_string({mode:?}) failed: {rendered}");
  }
}

#[test]
fn render_options_enum_deserialize_aliases_and_has_bootstrap() {
  for (raw, expected) in [
    ("\"per_request\"", NoncePolicy::PerRequest),
    ("\"per-request\"", NoncePolicy::PerRequest),
    ("\"perrequest\"", NoncePolicy::PerRequest),
    ("\"PerRequest\"", NoncePolicy::PerRequest),
    ("\"disabled\"", NoncePolicy::Disabled),
    ("\"none\"", NoncePolicy::Disabled),
    ("\"Disabled\"", NoncePolicy::Disabled),
  ] {
    assert_eq!(serde_json::from_str::<NoncePolicy>(raw).expect(raw), expected);
  }
  let err = serde_json::from_str::<NoncePolicy>("\"invalid\"").unwrap_err();
  assert!(err.to_string().contains("invalid"), "unexpected NoncePolicy error: {err}");

  for (raw, expected) in [("\"fallback\"", ErrorMode::Fallback), ("\"Fallback\"", ErrorMode::Fallback), ("\"strict\"", ErrorMode::Strict), ("\"Strict\"", ErrorMode::Strict)] {
    assert_eq!(serde_json::from_str::<ErrorMode>(raw).expect(raw), expected);
  }
  let err = serde_json::from_str::<ErrorMode>("\"invalid\"").unwrap_err();
  assert!(err.to_string().contains("invalid"), "unexpected ErrorMode error: {err}");

  for (raw, expected) in [
    ("\"out_of_order\"", StreamingMode::OutOfOrder),
    ("\"out-of-order\"", StreamingMode::OutOfOrder),
    ("\"outoforder\"", StreamingMode::OutOfOrder),
    ("\"OutOfOrder\"", StreamingMode::OutOfOrder),
    ("\"in_order\"", StreamingMode::InOrder),
    ("\"in-order\"", StreamingMode::InOrder),
    ("\"inorder\"", StreamingMode::InOrder),
    ("\"InOrder\"", StreamingMode::InOrder),
  ] {
    assert_eq!(serde_json::from_str::<StreamingMode>(raw).expect(raw), expected);
  }
  let err = serde_json::from_str::<StreamingMode>("\"invalid\"").unwrap_err();
  assert!(err.to_string().contains("invalid"), "unexpected StreamingMode error: {err}");

  assert!(!RenderOptions::new().has_bootstrap());
  assert!(!RenderOptions::new().with_bootstrap_script_content("").has_bootstrap());
  assert!(RenderOptions::new().with_bootstrap_script_content("console.log(1)").has_bootstrap());
  assert!(RenderOptions::new().with_bootstrap_scripts(["/app.js"]).has_bootstrap());
  assert!(RenderOptions::new().with_bootstrap_modules(["/app.mjs"]).has_bootstrap());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn concurrent_boundaries_poll_linearly_across_ooo_in_order_and_blocking() {
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::atomic::AtomicBool;
  use std::task::{Context, Poll, Waker};
  use tokio::sync::Notify;

  struct CountingGate {
    ready: AtomicBool,
    polled_pending: AtomicBool,
    waker: Mutex<Option<Waker>>,
    polls: Arc<AtomicUsize>,
    pending: Arc<AtomicUsize>,
    target: usize,
    all_pending: Arc<Notify>,
    resolved: Notify,
  }
  impl CountingGate {
    fn new(polls: Arc<AtomicUsize>, pending: Arc<AtomicUsize>, target: usize, all_pending: Arc<Notify>) -> Arc<Self> {
      Arc::new(Self { ready: AtomicBool::new(false), polled_pending: AtomicBool::new(false), waker: Mutex::new(None), polls, pending, target, all_pending, resolved: Notify::new() })
    }
    fn open(&self) {
      self.ready.store(true, Ordering::Release);
      if let Some(w) = self.waker.lock().expect("waker lock").take() {
        w.wake();
      }
    }
  }
  struct GateFuture(Arc<CountingGate>, usize);
  impl Future for GateFuture {
    type Output = Html;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      self.0.polls.fetch_add(1, Ordering::Relaxed);
      if self.0.ready.load(Ordering::Acquire) {
        self.0.resolved.notify_one();
        return Poll::Ready(h("div").text(format!("boundary-{}", self.1)));
      }
      *self.0.waker.lock().expect("waker lock") = Some(cx.waker().clone());
      if self.0.ready.load(Ordering::Acquire) {
        self.0.resolved.notify_one();
        return Poll::Ready(h("div").text(format!("boundary-{}", self.1)));
      }
      if !self.0.polled_pending.swap(true, Ordering::AcqRel) && self.0.pending.fetch_add(1, Ordering::AcqRel) + 1 == self.0.target {
        self.0.all_pending.notify_one();
      }
      Poll::Pending
    }
  }

  for mode in ["ooo", "in_order", "blocking"] {
    for m in [1usize, 16, 64, 65] {
      let polls = Arc::new(AtomicUsize::new(0));
      let pending = Arc::new(AtomicUsize::new(0));
      let all_pending = Arc::new(Notify::new());
      let gates: Vec<Arc<CountingGate>> = (0..m).map(|_| CountingGate::new(Arc::clone(&polls), Arc::clone(&pending), m, Arc::clone(&all_pending))).collect();
      let ctrl = AbortController::new();
      let mut ropts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ctrl.signal());
      if mode == "in_order" {
        ropts = ropts.with_streaming_mode(StreamingMode::InOrder);
      } else {
        ropts = ropts.with_streaming_mode(StreamingMode::OutOfOrder);
      }

      let nodes: Vec<Html> = gates
        .iter()
        .enumerate()
        .map(|(i, g)| {
          let fut = GateFuture(Arc::clone(g), i);
          if mode == "blocking" { blocking(fut) } else { suspense(h("span").text("loading"), fut) }
        })
        .collect();
      let page = body_doc(nodes);

      let driver = tokio::spawn(async move {
        all_pending.notified().await;
        for g in gates.into_iter().rev() {
          g.open();
          g.resolved.notified().await;
        }
      });

      let html = if mode == "blocking" {
        let prep = prepare_stream_with_options(page, ropts).await.expect("prepare blocking stream");
        drain_to_string(prep.into_stream()).await
      } else {
        drain_to_string(render_stream_with_options(page, ropts)).await
      };
      driver.await.expect("driver task");

      let total_polls = polls.load(Ordering::Relaxed);
      assert_eq!(total_polls, 2 * m, "expected O(M) = 2*{m} polls for mode={mode}, M={m}, got {total_polls}");
      for i in 0..m {
        assert!(html.contains(&format!("boundary-{i}")), "missing boundary-{i} in mode={mode}, M={m}");
      }
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bootstrap_script_content_escapes_html5_comment_double_escaped_breakout() {
  // HTML5 13.2.5.17-29: `<!--` enters script data escaped state and `<script` then enters
  // double-escaped state so a real `</script>` fails to close the inline script tag.
  let payload = r#"window.__BOOT__ = "<!--<script>alert(1)</script><SCRIPT>x</SCRIPT><!---->";"#;
  let expected = r#"window.__BOOT__ = "<\!--<script>alert(1)<\/script><SCRIPT>x<\/SCRIPT><\!---->";"#;
  let expected_tag = format!(r#"<script nonce="bootNonce42">{expected}</script>"#);

  let opts = RenderOptions::new().with_nonce("bootNonce42").with_bootstrap_script_content(payload).with_bootstrap_scripts(["/app.js"]);

  let sync_out = render_to_string_with_options(body_doc([h("p").text("ok")]), &opts).await.expect("sync bootstrap");
  assert!(sync_out.contains(&expected_tag), "sync_out: {sync_out}");
  assert!(!sync_out.contains("<!--"), "unescaped <!-- in sync_out: {sync_out}");
  assert_eq!(sync_out.matches("</script>").count(), 2, "sync_out: {sync_out}");

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let out = collect_stream_str(body_doc([h("p").text("ok")]), Some(opts.clone().with_streaming_mode(mode))).await;
    assert!(out.contains(&expected_tag), "{mode:?} out: {out}");
    assert!(!out.contains("<!--"), "unescaped <!-- in {mode:?} out: {out}");
    assert_eq!(out.matches("</script>").count(), 2, "{mode:?} out: {out}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn immediate_abort_cancels_and_drops_in_flight_boundaries_in_all_modes() {
  struct DropGuard(Arc<AtomicUsize>);
  impl Drop for DropGuard {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  for mode in ["ooo", "in_order", "blocking"] {
    for m in [1usize, 16] {
      let dropped = Arc::new(AtomicUsize::new(0));
      let ctrl = AbortController::new();
      let mut ropts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ctrl.signal());
      if mode == "in_order" {
        ropts = ropts.with_streaming_mode(StreamingMode::InOrder);
      } else {
        ropts = ropts.with_streaming_mode(StreamingMode::OutOfOrder);
      }

      let nodes: Vec<Html> = (0..m)
        .map(|_| {
          let guard = DropGuard(Arc::clone(&dropped));
          let fut = async move {
            let _keep = guard;
            std::future::pending::<Html>().await
          };
          if mode == "blocking" { blocking(fut) } else { suspense(h("span").text("pending"), fut) }
        })
        .collect();
      let page = body_doc(nodes);

      let abort_ctrl = ctrl.clone();
      let aborter = tokio::spawn(async move {
        tokio::task::yield_now().await;
        abort_ctrl.abort();
      });

      if mode == "blocking" {
        let err = prepare_stream_with_options(page, ropts).await.err().expect("blocking abort error");
        assert!(matches!(err, SsrError::Aborted), "expected Aborted for blocking M={m}, got {err:?}");
      } else {
        let mut stream = render_stream_with_options(page, ropts);
        let shell = next_ok(&mut stream).await;
        if mode == "ooo" {
          assert!(shell.contains("pending"));
        } else {
          assert!(shell.contains("<body>"));
        }
        let err = next_err(&mut stream).await;
        assert!(matches!(err, SsrError::Aborted), "expected Aborted for {mode} M={m}, got {err:?}");
        assert!(stream.next().await.is_none(), "stream must terminate after abort");
      }
      aborter.await.expect("aborter task");
      assert_eq!(dropped.load(Ordering::SeqCst), m, "all {m} in-flight futures must be dropped on abort in {mode}");
    }
  }

  // Standalone RenderOptions::await_boundary and RenderHead::collect_async_with_options still honor AbortSignal
  let ctrl = AbortController::new();
  let ropts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ctrl.signal());
  let abort_ctrl = ctrl.clone();
  let aborter = tokio::spawn(async move {
    tokio::task::yield_now().await;
    abort_ctrl.abort();
  });
  let err = ropts.await_boundary(std::future::pending::<Result<Html, SsrError>>()).await.err().expect("await_boundary abort");
  assert!(matches!(err, SsrError::Aborted));
  aborter.await.expect("aborter");

  let ctrl2 = AbortController::new();
  let ropts2 = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ctrl2.signal());
  let mut head = RenderHead::new();
  head.register_async_fn(|_| async { std::future::pending::<Vec<Html>>().await });
  let abort_ctrl2 = ctrl2.clone();
  let aborter2 = tokio::spawn(async move {
    tokio::task::yield_now().await;
    abort_ctrl2.abort();
  });
  let err2 = head.collect_async_with_options(&PageInfo::new("/", "t"), &ropts2).await.err().expect("head abort");
  assert!(matches!(err2, SsrError::Aborted));
  aborter2.await.expect("aborter2");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn abort_registration_waker_migration_and_cached_waker_wakes_promptly() {
  use std::future::Future;
  use std::pin::pin;
  use std::task::{Context, Poll, Wake, Waker};

  struct CountWake(AtomicUsize);
  impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // 1. AbortSignal::cancelled() migrated from Waker A to Waker B, then re-polled with Waker B (cached fast path)
  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  let mut fut = pin!(sig.cancelled());

  let wake_a = Arc::new(CountWake(AtomicUsize::new(0)));
  let waker_a = Waker::from(Arc::clone(&wake_a));
  let mut cx_a = Context::from_waker(&waker_a);
  assert!(matches!(fut.as_mut().poll(&mut cx_a), Poll::Pending));
  // Re-poll with same Waker A (cached fast path)
  assert!(matches!(fut.as_mut().poll(&mut cx_a), Poll::Pending));

  let wake_b = Arc::new(CountWake(AtomicUsize::new(0)));
  let waker_b = Waker::from(Arc::clone(&wake_b));
  let mut cx_b = Context::from_waker(&waker_b);
  // Migrate to Waker B, then re-poll with Waker B (cached fast path)
  assert!(matches!(fut.as_mut().poll(&mut cx_b), Poll::Pending));
  assert!(matches!(fut.as_mut().poll(&mut cx_b), Poll::Pending));

  ctrl.abort();
  assert_eq!(wake_a.0.load(Ordering::SeqCst), 0, "old waker A must not be woken after migration");
  assert_eq!(wake_b.0.load(Ordering::SeqCst), 1, "new waker B must be woken on abort");
  assert!(matches!(fut.as_mut().poll(&mut cx_b), Poll::Ready(())));

  // 2. Streaming HtmlStream migrated across Wakers before abort
  let ctrl2 = AbortController::new();
  let ropts2 = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_abort_signal(ctrl2.signal());
  let mut stream = render_stream_with_options(body_doc([suspense(h("span").text("wait"), std::future::pending::<Html>())]), ropts2);
  let _shell = next_ok(&mut stream).await;

  let wake_s1 = Arc::new(CountWake(AtomicUsize::new(0)));
  let waker_s1 = Waker::from(Arc::clone(&wake_s1));
  let mut cx_s1 = Context::from_waker(&waker_s1);
  assert!(matches!(stream.as_mut().poll_next(&mut cx_s1), Poll::Pending));

  let wake_s2 = Arc::new(CountWake(AtomicUsize::new(0)));
  let waker_s2 = Waker::from(Arc::clone(&wake_s2));
  let mut cx_s2 = Context::from_waker(&waker_s2);
  assert!(matches!(stream.as_mut().poll_next(&mut cx_s2), Poll::Pending));
  assert!(matches!(stream.as_mut().poll_next(&mut cx_s2), Poll::Pending));

  ctrl2.abort();
  assert_eq!(wake_s1.0.load(Ordering::SeqCst), 0, "old stream waker must not be woken");
  assert_eq!(wake_s2.0.load(Ordering::SeqCst), 1, "migrated stream waker must be woken on abort");
  assert!(matches!(stream.as_mut().poll_next(&mut cx_s2), Poll::Ready(Some(Err(SsrError::Aborted)))));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_to_string_mid_render_abort_cancels_body_and_head_boundaries() {
  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // 1. Async body boundaries: mid-render abort in Fallback and Strict drops in-flight futures and invokes on_error once.
  for err_mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let ctrl = AbortController::new();
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(Vec::<SsrError>::new()));
    let obs_clone = Arc::clone(&observed);
    let ropts = RenderOptions::new()
      .with_nonce_policy(NoncePolicy::Disabled)
      .with_error_mode(err_mode)
      .with_abort_signal(ctrl.signal())
      .with_on_error(move |e| obs_clone.lock().expect("obs lock").push(e.clone()));

    let (g1, g2) = (DropCounter(Arc::clone(&drops)), DropCounter(Arc::clone(&drops)));
    let page = body_doc([
      h("h1").text("Shell"),
      suspense("loading-1", async move {
        let _guard = g1;
        std::future::pending::<Html>().await
      }),
      suspense("loading-2", async move {
        let _guard = g2;
        std::future::pending::<Html>().await
      }),
    ]);

    let abort_ctrl = ctrl.clone();
    let (res, _) = futures_util::future::join(render_to_string_with_options(page, &ropts), async move {
      tokio::task::yield_now().await;
      abort_ctrl.abort();
    })
    .await;
    assert_eq!(res, Err(SsrError::Aborted), "body mid-render abort must return Aborted ({err_mode:?})");
    assert_eq!(drops.load(Ordering::SeqCst), 2, "all in-flight body futures must drop ({err_mode:?})");
    assert_eq!(*observed.lock().expect("obs lock"), vec![SsrError::Aborted]);
  }

  // 2. Async head boundaries: mid-render abort in Fallback and Strict drops in-flight head futures and invokes on_error once.
  for err_mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let ctrl = AbortController::new();
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(Vec::<SsrError>::new()));
    let obs_clone = Arc::clone(&observed);
    let ropts = RenderOptions::new()
      .with_nonce_policy(NoncePolicy::Disabled)
      .with_error_mode(err_mode)
      .with_abort_signal(ctrl.signal())
      .with_on_error(move |e| obs_clone.lock().expect("obs lock").push(e.clone()));

    let guard = DropCounter(Arc::clone(&drops));
    let page = doc(
      [h("title").text("Head")],
      [
        Html::Head(vec![suspense("head-loading", async move {
          let _guard = guard;
          std::future::pending::<Html>().await
        })]),
        h("p").text("sync-body"),
      ],
    );

    let abort_ctrl = ctrl.clone();
    let (res, _) = futures_util::future::join(render_to_string_with_options(page, &ropts), async move {
      tokio::task::yield_now().await;
      abort_ctrl.abort();
    })
    .await;
    assert_eq!(res, Err(SsrError::Aborted), "head mid-render abort must return Aborted ({err_mode:?})");
    assert_eq!(drops.load(Ordering::SeqCst), 1, "in-flight head future must drop ({err_mode:?})");
    assert_eq!(*observed.lock().expect("obs lock"), vec![SsrError::Aborted]);
  }

  // 3. Concurrent abort firing when the final boundary resolves must still return Aborted via top-of-loop check.
  {
    let ctrl = AbortController::new();
    let observed = Arc::new(Mutex::new(Vec::<SsrError>::new()));
    let obs_clone = Arc::clone(&observed);
    let ropts = RenderOptions::new()
      .with_nonce_policy(NoncePolicy::Disabled)
      .with_error_mode(ErrorMode::Fallback)
      .with_abort_signal(ctrl.signal())
      .with_on_error(move |e| obs_clone.lock().expect("obs lock").push(e.clone()));

    let abort_ctrl = ctrl.clone();
    let page = body_doc([suspense("loading", async move {
      tokio::task::yield_now().await;
      abort_ctrl.abort();
      h("p").text("late")
    })]);
    let res = render_to_string_with_options(page, &ropts).await;
    assert_eq!(res, Err(SsrError::Aborted));
    assert_eq!(*observed.lock().expect("obs lock"), vec![SsrError::Aborted]);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ooo_template_scan_foreign_entities_chunk_splits_and_unquoted_lt() {
  // Entity-encoded `annotation-xml` encoding attributes (numeric, hex, zero-padded >24 bytes,
  // missing semicolon, named `&sol;` and `&plus;`) must enter HTML integration point so inner
  // `<template>` tracks depth properly and trailing `</template>` breakout is neutralized.
  for payload in [
    r#"<math><annotation-xml encoding="&#116;ext/html"><template><div></template></template>"#, r#"<math><annotation-xml encoding="&#x74;ext/html"><template><div></template></template>"#,
    r#"<math><annotation-xml encoding="&#000000000000000000000000000116;ext/html"><template><div></template></template>"#,
    r#"<math><annotation-xml encoding="&#116ext/html"><template><div></template></template>"#, r#"<math><annotation-xml encoding="text&sol;html"><template><div></template></template>"#,
    r#"<math><annotation-xml encoding="application&sol;xhtml&plus;xml"><template><div></template></template>"#,
    r#"<math><annotation-xml data-a=<b encoding="text/html"><template><div></template></template>"#, r#"<svg><font data-a=<b color=red><template><div></template></template>"#,
  ] {
    let expected = format!("{}&lt;/template>", &payload[..payload.len() - "</template>".len()]);
    assert_slot_body(raw(payload), &expected).await;
  }

  // Unquoted `<` as part of `encoding=<text/html` does NOT equal `text/html`, so `<template>` stays
  // in foreign MathML and the single `</template>` closes the outer OOO template and must be escaped.
  assert_slot_body(raw("<math><annotation-xml encoding=<text/html><template><div></template>"), "<math><annotation-xml encoding=<text/html><template><div>&lt;/template>").await;

  // Chunk-split streaming entity across multiple `raw()` pieces (each triggers a separate `push_raw`).
  let split_entity = fragment([raw(r#"<math><annotation-xml encoding="&#00000000000000"#), raw(r#"0000000000000116;ext&so"#), raw(r#"l;html"><template><div></template></template>"#)]);
  assert_slot_body(split_entity, r#"<math><annotation-xml encoding="&#000000000000000000000000000116;ext&sol;html"><template><div></template>&lt;/template>"#).await;

  // Incomplete entity at closing quote must flush literally without corrupting tag state.
  let incomplete = fragment([raw(r#"<math><annotation-xml data-x="&amp"#), raw(r#"" encoding="text/html"><template><div></template></template>"#)]);
  assert_slot_body(incomplete, r#"<math><annotation-xml data-x="&amp" encoding="text/html"><template><div></template>&lt;/template>"#).await;
}

#[test]
fn response_meta_redirect_hardening_and_csp_object_base_uri_directives() {
  // Default CSP headers must include object-src 'none' and base-uri 'none'.
  let with_nonce = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg");
  let (_, hdrs_nonce) = collect_headers_via(|s| with_nonce.apply_response_headers_to(s));
  let csp_nonce = hdrs_nonce.iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v.as_str()).expect("csp header");
  assert_eq!(csp_nonce, "script-src 'nonce-dGVzdG5vbmNlMTIzNDU2Nzg' 'strict-dynamic'; style-src 'nonce-dGVzdG5vbmNlMTIzNDU2Nzg' 'self'; object-src 'none'; base-uri 'none'");

  let no_nonce = RenderOptions::new();
  let (_, hdrs_none) = collect_headers_via(|s| no_nonce.apply_response_headers_to(s));
  let csp_none = hdrs_none.iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v.as_str()).expect("csp header");
  assert_eq!(csp_none, "script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'");

  // Custom CSP header is preserved untouched.
  let meta_custom = ResponseMeta::new();
  meta_custom.insert_header("Content-Security-Policy", "default-src 'self'");
  let custom_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg").with_response_meta(meta_custom);
  let (_, hdrs_custom) = collect_headers_via(|s| custom_opts.apply_response_headers_to(s));
  assert_eq!(hdrs_custom.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy")).map(|(_, v)| v.as_str()), Some("default-src 'self'"));

  // ResponseMeta::redirect must reject unsafe URLs and leave status & headers untouched.
  for bad in [
    "", "   ", "\t\r\n ", "//evil.example/phish", " //evil.example/phish", "\\\\evil.example/phish", "/\\evil.example/phish", "\\evil.example/phish", "javascript:alert(1)", "\t\njavascript:alert(1)",
    "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)", "http:evil.example", "https:evil.example", "ftp://evil.example/file", "/ok\r\nX-Evil: 1", "'//attacker.example'",
    "\"//attacker.example\"", "  '//attacker.example' ", "\t\"//attacker.example\"", "'//attacker.example", "\"//attacker.example", "'\\evil.example'", "\"\\\\evil.example\"", "'/\\evil.example'",
    "'javascript:alert(1)'", "\"javascript:alert(1)\"",
  ] {
    let m = ResponseMeta::new();
    m.set_status(200);
    m.insert_header("x-keep", "1");
    m.redirect(302, bad);
    assert_eq!(m.status(), Some(200), "rejected redirect {bad:?} must not overwrite status");
    assert_eq!(m.headers(), vec![("x-keep".into(), "1".into())], "rejected redirect {bad:?} must not set location header");
  }

  // Safe relative paths and http(s):// URLs are allowed (leading ASCII control/space trimmed).
  for (input, expected) in [
    ("/dashboard", "/dashboard"),
    ("  /dashboard?tab=1", "/dashboard?tab=1"),
    ("/login?next=/home;tab=1", "/login?next=/home;tab=1"),
    ("login", "login"),
    ("./profile", "./profile"),
    ("../home", "../home"),
    ("https://example.com/callback?ok=1", "https://example.com/callback?ok=1"),
    ("http://localhost:3000/auth", "http://localhost:3000/auth"),
  ] {
    let m = ResponseMeta::new();
    m.redirect(303, input);
    assert_eq!(m.status(), Some(303), "allowed redirect {input:?} must set status");
    assert_eq!(m.headers(), vec![("location".into(), expected.into())], "allowed redirect {input:?} must set trimmed location");
  }
}

#[cfg(not(target_arch = "wasm32"))]
async fn drain_html_stream(mut s: HtmlStream) -> Result<String, SsrError> {
  use futures_util::StreamExt;
  let mut out = String::new();
  while let Some(chunk) = s.next().await {
    out.push_str(&chunk?);
  }
  Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_prerender_serialize_and_resume_end_to_end() {
  use cordis_ssr::{PostponedSlots, PostponedState, island, postpone, postpone_with_fallback, prerender, prerender_with_options, resume};

  let shell = document(
    "en",
    h("head")
      .child(charset("utf-8"))
      .child(title("PPR Shop"))
      .child(h("style").text("body{margin:0}"))
      .child(h("script").text("window.__BOOT__=1;"))
      .child(h("link").attr("rel", "stylesheet").attr("href", "/static.css")),
    h("body")
      .child(html_attrs().attr("data-ppr", "1"))
      .child(body_attrs().attr("class", "shell"))
      .child(head([meta("description", "Static shell desc"), h("link").attr("rel", "preload").attr("href", "/hero.webp").attr("as", "image")]))
      .child(blocking(async { h("header").text("Static Catalog Header") }))
      .child(suspense(h("div").text("loading-static"), async { h("section").text("Prerendered Static Section") }))
      .child(island("StaticIsland", br#"{"s":1}"#.to_vec(), None, h("div").text("static-island")))
      .child(postpone("cart", h("div").attr("class", "skel").text("Loading cart...")))
      .child(postpone_with_fallback("recs", h("div").text("Loading recs..."), Some(h("div").attr("class", "err").text("Recs unavailable")))),
  );

  // Prerender shell.
  let state = prerender(shell).await.expect("prerender must succeed");
  assert_eq!(state.slots().len(), 2);
  assert_eq!(state.slots()[0].key(), "cart");
  assert_eq!(state.slots()[1].key(), "recs");
  assert!(state.prelude().contains("Static Catalog Header"));
  assert!(state.prelude().contains("Prerendered Static Section"));
  assert!(state.prelude().contains(r#"<template id="cordis-s-0" data-cordis-s="0"></template><div class="skel">Loading cart...</div><!--/cordis-s-0-->"#));
  assert!(state.prelude().contains(r#"<template id="cordis-s-1" data-cordis-s="1"></template><div>Loading recs...</div><!--/cordis-s-1-->"#));
  // Prelude must NOT contain swap runtime, island runtime, or stale nonces.
  assert!(!state.prelude().contains("window.$cordisRC"));
  assert!(!state.prelude().contains("nonce=\""));
  assert!(state.has_island());
  assert!(state.link_headers().iter().any(|h| h.contains("/static.css")));
  assert!(state.link_headers().iter().any(|h| h.contains("/hero.webp")));

  // Binary postcard round-trip + O(1) lookup + corrupted/limit rejection.
  let bytes = state.to_bytes().expect("to_bytes");
  let restored = PostponedState::from_bytes(&bytes).expect("from_bytes");
  assert_eq!(restored.slots().len(), 2);
  assert_eq!(restored.slot(0).map(PostponedSlot::key), Some("cart"));
  assert_eq!(restored.slot(1).map(PostponedSlot::key), Some("recs"));
  assert!(restored.slot(2).is_none());
  let idx = restored.build_slot_index();
  assert_eq!(idx.get("cart").copied(), Some(0));
  assert_eq!(idx.get("recs").copied(), Some(1));
  assert!(matches!(PostponedState::from_bytes_with_limit(&bytes, 8), Err(SsrError::Codec(_))), "oversized state must fail limit check");
  assert!(matches!(PostponedState::from_bytes(&[0xff, 0xfe, 0xfd]), Err(SsrError::Codec(_))), "corrupted bytes must fail");

  // Resume #1 with fresh per-request nonce A: nested Suspense, late Head dedup, and dynamic Island.
  let slots1 = PostponedSlots::new()
    .insert("cart", async {
      fragment([
        // Duplicate of static meta description (must be deduplicated) + new meta tag (must be emitted).
        head([meta("description", "Duplicate ignored"), meta("robots", "noindex")]),
        h("div").attr("class", "cart-items").text("3 items"),
        suspense(h("span").text("nested-fb"), async { h("span").text("nested-ok") }),
      ])
    })
    .insert("recs", async { island("DynRecs", br#"{"n":2}"#.to_vec(), None, h("div").text("dynamic-recs")) });

  let nonce_a = "nonceAAAAAAAAAAAAAAAAA";
  let opts_a = RenderOptions::new().with_nonce(nonce_a);
  let html_a = drain_html_stream(resume(&restored, slots1, opts_a)).await.expect("resume A");
  let sk_body_margin = crate::expected_style_key("body{margin:0}");
  assert!(html_a.contains(&format!(r#"<style data-cordis-sk="{sk_body_margin}" nonce="{nonce_a}">body{{margin:0}}</style>"#)));
  assert!(html_a.contains(&format!(r#"<script nonce="{nonce_a}">window.__BOOT__=1;</script>"#)));
  assert!(html_a.contains("window.$cordisRC"), "swap runtime must be emitted at resume");
  assert!(html_a.contains("3 items"));
  assert!(html_a.contains("nested-ok"), "nested suspense inside resumed slot must resolve");
  assert!(html_a.contains("dynamic-recs"), "island inside resumed slot must render");
  assert!(html_a.contains("StaticIsland") && html_a.contains("DynRecs"), "both static and dynamic islands must be present");
  // Late Head dedup: static description preserved, duplicate skipped, new robots tag emitted.
  assert_eq!(html_a.matches(r#"name="description""#).count(), 1, "duplicate late head meta must be deduplicated");
  assert!(html_a.contains(r#"<meta name="robots" content="noindex">"#));

  // Resume #2 on the SAME restored state with fresh per-request nonce B: zero stale nonce A!
  let slots2 = PostponedSlots::new().insert("cart", async { h("div").text("0 items") }).insert("recs", async { h("div").text("none") });
  let nonce_b = "nonceBBBBBBBBBBBBBBBBB";
  let opts_b = RenderOptions::new().with_nonce(nonce_b);
  let html_b = drain_html_stream(resume(&restored, slots2, opts_b)).await.expect("resume B");
  assert!(!html_b.contains(nonce_a), "nonce A must not leak into resume B");
  assert!(html_b.contains(&format!(r#"<style data-cordis-sk="{sk_body_margin}" nonce="{nonce_b}">body{{margin:0}}</style>"#)));
  assert!(html_b.contains(&format!(r#"<script nonce="{nonce_b}">window.__BOOT__=1;</script>"#)));

  // NoncePolicy::PerRequest without a nonce must fail closed at resume time.
  let slots_no_nonce = PostponedSlots::new().insert("cart", async { h("div").text("x") }).insert("recs", async { h("div").text("y") });
  let err = drain_html_stream(resume(&restored, slots_no_nonce, RenderOptions::new())).await;
  assert!(matches!(err, Err(SsrError::Deferred(_))), "resume with PerRequest policy and no nonce must fail closed, got: {err:?}");

  // Missing slot in Strict mode fails with Deferred; in Fallback mode uses per-slot error_fallback.
  let missing_strict = PostponedSlots::new().insert("cart", async { h("div").text("ok") });
  let err_missing = drain_html_stream(resume(&restored, missing_strict, RenderOptions::new().with_nonce(nonce_a).with_error_mode(ErrorMode::Strict))).await;
  assert!(matches!(err_missing, Err(SsrError::Deferred(ref m)) if m.contains("recs")), "expected missing slot error for recs, got: {err_missing:?}");

  let missing_fb = PostponedSlots::new().insert("cart", async { h("div").text("ok") });
  let html_fb =
    drain_html_stream(resume(&restored, missing_fb, RenderOptions::new().with_nonce(nonce_a).with_error_mode(ErrorMode::Fallback))).await.expect("fallback mode should recover missing slot");
  assert!(html_fb.contains("Recs unavailable"), "missing slot in Fallback mode must render per-slot error_fallback");

  // AbortSignal during resume returns Aborted.
  let ctrl = AbortController::new();
  ctrl.abort();
  let slots_abort = PostponedSlots::new().insert("cart", async { h("div").text("ok") }).insert("recs", async { h("div").text("ok") });
  let err_abort = drain_html_stream(resume(&restored, slots_abort, RenderOptions::new().with_nonce(nonce_a).with_abort_signal(ctrl.signal()))).await;
  assert_eq!(err_abort, Err(SsrError::Aborted));

  // max_output_bytes enforced at resume time.
  let slots_big = PostponedSlots::new().insert("cart", async { h("div").text("x".repeat(4096)) }).insert("recs", async { h("div").text("y") });
  let err_limit = drain_html_stream(resume(&restored, slots_big, RenderOptions::new().with_nonce(nonce_a).with_max_output_bytes(Some(512)))).await;
  assert!(matches!(err_limit, Err(SsrError::Limit(_))), "expected Limit error, got: {err_limit:?}");

  // max_suspense_boundaries enforced during prerender_with_options.
  let too_many = body_doc([postpone("a", "fb"), postpone("b", "fb")]);
  let err_b = prerender_with_options(too_many, &RenderOptions::new().with_max_suspense_boundaries(Some(1))).await;
  assert!(matches!(err_b, Err(SsrError::Limit(_))), "expected Limit error, got: {err_b:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn ppr_resume_respects_boundary_timeout() {
  use cordis_ssr::{PostponedSlots, postpone_with_fallback, prerender, resume};
  use std::time::Duration;

  let shell = body_doc([postpone_with_fallback("slow", h("span").text("loading"), Some(h("span").text("timed-out-fallback")))]);
  let state = prerender(shell).await.expect("prerender");

  // Strict mode -> Timeout error.
  let slots_strict = PostponedSlots::new().insert("slow", async { std::future::pending::<Html>().await });
  let opts_strict = RenderOptions::new().with_nonce("nonceTIMEOUT1234567890").with_error_mode(ErrorMode::Strict).with_boundary_timeout(Some(Duration::from_millis(50)));
  let res_strict = drain_html_stream(resume(&state, slots_strict, opts_strict)).await;
  assert!(matches!(res_strict, Err(SsrError::Timeout(_))), "expected Timeout, got: {res_strict:?}");

  // Fallback mode -> emits per-slot error_fallback.
  let slots_fb = PostponedSlots::new().insert("slow", async { std::future::pending::<Html>().await });
  let opts_fb = RenderOptions::new().with_nonce("nonceTIMEOUT1234567890").with_error_mode(ErrorMode::Fallback).with_boundary_timeout(Some(Duration::from_millis(50)));
  let html_fb = drain_html_stream(resume(&state, slots_fb, opts_fb)).await.expect("fallback timeout");
  assert!(html_fb.contains("timed-out-fallback"), "timeout in Fallback mode must emit per-slot error_fallback");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn inflight_small_to_spilled_over_64_boundaries_and_link_header_dedup() {
  // 70 concurrent suspense boundaries exercises the spill past InFlight::Small (cap 64) into FuturesUnordered.
  let boundaries: Vec<Html> = (0..70)
    .map(|i| {
      suspense(h("span").text(format!("fb-{i}")), async move {
        if i % 3 == 0 {
          tokio::task::yield_now().await;
        }
        h("div").attr("data-i", format!("{i}")).text(format!("resolved-{i}"))
      })
    })
    .collect();
  let page = document(
    "en",
    h("head")
      .child(charset("utf-8"))
      .child(title("Spill Test"))
      // Duplicate stylesheet links must produce only one Link header entry.
      .child(h("link").attr("rel", "stylesheet").attr("href", "/dup.css"))
      .child(h("link").attr("rel", "stylesheet").attr("href", "/dup.css"))
      .child(h("link").attr("rel", "modulepreload").attr("href", "/app.js"))
      .child(h("link").attr("rel", "modulepreload").attr("href", "/app.js")),
    h("body").children(boundaries),
  );

  let opts = RenderOptions::new().with_nonce("nonceSPILLTEST12345678").with_streaming_mode(StreamingMode::OutOfOrder);
  let prep = prepare_stream_with_options(page, opts).await.expect("prepare");
  let links = prep.link_headers();
  assert_eq!(links.iter().filter(|h| h.contains("/dup.css")).count(), 1, "duplicate stylesheet Link header must be deduped: {links:?}");
  assert_eq!(links.iter().filter(|h| h.contains("/app.js")).count(), 1, "duplicate modulepreload Link header must be deduped: {links:?}");

  let html = drain_html_stream(prep.into_stream()).await.expect("stream");
  for i in 0..70 {
    assert!(html.contains(&format!("resolved-{i}")), "missing resolved boundary {i}");
  }
}

#[derive(serde::Serialize)]
struct WirePostponedSlot {
  id: u64,
  key: String,
  is_head: bool,
  prelude_span: (usize, usize),
  error_fallback_html: Option<String>,
  error_fallback_nonce_offsets: Vec<usize>,
  error_fallback_has_island: bool,
}

#[derive(serde::Serialize)]
struct WirePostponedState {
  prelude: String,
  tail: Option<String>,
  slots: Vec<WirePostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<u8>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
  identifier_prefix: String,
}

#[test]
fn ppr_from_bytes_rejects_injected_link_headers_and_corrupt_offsets() {
  use cordis_ssr::PostponedState;

  let base = || WirePostponedState {
    prelude: "<script>ok()</script>€".into(),
    tail: None,
    slots: vec![WirePostponedSlot {
      id: 0,
      key: "s".into(),
      is_head: false,
      prelude_span: (8, 21),
      error_fallback_html: Some("<script>fb()</script>€".into()),
      error_fallback_nonce_offsets: vec![7],
      error_fallback_has_island: false,
    }],
    nonce_offsets: vec![7],
    head_keys: Vec::new(),
    has_island: false,
    link_headers: vec!["</app.css>; rel=preload; as=style".into(), "</mod.js>; rel=modulepreload; crossorigin=anonymous".into()],
    emitted_bytes: 24,
    next_id: 1,
    identifier_prefix: String::new(),
  };

  // Sanity check: canonical wire state decodes and validates.
  let ok_bytes = postcard::to_allocvec(&base()).expect("encode");
  let parsed = PostponedState::from_bytes(&ok_bytes).expect("valid wire state must decode");
  assert_eq!(parsed.link_headers().len(), 2);
  assert_eq!(parsed.slots()[0].error_fallback_nonce_offsets(), &[7]);
  assert!(!parsed.slots()[0].error_fallback_has_island());

  // Malicious / invalid Link headers must be rejected with SsrError::Codec.
  let bad_links = [
    "</a.css>; rel=preload; as=style\r\nX-Injected: 1",
    "</a.css>; rel=preload; as=style\nSet-Cookie: a=b",
    "</a.css>; rel=preload; as=style\rX-Bad: 1",
    "</a.css>; rel=preload; as=style\0",
    "</a.css>; rel=preload; as=style\x7f",
    "<https://evil.example/a.css>; rel=preload; as=style",
    "<//evil.example/a.css>; rel=preload; as=style",
    "</a.css>; rel=preload",
    "</a.css>; rel=preload; as=evil",
    "</a.css>; rel=modulepreload; as=script",
    "</a.css>; rel=stylesheet",
    "</a.css>; rel=preload; as=style; crossorigin=evil",
    "</a.css>; rel=preload; as=style; foo=bar",
    "not-a-link-header",
    &format!("</{}>; rel=preload; as=style", "a".repeat(9000)),
  ];
  for bad in bad_links {
    let mut w = base();
    w.link_headers = vec![bad.to_owned()];
    let bytes = postcard::to_allocvec(&w).expect("encode");
    let err = PostponedState::from_bytes(&bytes);
    assert!(matches!(err, Err(SsrError::Codec(_))), "expected Codec error for link header {bad:?}, got {err:?}");
  }

  // Corrupt prelude nonce_offsets: out-of-bounds, non-char-boundary (inside 3-byte '€'), decreasing.
  for bad_offsets in [vec![999], vec![22], vec![7, 3]] {
    let mut w = base();
    w.nonce_offsets = bad_offsets.clone();
    let bytes = postcard::to_allocvec(&w).expect("encode");
    let err = PostponedState::from_bytes(&bytes);
    assert!(matches!(err, Err(SsrError::Codec(_))), "expected Codec error for prelude offsets {bad_offsets:?}, got {err:?}");
  }

  // Corrupt error_fallback_nonce_offsets: out-of-bounds, non-char-boundary, decreasing.
  for bad_offsets in [vec![999], vec![22], vec![7, 3]] {
    let mut w = base();
    w.slots[0].error_fallback_nonce_offsets = bad_offsets.clone();
    let bytes = postcard::to_allocvec(&w).expect("encode");
    let err = PostponedState::from_bytes(&bytes);
    assert!(matches!(err, Err(SsrError::Codec(_))), "expected Codec error for fallback offsets {bad_offsets:?}, got {err:?}");
  }

  // Fallback metadata without error_fallback_html must fail validation.
  let mut w_meta = base();
  w_meta.slots[0].error_fallback_html = None;
  w_meta.slots[0].error_fallback_nonce_offsets = vec![0];
  let err = PostponedState::from_bytes(&postcard::to_allocvec(&w_meta).expect("encode"));
  assert!(matches!(err, Err(SsrError::Codec(_))), "expected Codec error for orphan fallback offsets, got {err:?}");

  let mut w_isl = base();
  w_isl.slots[0].error_fallback_html = None;
  w_isl.slots[0].error_fallback_nonce_offsets = Vec::new();
  w_isl.slots[0].error_fallback_has_island = true;
  let err = PostponedState::from_bytes(&postcard::to_allocvec(&w_isl).expect("encode"));
  assert!(matches!(err, Err(SsrError::Codec(_))), "expected Codec error for orphan fallback island flag, got {err:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_error_fallback_splices_nonces_and_emits_island_runtime() {
  use cordis_ssr::{PostponedSlots, PostponedState, island, postpone_with_fallback, prerender, resume};

  let fb = fragment([h("style").text(".fb{color:red}"), h("script").text("window.__FB__=1;"), island("FallbackWidget", br#"{"ok":true}"#.to_vec(), None, h("div").text("fb-island-body"))]);
  let shell = document("en", h("head").child(title("FB Nonce Test")), h("body").child(postpone_with_fallback("dyn", h("span").text("loading"), Some(fb))));
  let state = prerender(shell).await.expect("prerender");
  assert!(!state.has_island(), "static shell has no island");
  assert!(state.slots()[0].error_fallback_has_island(), "fallback island must be recorded");
  assert_eq!(state.slots()[0].error_fallback_nonce_offsets().len(), 2, "both <style> and <script> offsets must be recorded");

  let restored = PostponedState::from_bytes(&state.to_bytes().expect("to_bytes")).expect("from_bytes");
  let nonce = "nonceFALLBACK123456789";

  // Trigger error fallback in OutOfOrder mode: must splice nonce into fallback tags AND emit ISLAND_RUNTIME_BODY.
  let slots_fail = PostponedSlots::new().try_insert("dyn", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) });
  let html_ooo = drain_html_stream(resume(&restored, slots_fail, RenderOptions::new().with_nonce(nonce).with_error_mode(ErrorMode::Fallback))).await.expect("ooo fallback");
  assert!(html_ooo.contains(&format!(r#"<style nonce="{nonce}">.fb{{color:red}}</style>"#)), "missing style nonce in OOO fallback: {html_ooo}");
  assert!(html_ooo.contains(&format!(r#"<script nonce="{nonce}">window.__FB__=1;</script>"#)), "missing script nonce in OOO fallback: {html_ooo}");
  assert!(html_ooo.contains("FallbackWidget"), "missing fallback island markup");
  assert!(html_ooo.contains("cordis-island"), "missing island custom element");
  assert!(html_ooo.contains("customElements.define"), "ISLAND_RUNTIME_BODY must be emitted when fallback island triggers");

  // Trigger error fallback in InOrder mode (bot): must also splice nonces AND emit ISLAND_RUNTIME_BODY without SWAP_RUNTIME_BODY.
  let slots_fail_io = PostponedSlots::new().try_insert("dyn", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) });
  let html_io = drain_html_stream(resume(&restored, slots_fail_io, RenderOptions::new().with_nonce(nonce).with_error_mode(ErrorMode::Fallback).with_user_agent(Some("Googlebot"))))
    .await
    .expect("in-order fallback");
  assert!(html_io.contains(&format!(r#"<style nonce="{nonce}">.fb{{color:red}}</style>"#)), "missing style nonce in InOrder fallback: {html_io}");
  assert!(html_io.contains(&format!(r#"<script nonce="{nonce}">window.__FB__=1;</script>"#)), "missing script nonce in InOrder fallback: {html_io}");
  assert!(html_io.contains("customElements.define"), "ISLAND_RUNTIME_BODY must be emitted in InOrder fallback");
  assert!(!html_io.contains("window.$cordisRC"), "InOrder bot resume must not emit SWAP_RUNTIME_BODY");

  // When slot succeeds (no fallback), ISLAND_RUNTIME_BODY must NOT be emitted unnecessarily.
  let slots_ok = PostponedSlots::new().insert("dyn", async { h("p").text("healthy") });
  let html_ok = drain_html_stream(resume(&restored, slots_ok, RenderOptions::new().with_nonce(nonce))).await.expect("ok");
  assert!(html_ok.contains("healthy"));
  assert!(!html_ok.contains("customElements.define"), "island runtime must not be emitted when fallback did not trigger");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_resume_honors_in_order_streaming_for_bots() {
  use cordis_ssr::{PostponedSlots, postpone, prerender, resume};

  let shell = document(
    "en",
    h("head").child(title("Bot PPR")).child(h("script").text("window.__HEAD__=1;")),
    h("body")
      .child(h("header").text("Top"))
      .child(postpone("first", h("span").text("loading-1")))
      .child(h("main").text("Middle"))
      .child(postpone("second", h("span").text("loading-2")))
      .child(h("footer").text("Bottom")),
  );
  let state = prerender(shell).await.expect("prerender");
  let nonce = "nonceGOOGLEBOT12345678";

  for opts in [
    RenderOptions::new().with_nonce(nonce).with_user_agent(Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder),
  ] {
    let slots = PostponedSlots::new()
      .insert("first", async {
        tokio::task::yield_now().await;
        h("section").text("Slot-One-Content")
      })
      .insert("second", async { h("section").text("Slot-Two-Content") });
    let html = drain_html_stream(resume(&state, slots, opts)).await.expect("in-order resume");
    assert!(!html.contains("window.$cordisRC"), "InOrder resume must NOT emit SWAP_RUNTIME_BODY: {html}");
    assert!(!html.contains("loading-1") && !html.contains("loading-2"), "InOrder resume must replace loading fallbacks: {html}");
    assert!(!html.contains("data-cordis-s"), "InOrder resume must not leave placeholder templates: {html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">window.__HEAD__=1;</script>"#)), "prelude nonce must be spliced");
    let p_top = html.find("<header>Top</header>").expect("top");
    let p_s1 = html.find("<section>Slot-One-Content</section>").expect("slot 1");
    let p_mid = html.find("<main>Middle</main>").expect("middle");
    let p_s2 = html.find("<section>Slot-Two-Content</section>").expect("slot 2");
    let p_bot = html.find("<footer>Bottom</footer>").expect("bottom");
    assert!(p_top < p_s1 && p_s1 < p_mid && p_mid < p_s2 && p_s2 < p_bot, "slots must appear in exact document order: {html}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave35a_ppr_validate_head_slots_script_free_prepare_resume_prefix_and_in_order_faults() {
  use cordis_ssr::{ErrorMode, PostponedSlots, PostponedState, RenderOptions, SsrError, StreamingMode, postpone, prepare_resume, prerender, resume};
  use std::sync::atomic::{AtomicBool, Ordering};

  let nonce = "nonceWAVE35A12345678";

  // 1. PostponedState::validate: tampered slot.id, duplicate nonce offsets, inflated next_id,
  //    out-of-bounds / non-char-boundary / overlapping prelude_span, nonce offset inside prelude_span.
  #[derive(serde::Serialize)]
  struct BadSlot {
    id: u64,
    key: String,
    is_head: bool,
    prelude_span: (usize, usize),
    error_fallback_html: Option<String>,
    error_fallback_nonce_offsets: Vec<usize>,
    error_fallback_has_island: bool,
  }
  #[derive(serde::Serialize)]
  struct BadState {
    prelude: String,
    nonce_offsets: Vec<usize>,
    slots: Vec<BadSlot>,
    next_id: u64,
    has_island: bool,
    link_headers: Vec<String>,
    identifier_prefix: String,
  }
  let valid_slot = |id: u64, span: (usize, usize)| BadSlot {
    id,
    key: format!("k{id}"),
    is_head: false,
    prelude_span: span,
    error_fallback_html: None,
    error_fallback_nonce_offsets: Vec::new(),
    error_fallback_has_island: false,
  };
  let check_bad = |s: BadState, label: &str| {
    let bytes = postcard::to_allocvec(&s).unwrap();
    let res = PostponedState::from_bytes(&bytes);
    assert!(matches!(res, Err(SsrError::Codec(_))), "{label}: expected Codec error, got {res:?}");
  };
  // Tampered slot.id
  check_bad(
    BadState { prelude: "<p>abcdefghij</p>".into(), nonce_offsets: vec![], slots: vec![valid_slot(1, (3, 13))], next_id: 1, has_island: false, link_headers: vec![], identifier_prefix: String::new() },
    "tampered slot.id",
  );
  // Inflated next_id
  check_bad(
    BadState {
      prelude: "<p>abcdefghij</p>".into(),
      nonce_offsets: vec![],
      slots: vec![valid_slot(0, (3, 13))],
      next_id: 999,
      has_island: false,
      link_headers: vec![],
      identifier_prefix: String::new(),
    },
    "inflated next_id",
  );
  // Duplicate prelude nonce offsets
  check_bad(
    BadState { prelude: "<script>1</script>".into(), nonce_offsets: vec![7, 7], slots: vec![], next_id: 0, has_island: false, link_headers: vec![], identifier_prefix: String::new() },
    "duplicate prelude nonce offsets",
  );
  // Duplicate error fallback nonce offsets
  check_bad(
    BadState {
      prelude: "<p>abcdefghij</p>".into(),
      nonce_offsets: vec![],
      slots: vec![BadSlot {
        id: 0,
        key: "k0".into(),
        is_head: false,
        prelude_span: (3, 13),
        error_fallback_html: Some("<script>1</script>".into()),
        error_fallback_nonce_offsets: vec![7, 7],
        error_fallback_has_island: false,
      }],
      next_id: 1,
      has_island: false,
      link_headers: vec![],
      identifier_prefix: String::new(),
    },
    "duplicate error fallback nonce offsets",
  );
  // Out-of-bounds prelude_span
  check_bad(
    BadState { prelude: "<p>abc</p>".into(), nonce_offsets: vec![], slots: vec![valid_slot(0, (3, 99))], next_id: 1, has_island: false, link_headers: vec![], identifier_prefix: String::new() },
    "oob prelude_span",
  );
  // Non-UTF-8 char boundary prelude_span ("é" is 2 bytes at index 3..5)
  check_bad(
    BadState { prelude: "<p>éabc</p>".into(), nonce_offsets: vec![], slots: vec![valid_slot(0, (4, 7))], next_id: 1, has_island: false, link_headers: vec![], identifier_prefix: String::new() },
    "non-char-boundary prelude_span",
  );
  // Overlapping prelude_span
  check_bad(
    BadState {
      prelude: "<p>0123456789</p>".into(),
      nonce_offsets: vec![],
      slots: vec![valid_slot(0, (3, 10)), valid_slot(1, (8, 13))],
      next_id: 2,
      has_island: false,
      link_headers: vec![],
      identifier_prefix: String::new(),
    },
    "overlapping prelude_span",
  );
  // Nonce offset falling on a prelude_span start or end boundary must be rejected
  for (span, label) in [((10, 21), "nonce on prelude_span start"), ((3, 10), "nonce on prelude_span end")] {
    check_bad(
      BadState {
        prelude: "<p><script>x</script></p>".into(),
        nonce_offsets: vec![10],
        slots: vec![valid_slot(0, span)],
        next_id: 1,
        has_island: false,
        link_headers: vec![],
        identifier_prefix: String::new(),
      },
      label,
    );
  }

  // 2. <head> postponed slots (is_head == true) in PPR prerender + OutOfOrder & InOrder resume.
  let head_shell = document("en", h("head").child(title("HeadPPR")).child(postpone("hslot", h("meta").attr("name", "loading").attr("content", "1"))), h("body").child(h("p").text("body")));
  let head_state = prerender(head_shell).await.expect("head prerender");
  assert_eq!(head_state.slots().len(), 1);
  assert!(head_state.slots()[0].is_head());
  let ooo_head =
    drain_html_stream(resume(&head_state, PostponedSlots::new().insert("hslot", async { h("meta").attr("name", "desc").attr("content", "ready") }), RenderOptions::new().with_nonce(nonce)))
      .await
      .expect("ooo head resume");
  assert!(ooo_head.contains(r#"<meta name="desc" content="ready">"#));
  let io_head = drain_html_stream(resume(
    &head_state,
    PostponedSlots::new().insert("hslot", async { h("meta").attr("name", "desc").attr("content", "ready") }),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder),
  ))
  .await
  .expect("io head resume");
  assert!(io_head.contains(r#"<head><title>HeadPPR</title><meta name="desc" content="ready"></head>"#), "in-order head slot: {io_head}");

  // 3. Zero-slot fast path & script-free PPR resume without CSP nonce.
  let static_shell = document("en", h("head").child(title("Static")), h("body").child(h("p").text("no scripts here")));
  let static_state = prerender(static_shell).await.expect("static prerender");
  assert!(static_state.slots().is_empty());
  let static_html = drain_html_stream(resume(&static_state, PostponedSlots::new(), RenderOptions::new())).await.expect("script-free resume without nonce");
  assert_eq!(static_html, "<!doctype html><html lang=\"en\"><head><title>Static</title></head><body><p>no scripts here</p></body></html>");

  // 4. prepare_resume: Link headers + notify_shell_ready on success, and eager error + notify_shell_error on failure.
  let link_shell =
    document("en", h("head").child(h("link").attr("rel", "preload").attr("href", "/app.css").attr("as", "style")).child(title("LinkPPR")), h("body").child(postpone("main", h("span").text("load"))));
  let link_state = prerender(link_shell).await.expect("link prerender");
  let ready_called = Arc::new(AtomicBool::new(false));
  let ready_cb = Arc::clone(&ready_called);
  let prepared = prepare_resume(
    &link_state,
    PostponedSlots::new().insert("main", async { h("div").text("done") }),
    RenderOptions::new().with_nonce(nonce).with_on_shell_ready(move || ready_cb.store(true, Ordering::SeqCst)),
  )
  .expect("prepare_resume ok");
  assert!(ready_called.load(Ordering::SeqCst), "notify_shell_ready must fire");
  assert!(prepared.link_headers().iter().any(|l| l.contains("/app.css")), "prepare_resume must expose Link headers: {:?}", prepared.link_headers());
  let prep_html = drain_html_stream(prepared.into_stream()).await.expect("prepared stream");
  assert!(prep_html.contains("<div>done</div>"));

  let shell_err_called = Arc::new(AtomicBool::new(false));
  let shell_err_cb = Arc::clone(&shell_err_called);
  let err_prep = prepare_resume(&link_state, PostponedSlots::new(), RenderOptions::new().with_on_shell_error(move |_| shell_err_cb.store(true, Ordering::SeqCst)))
    .err()
    .expect("missing nonce for scripted PPR resume must fail eagerly");
  assert!(matches!(err_prep, SsrError::Deferred(ref msg) if msg.contains("missing CSP nonce")), "missing nonce for scripted PPR resume must fail eagerly with missing CSP nonce, got: {err_prep:?}");
  assert!(shell_err_called.load(Ordering::SeqCst), "notify_shell_error must fire on eager failure");

  // 5. Multi-root identifier_prefix isolation, validation, and PPR conflict rejection.
  for bad_prefix in ["a--b", "has space", "bad/slash", &"a".repeat(65)] {
    let bad_stream = render_stream_with_options(h("p").text("x"), RenderOptions::new().with_nonce(nonce).with_identifier_prefix(bad_prefix));
    let bad_err = drain_html_stream(bad_stream).await;
    assert!(
      matches!(bad_err, Err(SsrError::Deferred(ref msg)) if msg.contains("invalid identifier_prefix")),
      "invalid identifier_prefix {bad_prefix:?} must be rejected with invalid identifier_prefix, got: {bad_err:?}"
    );
  }
  let pref_shell = document("en", h("head").child(title("Pref")), h("body").child(postpone("s", h("span").text("load"))));
  let pref_state = prerender_with_options(pref_shell, &RenderOptions::new().with_identifier_prefix("mfe1_")).await.expect("pref prerender");
  assert_eq!(pref_state.identifier_prefix(), "mfe1_");
  // Resume without prefix inherits "mfe1_"
  let pref_html = drain_html_stream(resume(&pref_state, PostponedSlots::new().insert("s", async { h("b").text("ok") }), RenderOptions::new().with_nonce(nonce))).await.expect("inherit prefix");
  assert!(pref_html.contains("cordis-s-mfe1_0") && pref_html.contains("cordis-c-mfe1_0") && pref_html.contains(r#"$cordisRC(0,"mfe1_")"#), "prefix missing: {pref_html}");
  // Resume with conflicting prefix fails
  let conflict = prepare_resume(&pref_state, PostponedSlots::new().insert("s", async { h("b").text("ok") }), RenderOptions::new().with_nonce(nonce).with_identifier_prefix("mfe2_"))
    .err()
    .expect("conflicting identifier_prefix must fail");
  assert!(
    matches!(conflict, SsrError::Deferred(ref msg) if msg.contains("identifier_prefix conflicts with postponed state")),
    "conflicting identifier_prefix must fail with conflict error, got: {conflict:?}"
  );

  // 6. Foreign-content </template> inside <template><svg><template></template></svg></template>.
  let foreign_html = render_to_string(fragment([raw("<template><svg><template></template></head></svg></template>"), h("div").text("after")])).await;
  assert!(foreign_html.contains("<div>after</div>"), "foreign </template> must not corrupt outer HTML <template>: {foreign_html}");

  // 7. InOrder marker-collision immunity + error/timeout paths.
  let marker_shell = document(
    "en",
    h("head").child(title("Marker")),
    h("body").child(raw("<script>var fake = '<!--$cordis-s-0-->';</script>")).child(raw("<textarea><!--$cordis-s-0--></textarea>")).child(postpone("real", h("span").text("loading"))),
  );
  let marker_state = prerender(marker_shell).await.expect("marker prerender");
  let marker_html = drain_html_stream(resume(
    &marker_state,
    PostponedSlots::new().insert("real", async { h("section").text("REAL_SLOT") }),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder),
  ))
  .await
  .expect("marker-collision in-order resume");
  assert!(marker_html.contains("var fake = '<!--$cordis-s-0-->';"), "script literal marker must remain intact: {marker_html}");
  assert!(marker_html.contains("<section>REAL_SLOT</section>"), "real slot must resolve: {marker_html}");

  // InOrder Strict error & timeout (using tokio::time::pause, zero wall-clock sleep).
  let err_io = drain_html_stream(resume(
    &marker_state,
    PostponedSlots::new().try_insert("real", async { Err::<Html, SsrError>(SsrError::Deferred("io-fail".into())) }),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder).with_error_mode(ErrorMode::Strict),
  ))
  .await;
  assert!(matches!(err_io, Err(SsrError::Deferred(ref msg)) if msg.as_ref() == "io-fail"), "InOrder Strict error must fail stream with Deferred(\"io-fail\"), got: {err_io:?}");

  tokio::time::pause();
  let timeout_io = drain_html_stream(resume(
    &marker_state,
    PostponedSlots::new().insert("real", std::future::pending::<Html>()),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder).with_error_mode(ErrorMode::Strict).with_boundary_timeout(Some(Duration::from_millis(5))),
  ))
  .await;
  assert!(matches!(timeout_io, Err(SsrError::Timeout(_))), "InOrder Strict timeout must fail with Timeout, got: {timeout_io:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_rejects_duplicate_postponed_slot_keys() {
  use cordis_ssr::{PostponedSlots, PostponedState, RenderOptions, SsrError, postpone, prerender, prerender_with_options, resume};

  // 1. Duplicate keys in body rejected by prerender and prerender_with_options.
  let dup_body = document("en", h("head").child(title("Dup")), h("body").child(postpone("dup", h("span").text("a"))).child(postpone("dup", h("span").text("b"))));
  let err_body = prerender(dup_body).await.expect_err("duplicate body keys must fail");
  assert!(matches!(err_body, SsrError::Codec(ref m) if m.contains("dup")), "expected Codec error for dup body key, got: {err_body:?}");

  let dup_body_opts = document("en", h("head").child(title("Dup")), h("body").child(postpone("dup", h("span").text("a"))).child(postpone("dup", h("span").text("b"))));
  let err_opts = prerender_with_options(dup_body_opts, &RenderOptions::new().with_identifier_prefix("p_")).await.expect_err("duplicate body keys with options must fail");
  assert!(matches!(err_opts, SsrError::Codec(ref m) if m.contains("dup")), "expected Codec error for dup body key with options, got: {err_opts:?}");

  // 2. Duplicate keys in <head> rejected.
  let dup_head = document(
    "en",
    h("head").child(title("DupHead")).child(postpone("hk", h("meta").attr("name", "a").attr("content", "1"))).child(postpone("hk", h("meta").attr("name", "b").attr("content", "2"))),
    h("body").child(h("p").text("body")),
  );
  let err_head = prerender(dup_head).await.expect_err("duplicate head keys must fail");
  assert!(matches!(err_head, SsrError::Codec(ref m) if m.contains("hk")), "expected Codec error for dup head key, got: {err_head:?}");

  // 3. Duplicate key spanning body and hoisted <head> rejected.
  let dup_cross =
    document("en", h("head").child(title("Cross")).child(postpone("shared", h("meta").attr("name", "x").attr("content", "1"))), h("body").child(postpone("shared", h("div").text("loading"))));
  let err_cross = prerender(dup_cross).await.expect_err("duplicate body+head key must fail");
  assert!(matches!(err_cross, SsrError::Codec(ref m) if m.contains("shared")), "expected Codec error for cross body/head key, got: {err_cross:?}");

  // 4. Nested postponed slots inside fallback or rawtext flatten without registering a duplicate key.
  let nested_ok = document(
    "en",
    h("head").child(title("Nested")),
    h("body").child(postpone("outer", h("div").child(postpone("outer", h("span").text("inner-fb"))))).child(h("textarea").child(postpone("outer", h("span").text("raw-fb")))),
  );
  let nested_state = prerender(nested_ok).await.expect("nested/rawtext postponed slots must flatten without duplicating keys");
  assert_eq!(nested_state.slots().len(), 1);
  assert_eq!(nested_state.slots()[0].key(), "outer");

  // 5. PostponedState::from_bytes rejects serialized states containing duplicate keys.
  let valid_two = document("en", h("head").child(title("Two")), h("body").child(postpone("key1", h("span").text("1"))).child(postpone("key2", h("span").text("2"))));
  let state_two = prerender(valid_two).await.expect("unique two-slot prerender must succeed");
  let mut bytes = state_two.to_bytes().expect("serialize");
  // Patch the second key "key2" in-place to "key1" (same byte length, preserving postcard framing).
  let needle = b"key2";
  let pos = bytes.windows(needle.len()).position(|w| w == needle).expect("key2 must appear in serialized bytes");
  bytes[pos..pos + needle.len()].copy_from_slice(b"key1");
  let err_decode = PostponedState::from_bytes(&bytes).expect_err("from_bytes must reject duplicate slot keys");
  assert!(matches!(err_decode, SsrError::Codec(ref m) if m.contains("key1")), "expected Codec error on decode, got: {err_decode:?}");

  // 6. Unique multi-slot prerender & resume (body + head) continues to work end-to-end.
  let unique_multi = document(
    "en",
    h("head").child(title("Multi")).child(postpone("head_slot", h("meta").attr("name", "h").attr("content", "0"))),
    h("body").child(postpone("body_a", h("span").text("la"))).child(postpone("body_b", h("span").text("lb"))),
  );
  let multi_state = prerender(unique_multi).await.expect("unique multi-slot prerender");
  assert_eq!(multi_state.slots().len(), 3);
  let html = drain_html_stream(resume(
    &multi_state,
    PostponedSlots::new()
      .insert("head_slot", async { h("meta").attr("name", "h").attr("content", "ready") })
      .insert("body_a", async { h("p").text("ALPHA") })
      .insert("body_b", async { h("p").text("BETA") }),
    RenderOptions::new().with_nonce("n1234567890abcdef"),
  ))
  .await
  .expect("unique multi-slot resume");
  assert!(html.contains(r#"<meta name="h" content="ready">"#) && html.contains("<p>ALPHA</p>") && html.contains("<p>BETA</p>"), "unexpected multi-slot output: {html}");
}

#[derive(serde::Serialize)]
enum WireHeadKey {
  Title,
  Charset,
  Canonical,
  MetaName(String),
  MetaProp(String),
  MetaHttpEquiv(String),
  Stylesheet(String),
  ModulePreload(String),
  Preload((Option<String>, String)),
  #[allow(dead_code)]
  Style(String),
  Preconnect((Option<String>, String)),
  DnsPrefetch(String),
}

#[derive(serde::Serialize)]
struct WireFullPostponedState {
  prelude: String,
  tail: Option<String>,
  slots: Vec<WirePostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<WireHeadKey>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
  identifier_prefix: String,
}

fn wire_state_for_html(prelude: &str, nonce_offsets: Vec<usize>) -> WireFullPostponedState {
  WireFullPostponedState {
    prelude: prelude.into(),
    tail: None,
    slots: Vec::new(),
    nonce_offsets,
    head_keys: Vec::new(),
    has_island: false,
    link_headers: Vec::new(),
    emitted_bytes: prelude.len(),
    next_id: 0,
    identifier_prefix: String::new(),
  }
}

#[test]
fn ppr_signed_envelope_mac_verification_and_key_rotation() {
  use cordis_ssr::{PostponedState, PprKey, PprKeyRing};

  let raw = postcard::to_allocvec(&wire_state_for_html("<script>ok()</script>", vec![7])).expect("encode");
  let state = PostponedState::from_bytes(&raw).expect("valid state");

  let k1 = PprKey::from_bytes([0x11; 32]);
  let k2 = PprKey::from_secret(b"cordis-ppr-rotated-key-v2");
  let k3 = PprKey::from_secret(b"cordis-ppr-rotated-key-v3");
  let unrelated = PprKey::from_bytes([0x99; 32]);

  // Debug output must never leak key material.
  let dbg_key = format!("{k1:?}");
  assert!(dbg_key.contains("REDACTED") && !dbg_key.contains("17"), "key debug leaked bytes: {dbg_key}");
  let ring_rot = PprKeyRing::new(k2.clone()).with_fallback(k1.clone());
  let dbg_ring = format!("{ring_rot:?}");
  assert!(dbg_ring.contains("REDACTED") && dbg_ring.contains("fallbacks: 1"), "ring debug: {dbg_ring}");
  assert_eq!(ring_rot.primary(), &k2);
  assert_eq!(ring_rot.fallbacks().len(), 1);

  // Sign with primary key and verify with single-key ring.
  let signed_k1 = state.to_signed_bytes(&k1).expect("sign k1");
  let ring_k1 = PprKeyRing::from(k1.clone());
  assert_eq!(PostponedState::from_signed_bytes(&signed_k1, &ring_k1).expect("verify k1"), state);

  // Sign via &PprKeyRing (uses primary) and verify.
  let signed_k2 = state.to_signed_bytes(&ring_rot).expect("sign ring primary");
  assert_eq!(PostponedState::from_signed_bytes(&signed_k2, &ring_rot).expect("verify primary"), state);

  // Key rotation: payload signed by old k1 verifies under ring_rot (primary=k2, fallback=k1).
  assert_eq!(PostponedState::from_signed_bytes(&signed_k1, &ring_rot).expect("verify fallback k1"), state);

  // Multiple fallbacks via with_fallbacks.
  let ring_multi = PprKeyRing::new(k3).with_fallbacks([k2, k1]);
  assert_eq!(PostponedState::from_signed_bytes(&signed_k1, &ring_multi).expect("verify multi fallback"), state);
  assert_eq!(PostponedState::from_signed_bytes(&signed_k2, &ring_multi).expect("verify multi fallback 2"), state);

  // Unrelated key must fail closed.
  let ring_bad = PprKeyRing::new(unrelated);
  let err = PostponedState::from_signed_bytes(&signed_k1, &ring_bad);
  assert!(matches!(err, Err(SsrError::Codec(_))), "unrelated key must fail: {err:?}");

  // Tamper version byte.
  let mut bad_ver = signed_k1.clone();
  bad_ver[0] ^= 1;
  assert!(matches!(PostponedState::from_signed_bytes(&bad_ver, &ring_k1), Err(SsrError::Codec(_))));

  // Tamper MAC tag bytes (first, middle, last).
  for idx in [1usize, 16, 32] {
    let mut bad_mac = signed_k1.clone();
    bad_mac[idx] ^= 0x80;
    assert!(matches!(PostponedState::from_signed_bytes(&bad_mac, &ring_k1), Err(SsrError::Codec(_))), "tampered mac byte {idx} must fail");
  }

  // Tamper postcard payload byte and append trailing byte.
  let mut bad_payload = signed_k1.clone();
  let last = bad_payload.len() - 1;
  bad_payload[last] ^= 0x01;
  assert!(matches!(PostponedState::from_signed_bytes(&bad_payload, &ring_k1), Err(SsrError::Codec(_))));
  let mut extended = signed_k1.clone();
  extended.push(0x00);
  assert!(matches!(PostponedState::from_signed_bytes(&extended, &ring_k1), Err(SsrError::Codec(_))));

  // Truncated envelopes.
  for len in [0usize, 1, 32] {
    assert!(matches!(PostponedState::from_signed_bytes(&signed_k1[..len], &ring_k1), Err(SsrError::Codec(_))));
  }

  // MAC verification must fail BEFORE postcard deserialization (garbage payload with bad MAC reports signature error).
  let mut forged = vec![1u8];
  forged.extend_from_slice(&[0xAA; 32]);
  forged.extend_from_slice(&[0xFF; 16]);
  let err = PostponedState::from_signed_bytes(&forged, &ring_k1);
  assert!(matches!(err, Err(SsrError::Codec(ref m)) if m.contains("signature")), "expected signature error before postcard decode, got {err:?}");

  // Explicit size limit enforcement.
  let payload_len = signed_k1.len() - 33;
  assert_eq!(PostponedState::from_signed_bytes_with_limit(&signed_k1, &ring_k1, payload_len).expect("verify at exact limit"), state);
  assert!(matches!(PostponedState::from_signed_bytes_with_limit(&signed_k1, &ring_k1, payload_len - 1), Err(SsrError::Codec(_))));
}

#[test]
fn ppr_validate_nonce_offsets_rejects_forged_html_contexts() {
  use cordis_ssr::PostponedState;

  let assert_prelude_ok = |html: &str, offsets: Vec<usize>, label: &str| {
    let bytes = postcard::to_allocvec(&wire_state_for_html(html, offsets)).expect("encode");
    PostponedState::from_bytes(&bytes).unwrap_or_else(|e| panic!("{label}: expected Ok, got {e:?}"));
  };
  let assert_prelude_err = |html: &str, offsets: Vec<usize>, label: &str| {
    let bytes = postcard::to_allocvec(&wire_state_for_html(html, offsets)).expect("encode");
    let res = PostponedState::from_bytes(&bytes);
    assert!(matches!(res, Err(SsrError::Codec(_))), "{label}: expected Codec error, got {res:?}");
  };
  let assert_fallback_err = |fb_html: &str, fb_offsets: Vec<usize>, label: &str| {
    let mut w = wire_state_for_html("<div>slot</div>", Vec::new());
    w.slots.push(WirePostponedSlot {
      id: 0,
      key: "s".into(),
      is_head: false,
      prelude_span: (5, 9),
      error_fallback_html: Some(fb_html.into()),
      error_fallback_nonce_offsets: fb_offsets,
      error_fallback_has_island: false,
    });
    w.next_id = 1;
    let bytes = postcard::to_allocvec(&w).expect("encode");
    let res = PostponedState::from_bytes(&bytes);
    assert!(matches!(res, Err(SsrError::Codec(_))), "{label} (fallback): expected Codec error, got {res:?}");
  };

  // Valid <script>, <style>, attributes containing '>', <template>, foreign <svg>/<math>, <noscript>, and multiple tags.
  assert_prelude_ok("<script>1</script>", vec![7], "plain script");
  assert_prelude_ok("<style>.a{}</style>", vec![6], "plain style");
  let attr_gt = r#"<SCRIPT type="module" data-x=">">1</SCRIPT>"#;
  assert_prelude_ok(attr_gt, vec![attr_gt.find(">1").unwrap()], "script with > in attr");
  let tmpl = "<template><script>1</script></template>";
  assert_prelude_ok(tmpl, vec![tmpl.find(">1").unwrap()], "script inside template");
  let multi = r#"<style>a{}</style><script src="/a.js"></script>"#;
  assert_prelude_ok(multi, vec![6, multi.find("></script>").unwrap()], "style and script");
  let svg_valid = r#"<svg><script>if (a < b) { const s = "<style>x</style>"; }</script><style>.a{}</style></svg>"#;
  assert_prelude_ok(svg_valid, vec![svg_valid.find(">if").unwrap(), svg_valid.find(">.a").unwrap()], "script and style inside foreign svg");
  let svg_sc_next = "<svg><script/><style>.a{}</style></svg>";
  assert_prelude_ok(svg_sc_next, vec![svg_sc_next.find(">.a").unwrap()], "style after self-closing script inside svg");
  let math_valid = r#"<math><script>if (a < b) { const s = "<style>x</style>"; }</script><style>.m{}</style></math>"#;
  assert_prelude_ok(math_valid, vec![math_valid.find(">if").unwrap(), math_valid.find(">.m").unwrap()], "script and style inside foreign math");
  let math_sc_next = "<math><style/><script>1</script></math>";
  assert_prelude_ok(math_sc_next, vec![math_sc_next.find(">1").unwrap()], "script after self-closing style inside math");
  let noscript_valid = "<noscript><style>.n{}</style><script>1</script></noscript>";
  assert_prelude_ok(noscript_valid, vec![noscript_valid.find(">.n").unwrap(), noscript_valid.find(">1").unwrap()], "style and script inside noscript");

  // Forged / adversarial offsets that MUST be rejected in both prelude and error_fallback_html.
  let attr_val = r#"<script data-x=">">1</script>"#;
  let comment = "<!--<script>evil()</script>-->";
  let raw_script = r#"<script>var s = "<script>x</script>";</script>"#;
  let raw_style = "<style>/* <script> */</style>";
  let textarea = "<textarea><script>x</script></textarea>";
  let title_raw = "<title><script>x</script></title>";
  let xmp = "<xmp><script>x</script></xmp>";
  let noembed = "<noembed><script>x</script></noembed>";
  let noframes = "<noframes><script>x</script></noframes>";
  let iframe = "<iframe><script>x</script></iframe>";
  let plaintext = "<plaintext><script>x</script>";
  let svg_cdata = "<svg><![CDATA[<script>x</script>]]></svg>";
  let svg_sc = "<svg><script/></svg>";
  let math_sc = "<math><style/></math>";
  let svg_nonce = r#"<svg><script nonce="fixed">x</script></svg>"#;
  let math_nonce = r#"<math><style nonce="fixed">.m{}</style></math>"#;
  let noscript_nonce = r#"<noscript><style nonce="fixed">.n{}</style></noscript>"#;
  let svg_raw_script = r#"<svg><script>const s = "<style>x</style>";</script></svg>"#;
  let math_raw_style = "<math><style>/* <script>x</script> */</style></math>";
  let noscript_comment = "<noscript><!--<script>x</script>--></noscript>";
  let noscript_textarea = "<noscript><textarea><script>x</script></textarea></noscript>";
  let img_exfil = r#"<img src="https://evil.example/?x=" alt=">">"#;

  let cases: &[(&str, usize, &str)] = &[
    (attr_val, attr_val.find('>').unwrap(), "gt inside script attribute value"),
    (img_exfil, img_exfil.find('>').unwrap(), "gt inside img attribute value"),
    (img_exfil, img_exfil.len() - 1, "img start tag"),
    ("<div>hello>world</div>", 10, "gt inside text node"),
    ("<div></div>", 4, "div start tag"),
    ("<scripts></scripts>", 8, "non-script prefix tag"),
    ("<script>x</script>", 17, "closing script tag"),
    ("<script/>", 8, "self-closing script"),
    (r#"<script src="/a.js"/>"#, 20, "self-closing script with attr"),
    ("<style/>", 7, "self-closing style"),
    (r#"<script nonce="fixed">x</script>"#, 21, "script with existing nonce"),
    (r#"<script NONCE="fixed">x</script>"#, 21, "script with uppercase NONCE"),
    (r#"<script type="module" nonce="fixed">x</script>"#, 35, "script with nonce after attr"),
    ("<script nonce>x</script>", 13, "script with boolean nonce"),
    ("<script nonce=fixed>x</script>", 19, "script with unquoted nonce"),
    (r#"<style nonce="fixed"></style>"#, 20, "style with existing nonce"),
    (comment, comment.find("evil").unwrap() - 1, "script inside html comment"),
    (raw_script, raw_script.rfind(">x").unwrap(), "script inside script rawtext"),
    (raw_style, raw_style.find(" */").unwrap() - 1, "script inside style rawtext"),
    (textarea, textarea.find(">x").unwrap(), "script inside textarea"),
    (title_raw, title_raw.find(">x").unwrap(), "script inside title"),
    (xmp, xmp.find(">x").unwrap(), "script inside xmp"),
    (noembed, noembed.find(">x").unwrap(), "script inside noembed"),
    (noframes, noframes.find(">x").unwrap(), "script inside noframes"),
    (iframe, iframe.find(">x").unwrap(), "script inside iframe"),
    (plaintext, plaintext.find(">x").unwrap(), "script inside plaintext"),
    (svg_cdata, svg_cdata.find(">x").unwrap(), "script inside svg cdata"),
    (svg_sc, svg_sc.find("/>").unwrap() + 1, "self-closing script inside svg"),
    (math_sc, math_sc.find("/>").unwrap() + 1, "self-closing style inside math"),
    (svg_nonce, svg_nonce.find(">x").unwrap(), "svg script with existing nonce"),
    (math_nonce, math_nonce.find(">.m").unwrap(), "math style with existing nonce"),
    (noscript_nonce, noscript_nonce.find(">.n").unwrap(), "noscript style with existing nonce"),
    (svg_raw_script, svg_raw_script.find(">x").unwrap(), "style inside svg script body"),
    (math_raw_style, math_raw_style.find(">x").unwrap(), "script inside math style body"),
    (noscript_comment, noscript_comment.find(">x").unwrap(), "script inside noscript comment"),
    (noscript_textarea, noscript_textarea.find(">x").unwrap(), "script inside noscript textarea"),
  ];
  for &(html, off, label) in cases {
    assert_prelude_err(html, vec![off], label);
    assert_fallback_err(html, vec![off], label);
  }
}

#[test]
fn ppr_validate_enforces_emitted_bytes_and_head_keys_invariants() {
  use cordis_ssr::{DEFAULT_MAX_HEAD_ELEMENTS, PostponedState};

  // 1. emitted_bytes != prelude.len() must be rejected.
  for bad_len in [0usize, 11, 13, 999] {
    let mut w = wire_state_for_html("<div>x</div>", Vec::new());
    w.emitted_bytes = bad_len;
    let res = PostponedState::from_bytes(&postcard::to_allocvec(&w).expect("encode"));
    assert!(matches!(res, Err(SsrError::Codec(_))), "emitted_bytes={bad_len} must fail: {res:?}");
  }

  // 2. head_keys.len() == DEFAULT_MAX_HEAD_ELEMENTS is accepted; +1 is rejected.
  let mut w_max = wire_state_for_html("<div>x</div>", Vec::new());
  w_max.head_keys = (0..DEFAULT_MAX_HEAD_ELEMENTS).map(|i| WireHeadKey::MetaName(format!("k{i}"))).collect();
  let decoded_max = PostponedState::from_bytes(&postcard::to_allocvec(&w_max).expect("encode")).expect("max head_keys accepted");
  assert_eq!(decoded_max.prelude(), "<div>x</div>");

  w_max.head_keys.push(WireHeadKey::MetaName("overflow".into()));
  let res = PostponedState::from_bytes(&postcard::to_allocvec(&w_max).expect("encode"));
  assert!(matches!(res, Err(SsrError::Codec(_))), "head_keys overflow must fail: {res:?}");

  // 3. Duplicate HeadKey entries must be rejected.
  for dup in [vec![WireHeadKey::Title, WireHeadKey::Title], vec![WireHeadKey::MetaName("description".into()), WireHeadKey::MetaName("description".into())]] {
    let mut w = wire_state_for_html("<div>x</div>", Vec::new());
    w.head_keys = dup;
    let res = PostponedState::from_bytes(&postcard::to_allocvec(&w).expect("encode"));
    assert!(matches!(res, Err(SsrError::Codec(_))), "duplicate head_keys must fail: {res:?}");
  }

  // 4. Non-lowercase MetaName, MetaProp, MetaHttpEquiv, and Preload `as` keys must be rejected.
  let bad_keys = [
    WireHeadKey::MetaName("Viewport".into()),
    WireHeadKey::MetaProp("og:Title".into()),
    WireHeadKey::MetaHttpEquiv("Content-Type".into()),
    WireHeadKey::Preload((Some("Script".into()), "/app.js".into())),
  ];
  for bad in bad_keys {
    let mut w = wire_state_for_html("<div>x</div>", Vec::new());
    w.head_keys = vec![bad];
    let res = PostponedState::from_bytes(&postcard::to_allocvec(&w).expect("encode"));
    assert!(matches!(res, Err(SsrError::Codec(_))), "non-lowercase head_key must fail: {res:?}");
  }

  // 5. Case-sensitive URLs in Stylesheet, ModulePreload, and Preload href remain valid.
  let mut w_ok = wire_state_for_html("<div>x</div>", Vec::new());
  w_ok.head_keys = vec![
    WireHeadKey::Title,
    WireHeadKey::Charset,
    WireHeadKey::Canonical,
    WireHeadKey::MetaName("viewport".into()),
    WireHeadKey::MetaProp("og:title".into()),
    WireHeadKey::MetaHttpEquiv("content-type".into()),
    WireHeadKey::Stylesheet("/App/Main.CSS".into()),
    WireHeadKey::ModulePreload("/Mod/Entry.JS".into()),
    WireHeadKey::Preload((Some("style".into()), "/App/Font.WOFF2".into())),
    WireHeadKey::Preload((None, "/Data/File.JSON".into())),
  ];
  let decoded_ok = PostponedState::from_bytes(&postcard::to_allocvec(&w_ok).expect("encode")).expect("valid head_keys accepted");
  assert_eq!(decoded_ok.prelude(), "<div>x</div>");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_svg_math_and_noscript_nonce_roundtrip_and_resume() {
  use cordis_ssr::{ErrorMode, PostponedSlots, PostponedState, RenderOptions, SsrError, postpone_with_fallback, prerender, resume};

  let fallback = Html::Fragment(vec![
    h("svg").child(h("script").child(raw("window.__svgFb=1;"))),
    h("math").child(h("style").child(raw(".math-fb{color:red}"))),
    h("noscript").child(h("style").child(raw(".noscript-fb{display:block}"))),
  ]);
  let page = document(
    "en",
    h("head").child(title("Foreign Nonce PPR")).child(h("noscript").child(h("style").child(raw(".head-ns{margin:0}")))),
    h("body")
      .child(h("svg").child(h("script").child(raw(r#"if (1 < 2) { const s = "<style>fake</style>"; }"#))).child(h("style").child(raw(".svg-a{fill:none}"))))
      .child(h("math").child(h("script").child(raw("const m = 1 < 2;"))).child(h("style").child(raw(".math-a{color:blue}"))))
      .child(h("noscript").child(h("style").child(raw(".body-ns{color:green}"))).child(h("script").child(raw("window.__ns=1;"))))
      .child(postpone_with_fallback("slot_fb", h("span").text("loading"), Some(fallback))),
  );

  let state = prerender(page).await.expect("prerender with svg/math/noscript tags");
  let bytes = state.to_bytes().expect("serialize PostponedState");
  let decoded = PostponedState::from_bytes(&bytes).expect("PostponedState::from_bytes must accept svg/math/noscript nonce offsets");
  assert_eq!(decoded, state);

  let nonce = "n0nc3_foreign_test_123";
  let slots = PostponedSlots::new().try_insert("slot_fb", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) });
  let html = drain_html_stream(resume(&decoded, slots, RenderOptions::new().with_nonce(nonce).with_error_mode(ErrorMode::Fallback))).await.expect("resume with CSP nonce and error fallback");

  let expected_snippets = [
    format!(r#"<noscript><style nonce="{nonce}">.head-ns{{margin:0}}</style></noscript>"#),
    format!(r#"<svg><script nonce="{nonce}">if (1 < 2) {{ const s = "<style>fake</style>"; }}</script><style nonce="{nonce}">.svg-a{{fill:none}}</style></svg>"#),
    format!(r#"<math><script nonce="{nonce}">const m = 1 < 2;</script><style nonce="{nonce}">.math-a{{color:blue}}</style></math>"#),
    format!(r#"<noscript><style nonce="{nonce}">.body-ns{{color:green}}</style><script nonce="{nonce}">window.__ns=1;</script></noscript>"#),
    format!(r#"<svg><script nonce="{nonce}">window.__svgFb=1;</script></svg>"#),
    format!(r#"<math><style nonce="{nonce}">.math-fb{{color:red}}</style></math>"#),
    format!(r#"<noscript><style nonce="{nonce}">.noscript-fb{{display:block}}</style></noscript>"#),
  ];
  for snippet in &expected_snippets {
    assert!(html.contains(snippet), "missing expected nonce-injected snippet `{snippet}` in:\n{html}");
  }
  assert!(!html.contains(r#"<style nonce="n0nc3_foreign_test_123">fake</style>"#), "string literal inside svg script must not receive a nonce:\n{html}");
}

#[test]
fn find_head_close_preserves_foreign_and_noscript_skipping() {
  use cordis_ssr::__internal::find_head_close;
  let doc_ns = "<head><noscript></head></noscript></head>";
  assert_eq!(find_head_close(doc_ns), Some(doc_ns.rfind("</head>").unwrap()));

  let doc_svg = "<head><svg></head></svg></head>";
  assert_eq!(find_head_close(doc_svg), Some(doc_svg.rfind("</head>").unwrap()));

  let doc_math = "<head><math></head></math></head>";
  assert_eq!(find_head_close(doc_math), Some(doc_math.rfind("</head>").unwrap()));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn rawtext_rcdata_plaintext_and_foreign_nonce_suppression_across_walk_modes() {
  use cordis_ssr::{ErrorMode, PostponedSlots, PostponedState, RenderOptions, SsrError, StreamingMode, postpone_with_fallback, prerender, resume};

  let nonce = "r4wt3xt_n0nc3_t3st_99";
  let make_rawtext_body = || {
    let raw_containers: &[&'static str] = &["textarea", "title", "xmp", "iframe", "noembed", "noframes", "script", "style"];
    let mut nodes: Vec<Html> = raw_containers.iter().map(|&tag| h(tag).child(h("script").text(format!("in_{tag}_s"))).child(h("style").text(format!("in_{tag}_c")))).collect();
    // Positive cases: <noscript>, <svg><title>/<desc>/<foreignObject>, <math><mtext>/<annotation-xml encoding="text/html">
    nodes.push(h("noscript").child(h("style").text(".in-noscript{display:block}")).child(h("script").text("in_noscript_s")));
    nodes.push(
      h("svg")
        .child(h("title").child(h("script").text("in_svg_title")))
        .child(h("desc").child(h("style").text(".in-svg-desc{}")))
        .child(h("foreignObject").child(h("script").text("in_svg_fo")).child(h("textarea").child(h("script").text("in_svg_fo_ta"))))
        .child(h("script").child(h("script").text("in_svg_nested_script")))
        .child(h("style").child(h("style").text("in_svg_nested_style"))),
    );
    nodes.push(
      h("math")
        .child(h("mtext").child(h("script").text("in_math_mtext")).child(h("mglyph").child(h("script").child(h("script").text("in_math_mglyph_nested")))))
        .child(h("annotation-xml").attr("encoding", "text/html").child(h("style").text(".in-math-ann{}")))
        .child(h("script").child(h("script").text("in_math_nested_script")))
        .child(h("style").child(h("style").text("in_math_nested_style"))),
    );
    // Sticky HTML <plaintext>: suppresses both children and all subsequent siblings in the same walk.
    nodes.push(h("plaintext").child(h("script").text("in_plaintext_child")));
    nodes.push(h("script").text("after_plaintext_sibling_s"));
    nodes.push(h("style").text("after_plaintext_sibling_c"));
    Html::Fragment(nodes)
  };

  let assert_nonces = |html: &str, mode_label: &str| {
    // Nested tags inside HTML rawtext/RCDATA/<plaintext> must NEVER receive nonces.
    for tag in ["textarea", "title", "xmp", "iframe", "noembed", "noframes", "script", "style"] {
      assert!(!html.contains(&format!(r#"<script nonce="{nonce}">in_{tag}_s</script>"#)), "{mode_label}: script inside <{tag}> leaked nonce:\n{html}");
      assert!(!html.contains(&format!(r#"<style nonce="{nonce}">in_{tag}_c</style>"#)), "{mode_label}: style inside <{tag}> leaked nonce:\n{html}");
      assert!(html.contains(&format!("<script>in_{tag}_s</script>")), "{mode_label}: missing un-nonced script inside <{tag}>:\n{html}");
      assert!(html.contains(&format!("<style>in_{tag}_c</style>")), "{mode_label}: missing un-nonced style inside <{tag}>:\n{html}");
    }
    // Outer <script> and <style> containers themselves MUST still receive nonces.
    assert!(html.contains(&format!(r#"<script nonce="{nonce}"><script>in_script_s</script><style>in_script_c</style></script>"#)), "{mode_label}: outer html script must be nonced:\n{html}");
    assert!(html.contains(&format!(r#"<style nonce="{nonce}"><script>in_style_s</script><style>in_style_c</style></style>"#)), "{mode_label}: outer html style must be nonced:\n{html}");

    // <noscript> and foreign HTML integration points MUST still receive nonces.
    assert!(
      html.contains(&format!(r#"<noscript><style nonce="{nonce}">.in-noscript{{display:block}}</style><script nonce="{nonce}">in_noscript_s</script></noscript>"#)),
      "{mode_label}: noscript children must be nonced:\n{html}"
    );
    assert!(html.contains(&format!(r#"<title><script nonce="{nonce}">in_svg_title</script></title>"#)), "{mode_label}: svg title script must be nonced:\n{html}");
    assert!(html.contains(&format!(r#"<desc><style nonce="{nonce}">.in-svg-desc{{}}</style></desc>"#)), "{mode_label}: svg desc style must be nonced:\n{html}");
    assert!(
      html.contains(&format!(r#"<foreignObject><script nonce="{nonce}">in_svg_fo</script><textarea><script>in_svg_fo_ta</script></textarea></foreignObject>"#)),
      "{mode_label}: svg foreignObject must nonce direct script but suppress nested textarea:\n{html}"
    );
    assert!(
      html.contains(&format!(r#"<mtext><script nonce="{nonce}">in_math_mtext</script><mglyph><script nonce="{nonce}"><script>in_math_mglyph_nested</script></script></mglyph></mtext>"#)),
      "{mode_label}: math mtext script and mglyph foreign re-entry mismatch:\n{html}"
    );
    assert!(
      html.contains(&format!(r#"<annotation-xml encoding="text/html"><style nonce="{nonce}">.in-math-ann{{}}</style></annotation-xml>"#)),
      "{mode_label}: math annotation-xml style must be nonced:\n{html}"
    );

    // Foreign <script>/<style> only nonce the outer tag, never nested children.
    assert!(html.contains(&format!(r#"<script nonce="{nonce}"><script>in_svg_nested_script</script></script>"#)), "{mode_label}: svg nested script must only nonce outer:\n{html}");
    assert!(html.contains(&format!(r#"<style nonce="{nonce}"><style>in_svg_nested_style</style></style>"#)), "{mode_label}: svg nested style must only nonce outer:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}"><script>in_math_nested_script</script></script>"#)), "{mode_label}: math nested script must only nonce outer:\n{html}");
    assert!(html.contains(&format!(r#"<style nonce="{nonce}"><style>in_math_nested_style</style></style>"#)), "{mode_label}: math nested style must only nonce outer:\n{html}");

    // Sticky HTML <plaintext> suppresses children AND all subsequent siblings.
    assert!(
      html.contains("<plaintext><script>in_plaintext_child</script></plaintext><script>after_plaintext_sibling_s</script><style>after_plaintext_sibling_c</style>"),
      "{mode_label}: sticky plaintext must suppress child and sibling nonces:\n{html}"
    );
    assert!(!html.contains(&format!(r#"<script nonce="{nonce}">in_plaintext_child</script>"#)), "{mode_label}: plaintext child leaked nonce:\n{html}");
    assert!(!html.contains(&format!(r#"<script nonce="{nonce}">after_plaintext_sibling_s</script>"#)), "{mode_label}: sibling after plaintext leaked nonce:\n{html}");
    assert!(!html.contains(&format!(r#"<style nonce="{nonce}">after_plaintext_sibling_c</style>"#)), "{mode_label}: style sibling after plaintext leaked nonce:\n{html}");

    // Hoisted <head> script must NOT be suppressed by sticky <plaintext> in <body>.
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">hoisted_head_ok</script>"#)), "{mode_label}: hoisted head script must still be nonced:\n{html}");
  };

  let make_page = || document("en", h("head").child(title("Rawtext Nonce Test")), h("body").child(head([h("script").text("hoisted_head_ok")])).child(make_rawtext_body()));

  // 1. BufferedWalk (render_to_string_with_options)
  let buf_html = render_to_string_with_options(make_page(), &RenderOptions::new().with_nonce(nonce)).await.expect("buffered render");
  assert_nonces(&buf_html, "BufferedWalk(render_to_string)");

  // 2. BufferedWalk (InOrder streaming)
  let io_html = drain_html_stream(render_stream_with_options(make_page(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder))).await.expect("in-order stream");
  assert_nonces(&io_html, "BufferedWalk(InOrder)");

  // 3. OooWalk (OutOfOrder streaming shell + <noscript> blocks suspense markers)
  let ooo_page = document(
    "en",
    h("head").child(title("OOO Rawtext Nonce Test")),
    h("body").child(head([h("script").text("hoisted_head_ok")])).child(h("noscript").child(suspense(h("span").text("ns_fb"), async { h("span").text("ns_resolved") }))).child(make_rawtext_body()),
  );
  let ooo_html = drain_html_stream(render_stream_with_options(ooo_page, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("ooo stream");
  assert_nonces(&ooo_html, "OooWalk(shell)");
  assert!(ooo_html.contains("<noscript><span>ns_fb</span></noscript>"), "noscript must continue blocking OOO suspense slot markers:\n{ooo_html}");
  assert!(!ooo_html.contains("cordis-s-"), "no OOO suspense slot marker should be emitted inside noscript:\n{ooo_html}");

  // 4. OooWalk inside resolved OOO slot (WithTmpl)
  let ooo_slot_page = document(
    "en",
    h("head").child(title("OOO Slot Rawtext")),
    h("body").child(suspense(h("span").text("loading"), async {
      Html::Fragment(vec![
        h("textarea").child(h("script").text("slot_ta_s")),
        h("svg").child(h("title").child(h("script").text("slot_svg_title_s"))).child(h("script").child(h("script").text("slot_svg_inner_s"))),
        h("noscript").child(h("style").text(".slot-ns{}")),
      ])
    })),
  );
  let ooo_slot_html =
    drain_html_stream(render_stream_with_options(ooo_slot_page, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("ooo slot stream");
  assert!(ooo_slot_html.contains("<textarea><script>slot_ta_s</script></textarea>"), "OOO slot textarea must suppress nonce:\n{ooo_slot_html}");
  assert!(ooo_slot_html.contains(&format!(r#"<title><script nonce="{nonce}">slot_svg_title_s</script></title>"#)), "OOO slot svg title must nonce:\n{ooo_slot_html}");
  assert!(ooo_slot_html.contains(&format!(r#"<script nonce="{nonce}"><script>slot_svg_inner_s</script></script>"#)), "OOO slot svg script must only nonce outer:\n{ooo_slot_html}");
  assert!(ooo_slot_html.contains(&format!(r#"<noscript><style nonce="{nonce}">.slot-ns{{}}</style></noscript>"#)), "OOO slot noscript must nonce:\n{ooo_slot_html}");

  // 5. PrerenderWalk + FallbackWalk: validate(), from_bytes(), and resume() round trips
  let ppr_page = document(
    "en",
    h("head").child(title("PPR Rawtext Nonce Test")),
    h("body")
      .child(head([h("script").text("hoisted_head_ok")]))
      .child(h("noscript").child(postpone("blocked_in_ns", h("span").text("ns_ppr_fb"))))
      .child(postpone_with_fallback("err_slot", h("span").text("loading"), Some(make_rawtext_body())))
      .child(make_rawtext_body()),
  );
  let state = prerender(ppr_page).await.expect("prerender with nested rawtext and error fallback");
  state.validate().expect("PostponedState::validate() must succeed");
  assert_eq!(state.slots().len(), 1, "postpone inside <noscript> must be blocked");
  let bytes = state.to_bytes().expect("serialize postponed state");
  let decoded = PostponedState::from_bytes(&bytes).expect("PostponedState::from_bytes() must succeed");
  assert_eq!(decoded, state);

  let slots = PostponedSlots::new().try_insert("err_slot", async { Err::<Html, SsrError>(SsrError::Deferred("trigger fallback".into())) });
  let resumed_html = drain_html_stream(resume(&decoded, slots, RenderOptions::new().with_nonce(nonce).with_error_mode(ErrorMode::Fallback))).await.expect("resume with fallback");
  assert_nonces(&resumed_html, "PrerenderWalk+FallbackWalk");
  assert!(resumed_html.contains("<noscript><span>ns_ppr_fb</span></noscript>"), "noscript must block postponed slot markers:\n{resumed_html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn walk_budget_iterative_depth_unwinding_for_rawtext_foreign_and_sticky_plaintext() {
  use cordis_ssr::{PostponedSlots, PostponedState, RenderOptions, prerender, resume};

  let nonce = "d33p_unw1nd_n0nc3_77";
  let wrap_deep = |inner: Html| -> Html {
    let mut node = inner;
    for _ in 0..72 {
      node = h("div").child(node);
    }
    node
  };

  let make_deep_doc = || {
    let deep_payload = Html::Fragment(vec![
      h("textarea").child(h("script").text("deep_ta_suppressed")),
      h("script").text("deep_after_ta_nonced"),
      h("svg").child(h("title").child(h("script").text("deep_svg_title_nonced"))).child(h("script").child(h("script").text("deep_svg_nested_suppressed"))),
      h("script").text("deep_after_svg_nonced"),
      h("plaintext").child(h("script").text("deep_pt_child_suppressed")),
      h("script").text("deep_after_pt_sibling_suppressed"),
    ]);
    document("en", h("head").child(title("Deep Unwind")), h("body").child(wrap_deep(deep_payload)))
  };

  let check = |html: &str, label: &str| {
    assert!(html.contains("<textarea><script>deep_ta_suppressed</script></textarea>"), "{label}: textarea suppressed:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">deep_after_ta_nonced</script>"#)), "{label}: after textarea unwound:\n{html}");
    assert!(html.contains(&format!(r#"<title><script nonce="{nonce}">deep_svg_title_nonced</script></title>"#)), "{label}: svg title nonced:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}"><script>deep_svg_nested_suppressed</script></script>"#)), "{label}: svg nested suppressed:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">deep_after_svg_nonced</script>"#)), "{label}: after svg unwound:\n{html}");
    assert!(html.contains("<plaintext><script>deep_pt_child_suppressed</script></plaintext><script>deep_after_pt_sibling_suppressed</script>"), "{label}: sticky plaintext at depth > 64:\n{html}");
  };

  let buf = render_to_string_with_options(make_deep_doc(), &RenderOptions::new().with_nonce(nonce)).await.expect("buffered deep");
  check(&buf, "buffered-deep");

  let state = prerender(make_deep_doc()).await.expect("prerender deep");
  state.validate().expect("validate deep");
  let decoded = PostponedState::from_bytes(&state.to_bytes().expect("to_bytes")).expect("from_bytes deep");
  let resumed = drain_html_stream(resume(&decoded, PostponedSlots::new(), RenderOptions::new().with_nonce(nonce))).await.expect("resume deep");
  check(&resumed, "ppr-deep");
}

#[test]
fn ppr_validate_nonce_offsets_rejects_foreign_cdata_comment_decl_and_nested_script() {
  use cordis_ssr::PostponedState;

  let assert_prelude_ok = |html: &str, offsets: Vec<usize>, label: &str| {
    let bytes = postcard::to_allocvec(&wire_state_for_html(html, offsets)).expect("encode");
    PostponedState::from_bytes(&bytes).unwrap_or_else(|e| panic!("{label}: expected Ok, got {e:?}"));
  };
  let assert_both_err = |html: &str, offsets: Vec<usize>, label: &str| {
    let bytes = postcard::to_allocvec(&wire_state_for_html(html, offsets.clone())).expect("encode");
    let res = PostponedState::from_bytes(&bytes);
    assert!(matches!(res, Err(SsrError::Codec(_))), "{label} (prelude): expected Codec error, got {res:?}");

    let mut w = wire_state_for_html("<div>slot</div>", Vec::new());
    w.slots.push(WirePostponedSlot {
      id: 0,
      key: "s".into(),
      is_head: false,
      prelude_span: (5, 9),
      error_fallback_html: Some(html.into()),
      error_fallback_nonce_offsets: offsets,
      error_fallback_has_island: false,
    });
    w.next_id = 1;
    let res_fb = PostponedState::from_bytes(&postcard::to_allocvec(&w).expect("encode"));
    assert!(matches!(res_fb, Err(SsrError::Codec(_))), "{label} (fallback): expected Codec error, got {res_fb:?}");
  };

  // Valid foreign CDATA/comment/integration-point/breakout cases.
  let svg_cdata_ok = "<svg><script><![CDATA[</script><script>x</script>]]></script><style>.a{}</style></svg>";
  assert_prelude_ok(svg_cdata_ok, vec![svg_cdata_ok.find("><![CDATA[").unwrap(), svg_cdata_ok.find(">.a").unwrap()], "svg script with CDATA followed by style");

  let svg_style_comment_ok = "<svg><style><!-- </style><script>x</script> --></style><script>1</script></svg>";
  assert_prelude_ok(svg_style_comment_ok, vec![svg_style_comment_ok.find("><!--").unwrap(), svg_style_comment_ok.find(">1").unwrap()], "svg style with comment followed by script");

  let svg_script_comment_ok = "<svg><script><!-- </script><script>x</script> --></script><style>.s{}</style></svg>";
  assert_prelude_ok(svg_script_comment_ok, vec![svg_script_comment_ok.find("><!--").unwrap(), svg_script_comment_ok.find(">.s").unwrap()], "svg script with comment followed by style");

  let math_cdata_ok = "<math><script><![CDATA[</script><script>x</script>]]></script><style>.m{}</style></math>";
  assert_prelude_ok(math_cdata_ok, vec![math_cdata_ok.find("><![CDATA[").unwrap(), math_cdata_ok.find(">.m").unwrap()], "math script with CDATA followed by style");

  let svg_title_ok = "<svg><title><script>1</script></title></svg>";
  assert_prelude_ok(svg_title_ok, vec![svg_title_ok.find(">1").unwrap()], "script inside svg title integration point");

  let svg_breakout_ok = "<svg><script><br><script>1</script></script></svg>";
  assert_prelude_ok(svg_breakout_ok, vec![svg_breakout_ok.find("><br>").unwrap(), svg_breakout_ok.find(">1").unwrap()], "script after foreign breakout inside svg script");

  // Forged offsets inside foreign CDATA, comments, markup decls, and nested foreign script/style MUST be rejected.
  let svg_cdata_forged = "<svg><script><![CDATA[...</script><script>evil</script>]]></script></svg>";
  let svg_style_comment_forged = "<svg><style><!-- </style><script>evil</script> --></style></svg>";
  let svg_script_comment_forged = "<svg><script><!-- </script><script>evil</script> --></script></svg>";
  let math_cdata_forged = "<math><script><![CDATA[...</script><script>evil</script>]]></script></math>";
  let math_style_comment_forged = "<math><style><!-- </style><style>evil</style> --></style></math>";
  let svg_bogus_decl_forged = "<svg><script><!bogus </script><script>evil</script>></script></svg>";
  let svg_pi_decl_forged = "<svg><script><?pi </script><script>evil</script>?></script></svg>";
  let svg_nested_script_forged = "<svg><script><script></script><script>evil</script></script></svg>";
  let svg_unclosed_cdata_forged = "<svg><script><![CDATA[unclosed <script>evil</script>";
  let svg_unclosed_comment_forged = "<svg><style><!-- unclosed <script>evil</script>";

  for (html, label) in [
    (svg_cdata_forged, "forged script inside svg script CDATA"),
    (svg_style_comment_forged, "forged script inside svg style comment"),
    (svg_script_comment_forged, "forged script inside svg script comment"),
    (math_cdata_forged, "forged script inside math script CDATA"),
    (math_style_comment_forged, "forged style inside math style comment"),
    (svg_bogus_decl_forged, "forged script inside svg script bogus decl"),
    (svg_pi_decl_forged, "forged script inside svg script PI decl"),
    (svg_nested_script_forged, "forged script inside nested svg script"),
    (svg_unclosed_cdata_forged, "forged script inside unclosed svg CDATA"),
    (svg_unclosed_comment_forged, "forged script inside unclosed svg style comment"),
  ] {
    let off = html.find(">evil").expect("forged marker");
    assert_both_err(html, vec![off], label);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sticky_plaintext_blocks_subsequent_slots_and_suppresses_ooo_slot_nonces() {
  use cordis_ssr::{PostponedSlots, RenderOptions, StreamingMode, prerender, resume};

  let nonce = "pt_st1cky_n0nc3_42";

  // 1. Sibling Suspense after </plaintext> must be blocked in OOO streaming (with and without options).
  let make_ooo_plaintext_page = || {
    document(
      "en",
      h("head").child(title("Plaintext OOO Slot Block")),
      h("body").child(h("plaintext").text("raw")).child(suspense(h("span").text("pt_susp_fb"), async { h("span").text("pt_susp_resolved") })),
    )
  };
  let ooo_plain = drain_html_stream(render_stream(make_ooo_plaintext_page())).await.expect("ooo stream without options");
  assert!(ooo_plain.contains("<plaintext>raw</plaintext><span>pt_susp_fb</span>"), "OOO stream without options must render fallback inline after plaintext:\n{ooo_plain}");
  assert!(!ooo_plain.contains("cordis-s-"), "OOO stream without options must not emit slot marker after plaintext:\n{ooo_plain}");
  assert!(!ooo_plain.contains("pt_susp_resolved"), "OOO stream without options must not resolve slot after plaintext:\n{ooo_plain}");

  let ooo_opts = drain_html_stream(render_stream_with_options(make_ooo_plaintext_page(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder)))
    .await
    .expect("ooo stream with nonce");
  assert!(ooo_opts.contains("<plaintext>raw</plaintext><span>pt_susp_fb</span>"), "OOO stream with nonce must render fallback inline after plaintext:\n{ooo_opts}");
  assert!(!ooo_opts.contains("cordis-s-"), "OOO stream with nonce must not emit slot marker after plaintext:\n{ooo_opts}");
  assert!(!ooo_opts.contains("pt_susp_resolved"), "OOO stream with nonce must not resolve slot after plaintext:\n{ooo_opts}");

  // 2. Sibling Postponed after </plaintext> must be blocked in PPR prerender.
  let ppr_page = document("en", h("head").child(title("Plaintext PPR Slot Block")), h("body").child(h("plaintext").text("raw")).child(postpone("blocked_after_pt", h("span").text("pt_ppr_fb"))));
  let state = prerender(ppr_page).await.expect("prerender after plaintext");
  state.validate().expect("PostponedState::validate() must succeed");
  assert!(state.slots().is_empty(), "Postponed sibling after <plaintext> must be blocked, got {:?}", state.slots());
  assert!(state.prelude().contains("<plaintext>raw</plaintext><span>pt_ppr_fb</span>"), "PPR prelude must render fallback inline after plaintext:\n{}", state.prelude());
  assert!(!state.prelude().contains("cordis-s-"), "PPR prelude must not emit slot marker after plaintext:\n{}", state.prelude());
  let resumed = drain_html_stream(resume(&state, PostponedSlots::new(), RenderOptions::new().with_nonce(nonce))).await.expect("resume");
  assert!(resumed.contains("<plaintext>raw</plaintext><span>pt_ppr_fb</span>"), "resumed output must keep inline fallback:\n{resumed}");

  // 3. Sticky <plaintext> inside an OOO resolved Suspense slot (WithTmpl, skip_close == true)
  //    must suppress nonces on children and following siblings while hoisted head scripts still get nonces.
  let ooo_slot_pt = document(
    "en",
    h("head").child(title("OOO Slot Plaintext Nonce")),
    h("body").child(suspense(h("span").text("loading"), async {
      Html::Fragment(vec![
        head([h("script").text("slot_hoisted_head_ok")]),
        h("plaintext").child(h("script").text("slot_pt_child_s")),
        h("script").text("slot_pt_sibling_s"),
        h("style").text("slot_pt_sibling_c"),
      ])
    })),
  );
  let slot_html =
    drain_html_stream(render_stream_with_options(ooo_slot_pt, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("ooo slot with plaintext");
  assert!(!slot_html.contains(&format!(r#"<script nonce="{nonce}">slot_pt_child_s</script>"#)), "OOO slot plaintext child leaked nonce:\n{slot_html}");
  assert!(!slot_html.contains(&format!(r#"<script nonce="{nonce}">slot_pt_sibling_s</script>"#)), "OOO slot script sibling after plaintext leaked nonce:\n{slot_html}");
  assert!(!slot_html.contains(&format!(r#"<style nonce="{nonce}">slot_pt_sibling_c</style>"#)), "OOO slot style sibling after plaintext leaked nonce:\n{slot_html}");
  assert!(
    slot_html.contains("&lt;plaintext><script>slot_pt_child_s</script><script>slot_pt_sibling_s</script><style>slot_pt_sibling_c</style>"),
    "OOO slot plaintext body missing un-nonced tags:\n{slot_html}"
  );
  assert!(slot_html.contains(&format!(r#"<script nonce="{nonce}">slot_hoisted_head_ok</script>"#)), "OOO slot hoisted head script must still be nonced:\n{slot_html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_raw_html_tracks_html5_contexts_and_suppresses_nonces_and_slots() {
  use cordis_ssr::{PostponedSlots, RenderOptions, StreamingMode, prerender, resume};

  let nonce = "w43a_r4w_n0nc3_01";
  let opts = |mode| RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode);

  // 1. Html::Raw opening and closing rawtext / RCDATA / comment / foreign CDATA / noscript
  //    must suppress nonces inside those contexts and re-enable them after closing.
  let cases: &[(&str, &str, &str)] = &[
    ("raw_textarea", "<textarea>", "</textarea>"),
    ("raw_title", "<title>", "</title>"),
    ("raw_script", "<script>", "</script>"),
    ("raw_style", "<style>", "</style>"),
    ("raw_xmp", "<xmp>", "</xmp>"),
    ("raw_iframe", "<iframe>", "</iframe>"),
    ("raw_noembed", "<noembed>", "</noembed>"),
    ("raw_noframes", "<noframes>", "</noframes>"),
    ("raw_comment", "<!--", "-->"),
    ("raw_svg_cdata", "<svg><![CDATA[", "]]></svg>"),
    ("raw_math_cdata", "<math><![CDATA[", "]]></math>"),
  ];

  for &(label, open_raw, close_raw) in cases {
    let make_doc = || {
      let mut body = h("body").child(raw(open_raw));
      if label != "raw_style" {
        body = body.child(h("style").text("inside_raw_css"));
      }
      if label != "raw_script" {
        body = body.child(h("script").text("inside_raw"));
      }
      document("en", h("head").child(title(label)), body.child(suspense(h("span").text("raw_fb"), async { h("span").text("raw_resolved") })).child(raw(close_raw)).child(h("script").text("after_raw")))
    };

    let s_str = render_to_string_with_options(make_doc(), &opts(StreamingMode::InOrder)).await.expect("render_to_string");
    let s_io = drain_html_stream(render_stream_with_options(make_doc(), opts(StreamingMode::InOrder))).await.expect("in_order");
    let s_ooo = drain_html_stream(render_stream_with_options(make_doc(), opts(StreamingMode::OutOfOrder))).await.expect("ooo");

    for (mode_name, html) in [("render_to_string", &s_str), ("in_order", &s_io), ("ooo", &s_ooo)] {
      assert!(!html.contains(&format!(r#"<script nonce="{nonce}">inside_raw</script>"#)), "{label}/{mode_name}: nonce leaked into raw-opened script:\n{html}");
      assert!(!html.contains(&format!(r#"<style nonce="{nonce}">inside_raw_css</style>"#)), "{label}/{mode_name}: nonce leaked into raw-opened style:\n{html}");
      assert!(html.contains(&format!(r#"<script nonce="{nonce}">after_raw</script>"#)), "{label}/{mode_name}: nonce missing after closing raw context:\n{html}");
    }
    assert!(!s_ooo.contains("cordis-s-"), "{label}/ooo: slot marker leaked into raw-opened context:\n{s_ooo}");
    assert!(!s_ooo.contains("raw_resolved"), "{label}/ooo: suspense resolved inside raw-opened context:\n{s_ooo}");

    // PPR prerender + validate + from_bytes + resume must stay 100% in sync.
    let inner_tag = if label == "raw_script" { "style" } else { "script" };
    let ppr_doc = document(
      "en",
      h("head").child(title(label)),
      h("body").child(raw(open_raw)).child(h(inner_tag).text("inside_raw")).child(postpone("blocked_in_raw", h("span").text("ppr_raw_fb"))).child(raw(close_raw)).child(h("script").text("after_raw")),
    );
    let state = prerender(ppr_doc).await.unwrap_or_else(|e| panic!("{label}: prerender failed: {e:?}"));
    assert!(state.slots().is_empty(), "{label}: postponed slot inside raw-opened context must be blocked");
    let bytes = state.to_bytes().expect("to_bytes");
    let decoded = PostponedState::from_bytes(&bytes).unwrap_or_else(|e| panic!("{label}: from_bytes failed: {e:?}"));
    let resumed = drain_html_stream(resume(&decoded, PostponedSlots::new(), opts(StreamingMode::OutOfOrder))).await.expect("resume");
    assert!(!resumed.contains(&format!(r#"<{inner_tag} nonce="{nonce}">inside_raw</{inner_tag}>"#)), "{label}/ppr: nonce leaked:\n{resumed}");
    assert!(resumed.contains(&format!(r#"<script nonce="{nonce}">after_raw</script>"#)), "{label}/ppr: nonce missing after close:\n{resumed}");
  }

  // 2. Unclosed Html::Raw <plaintext> suppresses nonces and slots for the rest of the document.
  let pt_doc = document(
    "en",
    h("head").child(title("raw_plaintext")),
    h("body").child(raw("<plaintext>")).child(h("script").text("after_raw_pt")).child(suspense(h("span").text("pt_fb"), async { h("span").text("pt_res") })),
  );
  let pt_ooo = drain_html_stream(render_stream_with_options(pt_doc, opts(StreamingMode::OutOfOrder))).await.expect("raw plaintext ooo");
  assert!(!pt_ooo.contains(&format!(r#"<script nonce="{nonce}">after_raw_pt</script>"#)), "nonce leaked after raw <plaintext>:\n{pt_ooo}");
  assert!(!pt_ooo.contains("cordis-s-"), "slot marker leaked after raw <plaintext>:\n{pt_ooo}");
  assert!(!pt_ooo.contains("pt_res"), "suspense resolved after raw <plaintext>:\n{pt_ooo}");

  // 3. Html::Raw <noscript> blocks OOO/PPR slot markers while still allowing nonces.
  let ns_doc = document(
    "en",
    h("head").child(title("raw_noscript")),
    h("body").child(raw("<noscript>")).child(h("style").text(".ns{}")).child(suspense(h("span").text("ns_fb"), async { h("span").text("ns_res") })).child(raw("</noscript>")),
  );
  let ns_ooo = drain_html_stream(render_stream_with_options(ns_doc, opts(StreamingMode::OutOfOrder))).await.expect("raw noscript ooo");
  assert!(ns_ooo.contains(&format!(r#"<style nonce="{nonce}">.ns{{}}</style>"#)), "style inside raw <noscript> must keep nonce:\n{ns_ooo}");
  assert!(!ns_ooo.contains("cordis-s-"), "slot marker must be blocked inside raw <noscript>:\n{ns_ooo}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_nested_foreign_and_template_tags_inside_foreign_raw() {
  use cordis_ssr::{PostponedSlots, RenderOptions, StreamingMode, prerender, resume};

  let nonce = "w43a_f0r31gn_r4w";
  let opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder);

  // 1. Nested <svg></svg>, <math></math>, and <template></template> inside foreign <script>/<style>
  //    must NOT pop the outer foreign namespace or clear foreign_raw.
  let nested_cases: &[(&str, &str, &str, &str)] = &[
    ("svg_script_nested_svg", "<svg><script><svg></svg>", "</script></svg>", "script"),
    ("math_style_nested_math", "<math><style><math></math>", "</style></math>", "style"),
    ("tmpl_svg_script_nested_tmpl", "<template><svg><script><template></template>", "</script></svg></template>", "script"),
    ("svg_style_deep_nested_svg", "<svg><style><svg><svg></svg></svg>", "</style></svg>", "style"),
  ];

  for &(label, open_raw, close_raw, inner_tag) in nested_cases {
    let doc = document("en", h("head").child(title(label)), h("body").child(raw(open_raw)).child(h(inner_tag).text("evil_inner")).child(raw(close_raw)).child(h("script").text("safe_after")));
    let rendered = render_to_string_with_options(doc, &opts).await.expect("render");
    assert!(!rendered.contains(&format!(r#"<{inner_tag} nonce="{nonce}">evil_inner</{inner_tag}>"#)), "{label}: inner tag inside nested foreign_raw must NOT receive nonce:\n{rendered}");
    assert!(rendered.contains(&format!(r#"<script nonce="{nonce}">safe_after</script>"#)), "{label}: sibling script after closing outer foreign_raw must receive nonce:\n{rendered}");

    // PPR prerender + validate + resume round-trip, plus forged nonce offset rejection via Deserialize.
    let ppr_doc = document("en", h("head").child(title(label)), h("body").child(raw(open_raw)).child(h(inner_tag).text("evil_inner")).child(raw(close_raw)).child(h("script").text("safe_after")));
    let state = prerender(ppr_doc).await.unwrap_or_else(|e| panic!("{label}: prerender failed: {e:?}"));
    let needle = format!("<{inner_tag}>evil_inner");
    let forged_off = state.prelude().find(&needle).expect("needle") + 1 + inner_tag.len();
    let mut forged_val = serde_json::to_value(&state).expect("to_value");
    forged_val["nonce_offsets"] = serde_json::json!([forged_off]);
    let err = serde_json::from_value::<PostponedState>(forged_val).expect_err(&format!("{label}: validator must reject forged nonce offset inside nested foreign_raw"));
    assert!(err.to_string().contains("nonce offset"), "{label}: unexpected error: {err}");
    let resumed = drain_html_stream(resume(&state, PostponedSlots::new(), opts.clone())).await.expect("resume");
    assert!(!resumed.contains(&format!(r#"<{inner_tag} nonce="{nonce}">evil_inner</{inner_tag}>"#)), "{label}/ppr: inner nonce leaked:\n{resumed}");
    assert!(resumed.contains(&format!(r#"<script nonce="{nonce}">safe_after</script>"#)), "{label}/ppr: outer nonce missing:\n{resumed}");
  }

  // 2. TemplateScanState (OOO slot escaping) must escape inner </template> inside foreign_raw safely.
  assert_slot_body(raw("<template><svg><script><template></template></script></svg></template>"), "<template><svg><script><template>&lt;/template></script></svg></template>").await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_postponed_state_custom_deserialize_enforces_invariants() {
  use cordis_ssr::prerender;

  let doc =
    document("en", h("head").child(title("Deser")).child(h("script").text("ok()")), h("body").child(h("textarea").child(raw("<script>fake</script>"))).child(postpone("s1", h("span").text("fb1"))));
  let state = prerender(doc).await.expect("prerender");

  // 1. Valid serde_json and postcard direct Deserialize round-trip succeeds.
  let json_val = serde_json::to_value(&state).expect("to_value");
  let from_json: PostponedState = serde_json::from_value(json_val.clone()).expect("valid json deserialize");
  assert_eq!(from_json, state);
  let raw_pc = postcard::to_allocvec(&state).expect("postcard encode");
  let from_pc: PostponedState = postcard::from_bytes(&raw_pc).expect("valid postcard deserialize");
  assert_eq!(from_pc, state);

  // 2. Forged nonce offset inside <textarea> rejected directly by serde::Deserialize.
  let fake_off = state.prelude().find("<script>fake").expect("fake script") + "<script".len();
  let mut bad_nonce = json_val.clone();
  bad_nonce["nonce_offsets"] = serde_json::json!([fake_off]);
  let err = serde_json::from_value::<PostponedState>(bad_nonce).expect_err("forged nonce offset must fail Deserialize");
  assert!(err.to_string().contains("nonce offset"), "unexpected error: {err}");

  // 3. Forged emitted_bytes rejected directly by serde::Deserialize.
  let mut bad_bytes = json_val.clone();
  bad_bytes["emitted_bytes"] = serde_json::json!(state.prelude().len() + 1);
  let err = serde_json::from_value::<PostponedState>(bad_bytes).expect_err("forged emitted_bytes must fail Deserialize");
  assert!(err.to_string().contains("emitted_bytes"), "unexpected error: {err}");

  // 4. Forged cross-origin Link header rejected directly by serde::Deserialize.
  let mut bad_link = json_val.clone();
  bad_link["link_headers"] = serde_json::json!(["<https://evil.example/x.js>; rel=modulepreload"]);
  let err = serde_json::from_value::<PostponedState>(bad_link).expect_err("forged link header must fail Deserialize");
  assert!(err.to_string().contains("link header"), "unexpected error: {err}");

  // 5. Direct postcard::from_bytes rejects tampered duplicate slot key.
  let two = document("en", h("head").child(title("Two")), h("body").child(postpone("aaa1", h("span").text("1"))).child(postpone("aaa2", h("span").text("2"))));
  let state_two = prerender(two).await.expect("prerender two");
  let mut pc_bytes = postcard::to_allocvec(&state_two).expect("encode");
  let pos = pc_bytes.windows(4).position(|w| w == b"aaa2").expect("aaa2");
  pc_bytes[pos..pos + 4].copy_from_slice(b"aaa1");
  assert!(matches!(postcard::from_bytes::<PostponedState>(&pc_bytes), Err(postcard::Error::SerdeDeCustom)), "direct postcard::from_bytes must reject duplicate slot keys");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_ppr_resume_deduplicates_prerendered_and_bootstrap_link_headers() {
  use cordis_ssr::{PostponedSlots, RenderOptions, prepare_resume, prerender};

  let doc = document(
    "en",
    h("head").child(title("Link Dedup")).child(h("link").attr("rel", "modulepreload").attr("href", "/app.js")).child(h("link").attr("rel", "preload").attr("as", "script").attr("href", "/boot.js")),
    h("body").child(postpone("main", h("div").text("loading"))),
  );
  let state = prerender(doc).await.expect("prerender");
  assert_eq!(state.link_headers().len(), 2, "expected 2 prerendered link headers: {:?}", state.link_headers());

  let slots = PostponedSlots::new().insert("main", async { h("div").text("done") });
  let opts =
    RenderOptions::new().with_nonce("w43a_l1nk_d3dup").with_emit_link_headers(true).with_bootstrap_modules(["/app.js", "/extra-mod.js"]).with_bootstrap_scripts(["/boot.js", "/extra-script.js"]);

  let prepared = prepare_resume(&state, slots, opts).expect("prepare_resume");
  let links = prepared.link_headers();
  assert_eq!(links.iter().filter(|h| h.contains("</app.js>")).count(), 1, "duplicate /app.js Link header: {links:?}");
  assert_eq!(links.iter().filter(|h| h.contains("</boot.js>")).count(), 1, "duplicate /boot.js Link header: {links:?}");
  assert_eq!(links.iter().filter(|h| h.contains("</extra-mod.js>")).count(), 1, "missing /extra-mod.js Link header: {links:?}");
  assert_eq!(links.iter().filter(|h| h.contains("</extra-script.js>")).count(), 1, "missing /extra-script.js Link header: {links:?}");
  assert_eq!(links.len(), 4, "expected exactly 4 deduplicated Link headers: {links:?}");

  let resp_headers = prepared.response().headers();
  let resp_links: Vec<&str> = resp_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("link")).map(|(_, v)| v.as_str()).collect();
  assert_eq!(resp_links.len(), 4, "response headers must also have exactly 4 deduplicated Link headers: {resp_links:?}");
  let html = drain_html_stream(prepared.into_stream()).await.expect("stream");
  assert!(html.contains("<div>done</div>"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave43a_ppr_in_order_script_free_resume_does_not_require_nonce() {
  use cordis_ssr::{NoncePolicy, PostponedSlots, RenderOptions, StreamingMode, prepare_resume, prerender, resume};

  // 1. Script-free document with postponed slot: InOrder resume must succeed with PerRequest policy and NO nonce.
  let doc = document("en", h("head").child(title("Bot Friendly")), h("body").child(postpone("hero", h("p").text("loading"))));
  let state = prerender(doc).await.expect("prerender");

  let slots = PostponedSlots::new().insert("hero", async { h("h1").text("Hello Bot") });
  let opts_in_order = RenderOptions::default().with_streaming_mode(StreamingMode::InOrder);
  assert_eq!(opts_in_order.nonce_policy, NoncePolicy::PerRequest);
  assert!(opts_in_order.nonce.is_none());

  let prepared = prepare_resume(&state, slots, opts_in_order).expect("script-free InOrder PPR resume must not require nonce");
  let html = drain_html_stream(prepared.into_stream()).await.expect("drain in-order");
  assert!(html.contains("<h1>Hello Bot</h1>"));
  assert_js_free_in_order_html(&html);

  // 2. Bot User-Agent via with_streaming_mode(StreamingMode::for_user_agent(Some("Googlebot/2.1"))) selects InOrder and succeeds without nonce.
  let bot_slots = PostponedSlots::new().insert("hero", async { h("h1").text("Googlebot Content") });
  let bot_opts = RenderOptions::default().with_user_agent(Some("Googlebot/2.1"));
  let bot_html = drain_html_stream(resume(&state, bot_slots, bot_opts)).await.expect("bot InOrder resume without nonce");
  assert!(bot_html.contains("<h1>Googlebot Content</h1>"));
  assert_js_free_in_order_html(&bot_html);

  // 3. OutOfOrder resume with slots STILL requires a nonce under PerRequest.
  let ooo_slots = PostponedSlots::new().insert("hero", async { h("h1").text("OOO") });
  let ooo_err = prepare_resume(&state, ooo_slots, RenderOptions::default().with_streaming_mode(StreamingMode::OutOfOrder)).err().expect("OOO resume with slots must require nonce");
  assert!(ooo_err.to_string().contains("nonce"), "unexpected OOO error: {ooo_err:?}");

  // 4. InOrder resume WITH prelude <script> STILL requires a nonce under PerRequest.
  let scripted_doc = document("en", h("head").child(title("Scripted")).child(h("script").text("init()")), h("body").child(postpone("hero", h("p").text("loading"))));
  let scripted_state = prerender(scripted_doc).await.expect("prerender scripted");
  let scripted_slots = PostponedSlots::new().insert("hero", async { h("h1").text("Scripted") });
  let scripted_err =
    prepare_resume(&scripted_state, scripted_slots, RenderOptions::default().with_streaming_mode(StreamingMode::InOrder)).err().expect("InOrder resume with prelude <script> must require nonce");
  assert!(scripted_err.to_string().contains("nonce"), "unexpected scripted error: {scripted_err:?}");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn wave43a_deferred_island_data_streaming_and_client_runtime() {
  use cordis_ssr::{ErrorMode, RenderOptions, StreamingMode, defer_bytes, defer_json, defer_postcard, island, try_defer_json};
  use serde::{Deserialize, Serialize};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct UserPayload {
    name: String,
    tag: String,
    sep: String,
  }

  let nonce = "w43a_d3f3r_n0nc3";

  // 1. OutOfOrder streaming: shell flushes immediately BEFORE deferred oneshot gates open (non-blocking TTFB),
  //    no SWAP_RUNTIME_BODY emitted when there are no Suspense slots, no DEFER_RUNTIME_BODY duplicate when an island is present.
  let (tx_json, rx_json) = tokio::sync::oneshot::channel::<UserPayload>();
  let (tx_pc, rx_pc) = tokio::sync::oneshot::channel::<UserPayload>();
  let (tx_bin, rx_bin) = tokio::sync::oneshot::channel::<Vec<u8>>();
  let (tx_err, rx_err) = tokio::sync::oneshot::channel::<Result<UserPayload, SsrError>>();

  let err_count = Arc::new(AtomicUsize::new(0));
  let err_count_cb = Arc::clone(&err_count);

  let page = document(
    "en",
    h("head").child(title("Deferred Islands")),
    h("body")
      .child(island("ProfileCard", vec![42], None, h("div").text("Shell Card")))
      .child(defer_json("user</script>", async move { rx_json.await.expect("json gate") }))
      .child(defer_postcard("pc_data", async move { rx_pc.await.expect("pc gate") }))
      .child(defer_bytes("raw_bytes", async move { rx_bin.await.expect("bin gate") }))
      .child(try_defer_json("failing_key", async move { rx_err.await.expect("err gate") })),
  );

  let opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder).with_on_error(move |_| {
    err_count_cb.fetch_add(1, Ordering::SeqCst);
  });
  let mut stream = render_stream_with_options(page, opts);

  // First chunk MUST arrive immediately while all 4 deferred futures are still pending!
  let shell_chunk = stream.next().await.expect("shell chunk").expect("shell ok");
  assert!(shell_chunk.contains("data-cordis-island=\"ProfileCard\""), "shell missing island:\n{shell_chunk}");
  assert!(shell_chunk.contains("window.$cordisData"), "shell must include island runtime with deferred registry:\n{shell_chunk}");
  assert!(!shell_chunk.contains("$cordisRC"), "shell must NOT emit swap runtime when there are no Suspense slots:\n{shell_chunk}");
  assert!(!shell_chunk.contains("</body></html>"), "shell must defer closing body/html until deferred payloads finish:\n{shell_chunk}");

  // Release gates one by one.
  let user = UserPayload { name: "Ada".into(), tag: "</script><!--&-->".into(), sep: "a\u{2028}b\u{2029}c".into() };
  let pc_val = UserPayload { name: "Grace".into(), tag: "<b>ok</b>".into(), sep: "x".into() };
  let pc_expected = postcard::to_allocvec(&pc_val).expect("postcard encode");
  tx_json.send(user.clone()).expect("send json");
  tx_pc.send(pc_val).expect("send pc");
  tx_bin.send(vec![0, 1, 2, 254, 255]).expect("send bin");
  tx_err.send(Err(SsrError::from("db down</script>"))).expect("send err");

  let mut rest = String::new();
  while let Some(chunk) = stream.next().await {
    rest.push_str(&chunk.expect("deferred chunk ok"));
  }
  let full_html = format!("{shell_chunk}{rest}");
  assert_eq!(err_count.load(Ordering::SeqCst), 1, "on_error must fire once for failed deferred payload");
  assert!(rest.contains(&format!(r#"<script nonce="{nonce}">window.$cordisD("user\u003c/script\u003e","#)), "missing escaped json $cordisD:\n{rest}");
  assert!(rest.contains(r#"\u003c/script\u003e\u003c!--\u0026--\u003e"#), "XSS chars in JSON payload must be escaped:\n{rest}");
  assert!(rest.contains(r#"a\u2028b\u2029c"#), "LS/PS line separators must be escaped:\n{rest}");
  assert!(rest.contains(&format!(r#"<script nonce="{nonce}">window.$cordisDE("failing_key","An error occurred while rendering deferred data.",""#)), "missing redacted $cordisDE with digest:\n{rest}");
  assert!(!rest.contains("db down"), "default Redact mode must not leak raw SsrError text:\n{rest}");
  assert!(rest.ends_with("</body></html>"), "closing tail must arrive at end of stream:\n{rest}");

  // 2. CSP nonce enforcement: PerRequest without nonce fails closed.
  let no_nonce_page = document("en", h("head").child(title("No Nonce")), h("body").child(defer_json("k", async { 1u32 })));
  let no_nonce_err = drain_html_stream(render_stream_with_options(no_nonce_page, RenderOptions::default())).await.expect_err("deferred without nonce must fail under PerRequest");
  assert!(no_nonce_err.to_string().contains("nonce"), "unexpected error: {no_nonce_err:?}");

  // 3. Strict error mode terminates the stream on deferred failure.
  let strict_page = document("en", h("head").child(title("Strict")), h("body").child(try_defer_json::<u32, _>("boom", async { Err(SsrError::from("strict-boom")) })));
  let strict_err =
    drain_html_stream(render_stream_with_options(strict_page, RenderOptions::new().with_nonce(nonce).with_error_mode(ErrorMode::Strict))).await.expect_err("strict deferred failure must error stream");
  assert!(strict_err.to_string().contains("strict-boom"), "unexpected strict error: {strict_err:?}");

  // 4. InOrder streaming & render_to_string_with_options work without islands (emitting standalone DEFER_RUNTIME_BODY once).
  let make_standalone = || document("en", h("head").child(title("Standalone Defer")), h("body").child(defer_json("a", async { 123u32 })).child(defer_bytes("b", async { vec![7u8, 8u8] })));
  let io_html = drain_html_stream(render_stream_with_options(make_standalone(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder))).await.expect("in-order defer");
  let str_html = render_to_string_with_options(make_standalone(), &RenderOptions::new().with_nonce(nonce)).await.expect("render_to_string defer");
  for (label, html) in [("in_order", &io_html), ("render_to_string", &str_html)] {
    assert_eq!(html.matches("if (!window.$cordisData)").count(), 1, "{label}: DEFER_RUNTIME_BODY must be emitted exactly once:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">window.$cordisD("a","123")</script>"#)), "{label}: missing json defer:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">window.$cordisD("b","Bwg=",1)</script>"#)), "{label}: missing bytes defer:\n{html}");
  }

  // 5. Execute the actual emitted <script> tags in Node.js VM to verify pre-arrival, post-arrival,
  //    binary Uint8Array decoding, error rejection, meta.deferred, and DOM-clobbering resistance.
  let script_prefix = format!(r#"<script nonce="{nonce}">"#);
  let mut scripts = Vec::new();
  let mut rest_scan = full_html.as_str();
  while let Some(s) = rest_scan.find(&script_prefix) {
    let body_start = s + script_prefix.len();
    let end = rest_scan[body_start..].find("</script>").expect("closing script");
    scripts.push(rest_scan[body_start..body_start + end].to_owned());
    rest_scan = &rest_scan[body_start + end + "</script>".len()..];
  }
  assert_eq!(scripts.len(), 5, "expected 1 island runtime + 4 deferred payload scripts, got {}", scripts.len());

  let runtime_js = &scripts[0];
  let payload_scripts_json = serde_json::to_string(&scripts[1..]).expect("scripts json");
  let pc_expected_json = serde_json::to_string(&pc_expected).expect("pc expected json");

  let vm_test = format!(
    r#"
(async () => {{
  let preUserPromise = null;
  let preErrPromise = null;
  const env = createIslandEnv({{
    readyState: 'complete',
    preIslands: {{
      ProfileCard(el, props, meta) {{
        assert.equal(typeof meta.deferred, 'function');
        assert.strictEqual(meta.deferred, env.sandbox.window.$cordisData);
        // Pre-arrival subscription BEFORE $cordisD / $cordisDE scripts execute:
        preUserPromise = meta.deferred('user</script>');
        preErrPromise = meta.deferred('failing_key');
      }},
    }},
  }});
  // Mount island (triggers pre-arrival subscriptions).
  env.mount({{ 'data-cordis-island': 'ProfileCard', 'data-cordis-props': 'Kg==' }});
  assert.ok(preUserPromise && preErrPromise);

  // Run the 4 streamed deferred <script> payloads in order.
  const payloads = {payload_scripts_json};
  for (const src of payloads) vm.runInContext(src, env.sandbox);

  // Pre-arrival JSON promise resolves with unescaped XSS-safe data.
  const userVal = await preUserPromise;
  assert.deepEqual(plain(userVal), {{ name: 'Ada', tag: '</script><!--&-->', sep: 'a\u2028b\u2029c' }});

  // Pre-arrival error promise rejects with redacted message and 16-char lowercase hex digest.
  await assert.rejects(preErrPromise, (e) => {{
    assert.ok(e && e.name === 'Error');
    assert.equal(e.message, 'An error occurred while rendering deferred data.');
    assert.match(e.digest, /^[0-9a-f]{{16}}$/);
    return true;
  }});

  // Post-arrival binary promises resolve immediately with exact Uint8Array bytes.
  const pcBytes = await env.sandbox.window.$cordisData('pc_data');
  assert.ok(pcBytes instanceof env.sandbox.Uint8Array);
  assert.deepEqual(Array.from(pcBytes), {pc_expected_json});

  const rawBytes = await env.sandbox.window.$cordisData('raw_bytes');
  assert.ok(rawBytes instanceof env.sandbox.Uint8Array);
  assert.deepEqual(Array.from(rawBytes), [0, 1, 2, 254, 255]);

  // Post-arrival error promise also rejects with the same redacted message and digest.
  await assert.rejects(env.sandbox.window.$cordisData('failing_key'), (e) => {{
    assert.ok(e && e.name === 'Error');
    assert.equal(e.message, 'An error occurred while rendering deferred data.');
    assert.match(e.digest, /^[0-9a-f]{{16}}$/);
    return true;
  }});

  // Standalone DEFER_RUNTIME_BODY DOM-clobbering resistance test:
  let protoCsRemoved = 0;
  function FakeDoc() {{}}
  Object.defineProperty(FakeDoc.prototype, 'currentScript', {{
    get() {{ return {{ remove() {{ protoCsRemoved++; }} }}; }},
    configurable: true,
  }});
  const clobberedDoc = Object.create(FakeDoc.prototype);
  clobberedDoc.currentScript = {{ remove() {{ throw new Error('clobbered currentScript called'); }} }};
  const deferSandbox = {{ Document: FakeDoc, document: clobberedDoc, Object, Promise, Error, SyntaxError, JSON, Uint8Array, atob: strictAtob }};
  deferSandbox.window = deferSandbox;
  vm.createContext(deferSandbox);
  vm.runInContext(process.env.CORDIS_DEFER_JS, deferSandbox);
  vm.runInContext('window.$cordisD("ok","{{\\"v\\":1}}")', deferSandbox);
  assert.equal(protoCsRemoved, 2);
  assert.deepEqual(plain(await deferSandbox.window.$cordisData('ok')), {{ v: 1 }});
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#
  );
  // Extract standalone DEFER_RUNTIME_BODY from io_html.
  let defer_rt_start = io_html.find(&script_prefix).expect("io defer script") + script_prefix.len();
  let defer_rt_end = defer_rt_start + io_html[defer_rt_start..].find("</script>").expect("io defer script end");
  let defer_rt_js = &io_html[defer_rt_start..defer_rt_end];
  run_node_vm(&vm_test, &[("CORDIS_RUNTIME_JS", runtime_js), ("CORDIS_DEFER_JS", defer_rt_js)]);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn ooo_template_unified_scan_nonce_suppression_and_nested_suspense_blocking() {
  use cordis_ssr::{NoncePolicy, RenderOptions, StreamingMode, defer_json};

  let nonce = "un1f13d_tmpl_n0nc3_99";
  let ooo_opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder);

  // 1. Nonce suppression inside <script>, <style>, <textarea>, <title>, <svg><script>, <svg><style>, and <noscript>
  //    within OOO <template> chunks, plus nested suspense & deferred_data blocking inside rawtext and <noscript>.
  let page = document(
    "en",
    h("head").child(title("Unified OOO Template Scan")),
    h("body").child(suspense(h("span").text("loading"), async {
      fragment([
        h("script").child(h("script").text("nested_in_script")).child(suspense(h("span").text("fb_script"), async { h("span").text("RES_SCRIPT") })),
        h("style").child(h("style").text("nested_in_style")).child(suspense(h("span").text("fb_style"), async { h("span").text("RES_STYLE") })),
        h("textarea")
          .child(h("script").text("nested_in_textarea"))
          .child(suspense(h("span").text("fb_textarea"), async { h("span").text("RES_TEXTAREA") }))
          .child(defer_json("blocked_ta", async { serde_json::json!(1) })),
        h("title").child(h("script").text("nested_in_title")).child(suspense(h("span").text("fb_title"), async { h("span").text("RES_TITLE") })),
        h("svg")
          .child(h("script").child(h("script").text("nested_in_svg_script")).child(suspense(h("span").text("fb_svg_s"), async { h("span").text("RES_SVG_S") })))
          .child(h("style").child(h("style").text("nested_in_svg_style"))),
        // Raw unclosed <script> inside <svg> must be pruned when </svg> closes so following <script> gets a nonce.
        h("svg").child(raw("<script>unclosed_svg_raw")),
        h("script").text("after_svg_pruned_ok"),
        // <noscript>: direct <style> gets a nonce, <noscript><textarea><script> suppresses nonce,
        // nested suspense & deferred_data are blocked, and </template> is escaped.
        h("noscript")
          .child(h("style").text(".ns_ok{}"))
          .child(h("textarea").child(h("script").text("ns_ta_suppressed")))
          .child(suspense(h("span").text("fb_ns"), async { h("span").text("RES_NS") }))
          .child(defer_json("blocked_ns", async { serde_json::json!(2) }))
          .child(raw("</template>")),
        // Raw <svg><script> and raw <textarea> inside OOO template must also suppress nonces and block nested slots.
        raw("<svg><script>"),
        h("script").text("raw_svg_script_suppressed"),
        suspense(h("span").text("fb_raw_svg"), async { h("span").text("RES_RAW_SVG") }),
        raw("</script></svg>"),
        raw("<textarea>"),
        h("script").text("raw_ta_suppressed"),
        raw("</textarea>"),
        h("script").text("final_top_level_ok"),
      ])
    })),
  );

  let html = drain_html_stream(render_stream_with_options(page, ooo_opts)).await.expect("ooo unified scan");

  for suppressed in [
    "nested_in_script", "nested_in_style", "nested_in_textarea", "nested_in_title", "nested_in_svg_script", "nested_in_svg_style", "ns_ta_suppressed", "raw_svg_script_suppressed", "raw_ta_suppressed",
  ] {
    assert!(!html.contains(&format!(r#"nonce="{nonce}">{suppressed}"#)), "nonce leaked into suppressed context ({suppressed}):\n{html}");
    assert!(html.contains(suppressed), "missing suppressed payload ({suppressed}):\n{html}");
  }

  for nonced in
    [format!(r#"<style nonce="{nonce}">.ns_ok{{}}</style>"#), format!(r#"<script nonce="{nonce}">after_svg_pruned_ok</script>"#), format!(r#"<script nonce="{nonce}">final_top_level_ok</script>"#)]
  {
    assert!(html.contains(&nonced), "expected nonced element ({nonced}):\n{html}");
  }

  assert!(html.contains("&lt;/template></noscript>"), "</template> inside <noscript> must stay escaped:\n{html}");

  for blocked in ["RES_SCRIPT", "RES_STYLE", "RES_TEXTAREA", "RES_TITLE", "RES_SVG_S", "RES_NS", "RES_RAW_SVG", "blocked_ta", "blocked_ns"] {
    assert!(!html.contains(blocked), "nested suspense/deferred should be blocked inside rawtext/noscript ({blocked}):\n{html}");
  }

  // 2. Nonce-free buffered and in-order renders skip scanner overhead while preserving exact output.
  let no_nonce = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
  let raw_doc = raw("<div><script>1</script><p>hello</p></div>");
  let fast = render_to_string_with_options(raw_doc, &no_nonce).await.expect("buffered no nonce");
  assert_eq!(fast, "<div><script>1</script><p>hello</p></div>");
  let io_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder);
  let io_page = document("en", h("head").child(title("IO")), h("body").child(suspense(h("span").text("fb"), async { raw("<p>streamed</p>") })));
  let io_html = drain_html_stream(render_stream_with_options(io_page, io_opts)).await.expect("io no nonce");
  assert!(io_html.contains("<p>streamed</p>") && !io_html.contains("nonce="), "unexpected in-order output:\n{io_html}");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn deferred_json_xss_is_quoted_and_malformed_json_rejects_cleanly_in_node_vm() {
  use cordis_ssr::{DeferredPayload, RenderOptions, StreamingMode, defer_payload};

  let nonce = "x55_d3f3r_n0nc3_42";
  let make_page = |with_island: bool| {
    let mut body = h("body");
    if with_island {
      body = body.child(island("GuardIsland", vec![], None, h("div").text("ok")));
    }
    body = body
      .child(defer_payload("xss1", async { DeferredPayload::Json("1);globalThis.pwned=1;//".into()) }))
      .child(defer_payload("xss2", async { DeferredPayload::Json("alert(1)".into()) }))
      .child(defer_payload("valid_special", async { DeferredPayload::Json(r#"{"html":"</script><!--&-->","q":"a\"b\\c","sep":"x\u2028y\u2029z"}"#.into()) }));
    document("en", h("head").child(title("XSS Defer")), body)
  };

  let extract_scripts = |html: &str| -> Vec<String> {
    let prefix = format!(r#"<script nonce="{nonce}">"#);
    let mut out = Vec::new();
    let mut scan = html;
    while let Some(s) = scan.find(&prefix) {
      let body_start = s + prefix.len();
      let end = scan[body_start..].find("</script>").expect("closing script");
      out.push(scan[body_start..body_start + end].to_owned());
      scan = &scan[body_start + end + "</script>".len()..];
    }
    out
  };

  let island_html =
    drain_html_stream(render_stream_with_options(make_page(true), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("island defer xss render");
  let standalone_html = render_to_string_with_options(make_page(false), &RenderOptions::new().with_nonce(nonce)).await.expect("standalone defer xss render");

  let island_scripts = extract_scripts(&island_html);
  let standalone_scripts = extract_scripts(&standalone_html);
  assert_eq!(island_scripts.len(), 4, "expected island runtime + 3 payloads");
  assert_eq!(standalone_scripts.len(), 4, "expected defer runtime + 3 payloads");

  let island_payloads_json = serde_json::to_string(&island_scripts[1..]).expect("island payloads json");
  let standalone_payloads_json = serde_json::to_string(&standalone_scripts[1..]).expect("standalone payloads json");

  let vm_test = format!(
    r#"
(async () => {{
  // 1. Test island_runtime.js with pre-arrival and post-arrival subscriptions.
  let islandPreXss1 = null;
  let islandPreValid = null;
  let islandCsRemoved = 0;
  const env = createIslandEnv({{
    readyState: 'complete',
    preIslands: {{
      GuardIsland(el, props, meta) {{
        islandPreXss1 = meta.deferred('xss1');
        islandPreValid = meta.deferred('valid_special');
      }},
    }},
  }});
  env.sandbox.pwned = 0;
  env.sandbox.globalThis = env.sandbox;
  env.sandbox.alert = () => {{ env.sandbox.pwned = 2; }};
  env.sandbox.document.currentScript = {{ remove() {{ islandCsRemoved++; }} }};
  env.mount({{ 'data-cordis-island': 'GuardIsland', 'data-cordis-props': '' }});

  const islandPayloads = {island_payloads_json};
  for (const src of islandPayloads) vm.runInContext(src, env.sandbox);

  assert.equal(env.sandbox.pwned, 0, 'XSS payload must not execute in island_runtime');
  assert.equal(islandCsRemoved, 3, 'all 3 payload scripts must remove themselves in island_runtime');
  await assert.rejects(islandPreXss1, (e) => e && e.name === 'SyntaxError');
  await assert.rejects(env.sandbox.window.$cordisData('xss2'), (e) => e && e.name === 'SyntaxError');
  assert.deepEqual(plain(await islandPreValid), {{
    html: '</script><!--&-->',
    q: 'a"b\\c',
    sep: 'x\u2028y\u2029z',
  }});

  // 2. Test standalone defer_runtime.js with pre-arrival and post-arrival subscriptions.
  let deferCsRemoved = 0;
  const doc = {{ currentScript: {{ remove() {{ deferCsRemoved++; }} }} }};
  const deferSandbox = {{
    document: doc,
    Object,
    Promise,
    Error,
    SyntaxError,
    JSON,
    Uint8Array,
    atob: strictAtob,
    alert() {{ deferSandbox.pwned = 2; }},
    pwned: 0,
  }};
  deferSandbox.window = deferSandbox;
  deferSandbox.globalThis = deferSandbox;
  vm.createContext(deferSandbox);
  vm.runInContext(process.env.CORDIS_DEFER_JS, deferSandbox);
  const deferPreXss1 = deferSandbox.window.$cordisData('xss1');
  const deferPreValid = deferSandbox.window.$cordisData('valid_special');

  const standalonePayloads = {standalone_payloads_json};
  for (const src of standalonePayloads) vm.runInContext(src, deferSandbox);

  assert.equal(deferSandbox.pwned, 0, 'XSS payload must not execute in defer_runtime');
  assert.equal(deferCsRemoved, 4, 'runtime + 3 payload scripts must remove themselves in defer_runtime');
  await assert.rejects(deferPreXss1, (e) => e && e.name === 'SyntaxError');
  await assert.rejects(deferSandbox.window.$cordisData('xss2'), (e) => e && e.name === 'SyntaxError');
  assert.deepEqual(plain(await deferPreValid), {{
    html: '</script><!--&-->',
    q: 'a"b\\c',
    sep: 'x\u2028y\u2029z',
  }});
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"#
  );
  run_node_vm(&vm_test, &[("CORDIS_RUNTIME_JS", &island_scripts[0]), ("CORDIS_DEFER_JS", &standalone_scripts[0])]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn buffered_and_in_order_suppress_blocked_deferred_slots_across_rawtext_and_nested_suspense() {
  use cordis_ssr::{DeferredPayload, Html, NoncePolicy, RenderOptions, StreamingMode, defer_payload, render_to_string};

  let defer_num = |k: &'static str, n: u32| defer_payload(k, async move { DeferredPayload::Json(n.to_string()) });
  let nonce = "rawt3xt_d3f3r_n0nc3_7";

  // 1. Direct deferred data inside all blocked HTML5 contexts, followed by a valid deferred slot after closing.
  let make_direct_page = || {
    document(
      "en",
      h("head").child(title("Blocked Defer Direct")).child(h("title").child(defer_num("blocked_title", 1))),
      h("body")
        .child(h("script").text("const ok = 1;").child(defer_num("blocked_script", 2)))
        .child(h("style").text(".a{color:red}").child(defer_num("blocked_style", 3)))
        .child(h("textarea").text("hello").child(defer_num("blocked_textarea", 4)))
        .child(h("xmp").child(defer_num("blocked_xmp", 5)))
        .child(h("iframe").child(defer_num("blocked_iframe", 6)))
        .child(h("noembed").child(defer_num("blocked_noembed", 7)))
        .child(h("noframes").child(defer_num("blocked_noframes", 8)))
        .child(h("noscript").child(defer_num("blocked_noscript", 9)))
        .child(h("svg").child(h("script").child(defer_num("blocked_svg_script", 10))))
        .child(raw("<!-- comment "))
        .child(defer_num("blocked_comment", 11))
        .child(raw(" -->"))
        .child(defer_num("allowed_after", 99))
        .child(h("plaintext").child(defer_num("blocked_plaintext", 12))),
    )
  };

  for (label, with_nonce) in [("with_nonce", true), ("no_nonce", false)] {
    let base_opts = if with_nonce { RenderOptions::new().with_nonce(nonce) } else { RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled) };
    let buf_html = render_to_string_with_options(make_direct_page(), &base_opts).await.expect("buffered direct");
    let io_html = drain_html_stream(render_stream_with_options(make_direct_page(), base_opts.clone().with_streaming_mode(StreamingMode::InOrder))).await.expect("in_order direct");
    let ooo_html = drain_html_stream(render_stream_with_options(make_direct_page(), base_opts.with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("ooo direct");

    for (mode, html) in [("buffered", &buf_html), ("in_order", &io_html), ("ooo", &ooo_html)] {
      for blocked in [
        "blocked_title", "blocked_script", "blocked_style", "blocked_textarea", "blocked_xmp", "blocked_iframe", "blocked_noembed", "blocked_noframes", "blocked_noscript", "blocked_svg_script",
        "blocked_comment", "blocked_plaintext",
      ] {
        assert!(!html.contains(blocked), "{label}/{mode}: blocked deferred slot leaked ({blocked}):\n{html}");
      }
      assert!(html.contains(r#"window.$cordisD("allowed_after","99")"#), "{label}/{mode}: allowed deferred slot after closed rawtext/comment missing:\n{html}");
    }
  }

  // 2. Document with ONLY blocked deferred slots stays synchronous (even with PerRequest + no nonce, because no runtime script is emitted).
  let make_only_blocked = || document("en", h("head").child(title("Only Blocked")), h("body").child(h("script").attr("nonce", "explicit-nonce").text("var x=1;").child(defer_num("never_emitted", 1))));
  let sync_html = render_to_string(make_only_blocked()).await;
  let sync_per_req = render_to_string_with_options(make_only_blocked(), &RenderOptions::default()).await.expect("only-blocked PerRequest without nonce must stay sync");
  for html in [&sync_html, &sync_per_req] {
    assert!(!html.contains("$cordisD"), "blocked deferred must emit zero scripts:\n{html}");
    assert!(html.contains("<script nonce=\"explicit-nonce\">var x=1;</script>"), "script body corrupted:\n{html}");
  }

  // 3. Async Html::Suspense inside <script>, <textarea>, <noscript>, and raw comment resolving to Html::DeferredData in InOrder and buffered modes.
  let make_nested_suspense = || {
    document(
      "en",
      h("head").child(title("Nested Suspense Defer")),
      h("body")
        .child(h("script").child(suspense(h("span").text("fb_s"), async move { fragment([Html::Text("const s = 1;".into()), defer_num("nested_script_defer", 1)]) })))
        .child(h("textarea").child(suspense(h("span").text("fb_t"), async move { fragment([Html::Text("ta_text".into()), defer_num("nested_ta_defer", 2)]) })))
        .child(h("noscript").child(suspense(h("span").text("fb_n"), async move { fragment([h("p").text("ns_text"), defer_num("nested_ns_defer", 3)]) })))
        .child(raw("<!-- "))
        .child(suspense(h("span").text("fb_c"), async move { fragment([Html::Text("comment_text".into()), defer_num("nested_comment_defer", 4)]) }))
        .child(raw(" -->"))
        .child(suspense(h("span").text("fb_ok"), async move { fragment([h("p").text("ok_body"), defer_num("nested_allowed_defer", 55)]) })),
    )
  };

  for (label, with_nonce) in [("with_nonce", true), ("no_nonce", false)] {
    let opts = if with_nonce { RenderOptions::new().with_nonce(nonce) } else { RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled) };
    let io_html = drain_html_stream(render_stream_with_options(make_nested_suspense(), opts.clone().with_streaming_mode(StreamingMode::InOrder))).await.expect("in_order nested suspense");
    let buf_html = render_to_string_with_options(make_nested_suspense(), &opts).await.expect("buffered nested suspense");
    for (mode, html) in [("in_order", &io_html), ("buffered", &buf_html)] {
      assert!(html.contains("const s = 1;"), "{label}/{mode}: missing resolved script suspense text:\n{html}");
      assert!(html.contains("ta_text"), "{label}/{mode}: missing resolved textarea suspense text:\n{html}");
      assert!(html.contains("ns_text"), "{label}/{mode}: missing resolved noscript suspense text:\n{html}");
      assert!(html.contains("comment_text"), "{label}/{mode}: missing resolved comment suspense text:\n{html}");
      for blocked in ["nested_script_defer", "nested_ta_defer", "nested_ns_defer", "nested_comment_defer"] {
        assert!(!html.contains(blocked), "{label}/{mode}: nested suspense deferred leaked ({blocked}):\n{html}");
      }
      assert!(html.contains(r#"window.$cordisD("nested_allowed_defer","55")"#), "{label}/{mode}: allowed nested suspense deferred missing:\n{html}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_signed_fast_path_roundtrip_and_structural_bounds_safety() {
  use cordis_integrity::Blake3Hasher;
  use cordis_ssr::{NoncePolicy, PostponedSlots, PostponedState, PprKey, PprKeyRing, RenderOptions, StreamingMode, postpone_with_fallback, prerender_with_options, resume};

  let key_bytes = [0x42u8; 32];
  let key = PprKey::from_bytes(key_bytes);
  let ring = PprKeyRing::new(key.clone());
  let nonce = "ppr_f4st_p4th_n0nc3_7";

  // 1. Signed round-trip prerender -> sign -> verify -> resume (OOO & InOrder) with nonces and error fallback.
  let page = document(
    "en",
    h("head").child(title("PPR Fast Path")).child(h("style").text(".hdr{color:red}")),
    h("body")
      .child(h("main").child(raw("<p>static shell</p>")).child(postpone_with_fallback("hero", h("span").text("hero_fb"), Some(h("script").text("err_fb_s")))))
      .child(h("script").text("footer_s")),
  );
  let state = prerender_with_options(page, &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.expect("prerender");
  let signed = state.to_signed_bytes(&key).expect("sign");
  let decoded = PostponedState::from_signed_bytes(&signed, &ring).expect("verify signed");
  assert_eq!(decoded, state);

  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let slots = PostponedSlots::new().insert("hero", async { h("section").text("hero_live") });
    let opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode);
    let html = drain_html_stream(resume(&decoded, slots, opts)).await.expect("resume");
    let sk_hdr = crate::expected_style_key(".hdr{color:red}");
    assert!(html.contains(&format!(r#"<style data-cordis-sk="{sk_hdr}" nonce="{nonce}">.hdr{{color:red}}</style>"#)), "{mode:?}: missing head style nonce:\n{html}");
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">footer_s</script>"#)), "{mode:?}: missing footer script nonce:\n{html}");
    assert!(html.contains("<section>hero_live</section>"), "{mode:?}: missing resolved slot:\n{html}");
  }

  // 2. Tampered MAC must be rejected.
  let mut bad_mac = signed.clone();
  bad_mac[5] ^= 0x01;
  assert!(matches!(PostponedState::from_signed_bytes(&bad_mac, &ring), Err(SsrError::Codec(_))));

  // 3. Unsigned decoders (from_bytes, from_bytes_with_limit, Deserialize) still run full HTML5 validation.
  let forged_ctx = wire_state_for_html("<textarea><script>x</script></textarea>", vec![17]);
  let forged_bytes = postcard::to_allocvec(&forged_ctx).expect("encode forged");
  assert!(matches!(PostponedState::from_bytes(&forged_bytes), Err(SsrError::Codec(_))));
  assert!(matches!(PostponedState::from_bytes_with_limit(&forged_bytes, 4096), Err(SsrError::Codec(_))));
  assert!(matches!(postcard::from_bytes::<PostponedState>(&forged_bytes), Err(postcard::Error::SerdeDeCustom)));

  // 4. validate_structural_bounds must reject malformed signed payloads without panicking.
  let sign_wire = |wire: &WireFullPostponedState| -> Vec<u8> {
    let payload = postcard::to_allocvec(wire).expect("encode wire");
    let mut hasher = Blake3Hasher::new_keyed(&key_bytes);
    hasher.update(b"cordis-ssr:ppr-state:v1").update_len_prefixed(&payload);
    let mac = *hasher.finalize().as_bytes();
    let mut env = Vec::with_capacity(33 + payload.len());
    env.push(1u8);
    env.extend_from_slice(&mac);
    env.extend_from_slice(&payload);
    env
  };

  let mut bad_emitted = wire_state_for_html("<p>ok</p>", vec![]);
  bad_emitted.emitted_bytes = 999;

  let mut bad_next_id = wire_state_for_html("<p>ok</p>", vec![]);
  bad_next_id.next_id = 1;

  let bad_nonce_oob = wire_state_for_html("<script>1</script>", vec![999]);
  let bad_nonce_unsorted = wire_state_for_html("<script>1</script><script>2</script>", vec![25, 7]);
  let bad_nonce_dup = wire_state_for_html("<script>1</script>", vec![7, 7]);
  let bad_nonce_utf8 = wire_state_for_html("<p>é</p>", vec![4]); // byte 4 is inside 2-byte 'é' (bytes 3..5)

  let make_slot_wire = |span: (usize, usize), fb: Option<&str>, fb_offs: Vec<usize>| {
    let mut w = wire_state_for_html("<p>é</p>", vec![]);
    w.next_id = 1;
    w.slots.push(WirePostponedSlot {
      id: 0,
      key: "s".into(),
      is_head: false,
      prelude_span: span,
      error_fallback_html: fb.map(str::to_owned),
      error_fallback_nonce_offsets: fb_offs,
      error_fallback_has_island: false,
    });
    w
  };
  let bad_span_oob = make_slot_wire((0, 999), None, vec![]);
  let bad_span_utf8 = make_slot_wire((3, 4), None, vec![]); // mid-UTF8 char boundary
  let bad_fb_nonce = make_slot_wire((0, 3), Some("<p>é</p>"), vec![4]);

  for (label, wire) in [
    ("emitted_bytes mismatch", bad_emitted),
    ("next_id mismatch", bad_next_id),
    ("nonce offset oob", bad_nonce_oob),
    ("nonce offsets unsorted", bad_nonce_unsorted),
    ("nonce offsets duplicate", bad_nonce_dup),
    ("nonce offset mid-utf8", bad_nonce_utf8),
    ("prelude_span oob", bad_span_oob),
    ("prelude_span mid-utf8", bad_span_utf8),
    ("error fallback nonce mid-utf8", bad_fb_nonce),
  ] {
    let env = sign_wire(&wire);
    let res = PostponedState::from_signed_bytes(&env, &ring);
    assert!(matches!(res, Err(SsrError::Codec(_))), "{label}: expected Codec error, got {res:?}");
  }
}

#[test]
fn eager_island_modulepreload_hoisting_dedupe_and_filtering() {
  let page = doc(
    [h("title").text("Islands"), link("modulepreload", "/islands/manual.js")],
    [
      island("Default", vec![1], None, h("span").text("d")).module_url("/islands/default.js"),
      island("Load", vec![1], Some(ClientDirective::Load), h("span").text("l")).module_url("/islands/load.js"),
      island("Idle", vec![1], Some(ClientDirective::Idle(None)), h("span").text("i")).module_url("/islands/idle.js"),
      island("IdleTimeout", vec![1], Some(ClientDirective::Idle(Some(500))), h("span").text("it")).module_url("  /islands/idle-to.js  "),
      island("Only", vec![1], Some(ClientDirective::Only(None)), Html::Empty).module_url("/islands/only.js"),
      island("OnlyHint", vec![1], Some(ClientDirective::Only(Some(Cow::Borrowed("wasm")))), Html::Empty).module_url("/islands/only-wasm.js"),
      // Repeated eager islands + overlap with manual <link rel="modulepreload">
      island("DupLoad", vec![2], Some(ClientDirective::Load), h("span").text("dl")).module_url("/islands/load.js"),
      island("DupManual", vec![2], Some(ClientDirective::Load), h("span").text("dm")).module_url("/islands/manual.js"),
      // Lazy directives must NOT be preloaded
      island("Visible", vec![1], Some(ClientDirective::Visible(None)), h("span").text("v")).module_url("/islands/visible.js"),
      island("VisibleMargin", vec![1], Some(ClientDirective::Visible(Some(Cow::Borrowed("200px")))), h("span").text("vm")).module_url("/islands/visible-margin.js"),
      island("Media", vec![1], Some(ClientDirective::Media(Cow::Borrowed("(min-width: 768px)"))), h("span").text("m")).module_url("/islands/media.js"),
      // Cross-origin and unsafe URLs must NOT be preloaded
      island("CrossOrigin", vec![1], Some(ClientDirective::Load), h("span").text("x")).module_url("https://evil.example/a.js"),
      island("ProtoRel", vec![1], Some(ClientDirective::Load), h("span").text("p")).module_url("//evil.example/b.js"),
      island("JsScheme", vec![1], Some(ClientDirective::Load), h("span").text("j")).module_url("javascript:alert(1)"),
      // Eager island without module_url
      island("NoUrl", vec![1], Some(ClientDirective::Load), h("span").text("n")),
    ],
  );
  let html = render_sync(page);
  let (head_part, body_part) = html.split_once("</head>").expect("head close");

  for expected in ["/islands/manual.js", "/islands/default.js", "/islands/load.js", "/islands/idle.js", "/islands/idle-to.js", "/islands/only.js", "/islands/only-wasm.js"] {
    let tag = format!(r#"<link rel="modulepreload" href="{expected}">"#);
    assert_eq!(head_part.matches(&tag).count(), 1, "expected exactly 1 {tag} in <head>, got:\n{head_part}");
    assert!(!body_part.contains(&tag), "body must not contain inline {tag}:\n{body_part}");
  }
  for omitted in ["/islands/visible.js", "/islands/visible-margin.js", "/islands/media.js", "https://evil.example/a.js", "//evil.example/b.js", "javascript:alert(1)"] {
    assert!(!head_part.contains(omitted), "<head> must omit {omitted}:\n{head_part}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn eager_island_modulepreload_link_headers_streaming_and_ppr() {
  let make_page = || {
    doc(
      [h("title").text("Preload"), link("modulepreload", "/islands/shared.js")],
      [
        island("A", vec![1], None, h("span").text("a")).module_url("/islands/default.js"),
        island("B", vec![1], Some(ClientDirective::Load), h("span").text("b")).module_url("/islands/load.js"),
        island("B2", vec![2], Some(ClientDirective::Idle(Some(250))), h("span").text("b2")).module_url("/islands/load.js"),
        island("Shared", vec![1], Some(ClientDirective::Only(Some(Cow::Borrowed("wasm")))), Html::Empty).module_url("/islands/shared.js"),
        island("LazyVis", vec![1], Some(ClientDirective::Visible(None)), h("span").text("v")).module_url("/islands/lazy-vis.js"),
        island("LazyMedia", vec![1], Some(ClientDirective::Media(Cow::Borrowed("(max-width: 600px)"))), h("span").text("m")).module_url("/islands/lazy-media.js"),
        island("Blocked", vec![1], Some(ClientDirective::Load), h("span").text("x")).module_url("https://cdn.evil.example/bad.js"),
      ],
    )
  };
  let expected_links: Vec<(String, String)> =
    ["</islands/shared.js>; rel=modulepreload", "</islands/default.js>; rel=modulepreload", "</islands/load.js>; rel=modulepreload"].into_iter().map(|v| ("link".to_owned(), v.to_owned())).collect();

  // 1. Buffered render_to_string_with_options emits deduplicated Link headers.
  let buf_opts = no_nonce_opts().with_emit_link_headers(true);
  let buf_html = render_to_string_with_options(make_page(), &buf_opts).await.expect("buffered render");
  assert_eq!(buf_opts.response.headers(), expected_links);
  let (head_part, _) = buf_html.split_once("</head>").expect("head close");
  assert_eq!(head_part.matches(r#"<link rel="modulepreload""#).count(), 3);

  // 2. Streaming SSR (OutOfOrder & InOrder) emits identical deduplicated Link headers and <head> tags.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let o = opts(mode, ErrorMode::Fallback, None, None).with_emit_link_headers(true);
    let resp = o.response.clone();
    let mut stream = render_stream_with_options(make_page(), o);
    assert_eq!(resp.headers(), expected_links, "{mode:?}");
    let mut full = String::new();
    while let Some(chunk) = stream.next().await {
      full.push_str(&chunk.expect("chunk"));
    }
    let (h_part, _) = full.split_once("</head>").expect("head close");
    assert_eq!(h_part.matches(r#"<link rel="modulepreload""#).count(), 3, "{mode:?}:\n{h_part}");
  }

  // 3. Resolved Suspense <template id="cordis-c-..."> must never contain inline <link rel="modulepreload">.
  let susp_page = doc([h("title").text("Susp")], [suspense("loading", async { island("AsyncIsland", vec![1], Some(ClientDirective::Load), h("span").text("live")).module_url("/islands/async.js") })]);
  let chunks = collect_stream(susp_page, Some(RenderOptions::new().with_nonce("n-1"))).await;
  let joined = chunks.concat();
  let (_, after_open) = joined.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("slot template open");
  let (tpl_body, _) = after_open.split_once("</template>").expect("slot template close");
  assert!(tpl_body.contains(r#"data-cordis-url="/islands/async.js""#), "slot body missing island:\n{tpl_body}");
  assert!(!tpl_body.contains(r#"<link rel="modulepreload""#), "slot <template> must not leak inline <link>:\n{tpl_body}");

  // 4. PPR prerender_with_options populates PostponedState::link_headers and prelude <head> for eager islands only.
  let ppr_page = doc(
    [h("title").text("PPR")],
    [
      island("Hero", vec![1], Some(ClientDirective::Load), h("span").text("h")).module_url("/islands/hero.js"),
      island("HeroDup", vec![2], Some(ClientDirective::Idle(None)), h("span").text("hd")).module_url("/islands/hero.js"),
      island("OnlyWasm", vec![1], Some(ClientDirective::Only(None)), Html::Empty).module_url("/islands/only.js"),
      island("BelowFold", vec![1], Some(ClientDirective::Visible(None)), h("span").text("bf")).module_url("/islands/below-fold.js"),
      island("MobileOnly", vec![1], Some(ClientDirective::Media(Cow::Borrowed("(max-width: 640px)"))), h("span").text("mo")).module_url("/islands/mobile.js"),
      island("CrossOrigin", vec![1], Some(ClientDirective::Load), h("span").text("co")).module_url("https://evil.example/ppr.js"),
      postpone("dyn", h("span").text("loading")),
    ],
  );
  let ppr_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_emit_link_headers(true);
  let state = prerender_with_options(ppr_page, &ppr_opts).await.expect("prerender");
  assert_eq!(state.link_headers(), &["</islands/hero.js>; rel=modulepreload", "</islands/only.js>; rel=modulepreload"]);
  let (prelude_head, _) = state.prelude().split_once("</head>").expect("prelude head");
  assert_eq!(prelude_head.matches(r#"<link rel="modulepreload" href="/islands/hero.js">"#).count(), 1);
  assert_eq!(prelude_head.matches(r#"<link rel="modulepreload" href="/islands/only.js">"#).count(), 1);
  for omitted in ["/islands/below-fold.js", "/islands/mobile.js", "https://evil.example/ppr.js"] {
    assert!(!prelude_head.contains(omitted), "PPR prelude <head> must omit {omitted}:\n{prelude_head}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_rawtext_isolation_suppresses_head_root_attrs_deferred_and_islands() {
  // 1. InOrder Suspense inside rawtext/RCDATA/noscript elements must not hoist head, splice root attrs, or preload islands.
  for tag in ["script", "textarea", "style", "title", "noscript"] {
    let page = doc(
      [h("title").text("Base")],
      [h(tag).child(suspense("loading", async {
        fragment([
          Html::Head(vec![meta("leaked", "yes")]),
          html_attrs().attr("data-leaked-html", "1"),
          body_attrs().attr("data-leaked-body", "1"),
          island("RawIsland", vec![1], Some(ClientDirective::Load), h("span").text("x")).module_url("/islands/raw.js"),
        ])
      }))],
    );
    let o = in_order_opts(ErrorMode::Fallback).with_emit_link_headers(true);
    let resp = o.response.clone();
    let out = collect_stream_str(page, Some(o)).await;
    assert!(!out.contains("$cordisRC(") && !out.contains("$cordisRA(") && !out.contains(r#"<template id="cordis-head-"#), "{tag} emitted swap markup: {out}");
    let (head_part, _) = out.split_once("</head>").expect("head close");
    assert!(!head_part.contains("leaked"), "{tag} leaked meta into head: {head_part}");
    assert!(!head_part.contains("/islands/raw.js"), "{tag} leaked preload into head: {head_part}");
    assert!(!out.contains("data-leaked-html") && !out.contains("data-leaked-body"), "{tag} leaked root attrs: {out}");
    assert!(resp.headers().is_empty(), "{tag} leaked Link headers: {:?}", resp.headers());
  }

  // 2. Unclosed rawtext <script> emitted by an earlier InOrder slot must block inline swap/root-attr/deferred scripts in sibling slots.
  let unclosed_page = doc(
    [h("title").text("Unclosed")],
    [
      suspense("a", async { raw("<script>var a = 1;") }),
      suspense("b", async { fragment([Html::Head(vec![meta("after-raw", "1")]), body_attrs().attr("data-after-raw", "1"), Html::from("var b = 2;</script>")]) }),
      defer_bytes("k", async { b"secret".to_vec() }),
    ],
  );
  let out = collect_stream_str(unclosed_page, Some(in_order_opts(ErrorMode::Fallback))).await;
  assert!(!out.contains("$cordisRC(") && !out.contains("$cordisRA(") && !out.contains("cordis-ha-"), "unclosed rawtext must block inline scripts:\n{out}");
  assert!(!out.contains("cordis-data-k"), "unclosed rawtext must block deferred data script:\n{out}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_modulepreload_scoping_in_order_suspense_and_inert_template() {
  // 1. InOrder and Googlebot/2.1 streams hoist shell islands declared AFTER a Suspense boundary into <head> and Link headers in document order, swap-free.
  let make_shell_after_suspense = || {
    doc(
      [h("title").text("ShellOrder"), stylesheet("/css/base.css")],
      [
        island("First", vec![1], Some(ClientDirective::Load), h("span").text("1")).module_url("/islands/first.js"),
        suspense("loading", async { h("p").text("done") }),
        island("Second", vec![2], Some(ClientDirective::Idle(None)), h("span").text("2")).module_url("/islands/second.js"),
      ],
    )
  };
  let expected_links = vec![
    ("link".to_owned(), "</css/base.css>; rel=preload; as=style".to_owned()),
    ("link".to_owned(), "</islands/first.js>; rel=modulepreload".to_owned()),
    ("link".to_owned(), "</islands/second.js>; rel=modulepreload".to_owned()),
  ];
  for (label, o) in [
    ("in-order", in_order_opts(ErrorMode::Fallback).with_emit_link_headers(true)),
    ("googlebot", no_nonce_opts().with_user_agent(Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")).with_emit_link_headers(true)),
  ] {
    let resp = o.response.clone();
    let out = collect_stream_str(make_shell_after_suspense(), Some(o)).await;
    assert_eq!(resp.headers(), expected_links, "{label}");
    let (head_part, _) = out.split_once("</head>").expect("head close");
    let pos_first = head_part.find(r#"<link rel="modulepreload" href="/islands/first.js">"#).expect("first preload");
    let pos_second = head_part.find(r#"<link rel="modulepreload" href="/islands/second.js">"#).expect("second preload");
    assert!(pos_first < pos_second, "{label} document order broken:\n{head_part}");
    assert!(!out.contains("cordis-head") && !out.contains("$cordisRC("), "{label} must stay swap-free:\n{out}");
  }

  // 2. Resolved Suspense islands in both OutOfOrder and InOrder must not emit cordis-head templates or hoist preloads.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let page =
      doc([h("title").text("AsyncIsland")], [suspense("loading", async { island("AsyncOnly", vec![1], Some(ClientDirective::Load), h("span").text("ok")).module_url("/islands/async-only.js") })]);
    let o = opts(mode, ErrorMode::Fallback, None, None).with_emit_link_headers(true);
    let resp = o.response.clone();
    let out = collect_stream_str(page, Some(o)).await;
    let (head_part, _) = out.split_once("</head>").expect("head close");
    assert!(!head_part.contains("/islands/async-only.js"), "{mode:?} hoisted suspense island:\n{head_part}");
    assert!(!out.contains(r#"<template id="cordis-head-"#), "{mode:?} emitted redundant cordis-head template:\n{out}");
    assert!(resp.headers().is_empty(), "{mode:?} emitted Link header for suspense island: {:?}", resp.headers());
  }

  // 3. Eager islands inside structured or raw <template> must not hoist preloads, while island runtime is still emitted.
  let make_tmpl_page = || {
    doc(
      [h("title").text("InertTmpl")],
      [
        h("template").child(island("InertStruct", vec![1], Some(ClientDirective::Load), h("span").text("s")).module_url("/islands/inert-struct.js")),
        raw("<template>"),
        island("InertRaw", vec![2], Some(ClientDirective::Load), h("span").text("r")).module_url("/islands/inert-raw.js"),
        raw("</template>"),
        island("Live", vec![3], Some(ClientDirective::Load), h("span").text("l")).module_url("/islands/live.js"),
      ],
    )
  };
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let o = opts(mode, ErrorMode::Fallback, None, None).with_emit_link_headers(true);
    let resp = o.response.clone();
    let out = collect_stream_str(make_tmpl_page(), Some(o)).await;
    let (head_part, _) = out.split_once("</head>").expect("head close");
    assert!(head_part.contains(r#"<link rel="modulepreload" href="/islands/live.js">"#), "{mode:?} missing live preload");
    assert!(!head_part.contains("/islands/inert-struct.js"), "{mode:?} hoisted structured template island");
    assert!(!head_part.contains("/islands/inert-raw.js"), "{mode:?} hoisted raw template island");
    assert_eq!(resp.headers(), vec![("link".to_owned(), "</islands/live.js>; rel=modulepreload".to_owned())], "{mode:?}");
    assert!(out.contains("cordis-island"), "{mode:?} missing island runtime");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_options_validate_nonce_and_typed_chunk_fast_path_and_fallback() {
  // 1. RenderOptions::validate_nonce fail-closed contract.
  assert_eq!(RenderOptions::new().validate_nonce(), Err(SsrError::from("missing CSP nonce for NoncePolicy::PerRequest")));
  assert_eq!(RenderOptions::new().with_nonce("bad nonce!").validate_nonce(), Err(SsrError::from("invalid CSP nonce")));
  assert_eq!(RenderOptions::new().with_nonce("valid_Nonce-123").validate_nonce().unwrap(), Some("valid_Nonce-123"));
  assert_eq!(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).validate_nonce().unwrap(), None);
  assert_eq!(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad nonce!").validate_nonce(), Err(SsrError::from("invalid CSP nonce")));
  assert_eq!(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("explicit-ok").validate_nonce().unwrap(), Some("explicit-ok"));

  // 2. Html::TypedChunk CLEAN parity across sync, OOO, and InOrder + safe fallback inside <svg>/<script> and dirty </template> escaping.
  let clean_html = r#"<section class="card"><h1>Title</h1><p>Hello &amp; world</p></section>"#;
  let make_page = |use_typed: bool| {
    let chunk = if use_typed { verified_chunk(clean_html) } else { raw(clean_html) };
    doc([h("title").text("Typed")], [chunk, suspense("loading", async { verified_chunk("<p>resolved</p>") })])
  };
  assert_eq!(render_to_string(make_page(true)).await, render_to_string(make_page(false)).await);
  assert_eq!(collect_stream_str(make_page(true), Some(no_nonce_opts())).await, collect_stream_str(make_page(false), Some(no_nonce_opts())).await,);
  assert_eq!(collect_stream_str(make_page(true), Some(in_order_opts(ErrorMode::Fallback))).await, collect_stream_str(make_page(false), Some(in_order_opts(ErrorMode::Fallback))).await,);

  // Dirty TypedChunk containing </template> inside OOO suspense must be safely escaped.
  let dirty_susp = doc([h("title").text("Dirty")], [suspense("loading", async { verified_chunk("<div>ok</template><script>xss()</script></div>") })]);
  let out = collect_stream_str(dirty_susp, Some(no_nonce_opts())).await;
  let (_, after_open) = out.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("slot open");
  let (tpl_body, _) = after_open.split_once("</template>").expect("slot close");
  assert!(!tpl_body.contains("</template>"), "dirty chunk broke out of template: {tpl_body}");

  // Clean TypedChunk inside raw <svg> preserves foreign context so subsequent <script> is not nonced.
  let svg_page = doc([h("title").text("Svg")], [raw("<svg>"), verified_chunk("<g><title>t</title></g>"), verified_chunk("<g></g>"), raw("<script>inSvg()</script></svg>")]);
  let svg_out = render_to_string_with_options(svg_page, &RenderOptions::new().with_nonce("n123")).await.unwrap();
  assert!(svg_out.contains("<script>inSvg()</script>"), "svg foreign context lost: {svg_out}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_preload_suppressed_in_rawtext_and_comments_across_blocking_in_order_and_ppr() {
  let make_page = || {
    doc(
      [h("title").text("PreloadGuard")],
      [
        raw("<!--"),
        island("InComment", vec![1], Some(ClientDirective::Load), h("span").text("c")).module_url("/islands/in-comment.js"),
        raw("-->"),
        h("textarea").child(island("InTextarea", vec![2], Some(ClientDirective::Load), h("span").text("t")).module_url("/islands/in-textarea.js")),
        h("script").child(island("InScript", vec![3], Some(ClientDirective::Load), h("span").text("s")).module_url("/islands/in-script.js")),
        h("noscript").child(island("InNoscript", vec![4], Some(ClientDirective::Load), h("span").text("n")).module_url("/islands/in-noscript.js")),
        island("Live", vec![5], Some(ClientDirective::Load), h("span").text("ok")).module_url("/islands/live.js"),
      ],
    )
  };
  let blocked_urls = ["/islands/in-comment.js", "/islands/in-textarea.js", "/islands/in-script.js", "/islands/in-noscript.js"];

  // 1. Blocking render_to_string_with_options (no async boundary).
  let blocking_opts = no_nonce_opts().with_emit_link_headers(true);
  let blocking_resp = blocking_opts.response.clone();
  let blocking_out = render_to_string_with_options(make_page(), &blocking_opts).await.unwrap();
  let (blocking_head, _) = blocking_out.split_once("</head>").expect("blocking head");
  assert!(blocking_head.contains(r#"<link rel="modulepreload" href="/islands/live.js">"#), "blocking missing live preload:\n{blocking_head}");
  for url in blocked_urls {
    assert!(!blocking_head.contains(url), "blocking leaked preload {url}:\n{blocking_head}");
  }
  assert_eq!(blocking_resp.headers(), vec![("link".to_owned(), "</islands/live.js>; rel=modulepreload".to_owned())]);

  // 2. Pre-async InOrder stream (islands appear before the first Suspense boundary).
  let in_order_page = doc(
    [h("title").text("PreloadGuardInOrder")],
    [
      raw("<!--"),
      island("InComment", vec![1], Some(ClientDirective::Load), h("span").text("c")).module_url("/islands/in-comment.js"),
      raw("-->"),
      h("textarea").child(island("InTextarea", vec![2], Some(ClientDirective::Load), h("span").text("t")).module_url("/islands/in-textarea.js")),
      h("script").child(island("InScript", vec![3], Some(ClientDirective::Load), h("span").text("s")).module_url("/islands/in-script.js")),
      h("noscript").child(island("InNoscript", vec![4], Some(ClientDirective::Load), h("span").text("n")).module_url("/islands/in-noscript.js")),
      island("Live", vec![5], Some(ClientDirective::Load), h("span").text("ok")).module_url("/islands/live.js"),
      suspense("loading", async { h("p").text("done") }),
    ],
  );
  let io_opts = in_order_opts(ErrorMode::Fallback).with_emit_link_headers(true);
  let io_resp = io_opts.response.clone();
  let io_out = collect_stream_str(in_order_page, Some(io_opts)).await;
  let (io_head, _) = io_out.split_once("</head>").expect("in-order head");
  assert!(io_head.contains(r#"<link rel="modulepreload" href="/islands/live.js">"#), "in-order missing live preload:\n{io_head}");
  for url in blocked_urls {
    assert!(!io_head.contains(url), "in-order leaked preload {url}:\n{io_head}");
  }
  assert_eq!(io_resp.headers(), vec![("link".to_owned(), "</islands/live.js>; rel=modulepreload".to_owned())]);

  // 3. PPR prerender + prepare_resume.
  let ppr_shell = document(
    "en",
    h("head").child(title("PreloadGuardPpr")),
    h("body").children([
      raw("<!--"),
      island("InComment", vec![1], Some(ClientDirective::Load), h("span").text("c")).module_url("/islands/in-comment.js"),
      raw("-->"),
      h("textarea").child(island("InTextarea", vec![2], Some(ClientDirective::Load), h("span").text("t")).module_url("/islands/in-textarea.js")),
      h("script").child(island("InScript", vec![3], Some(ClientDirective::Load), h("span").text("s")).module_url("/islands/in-script.js")),
      h("noscript").child(island("InNoscript", vec![4], Some(ClientDirective::Load), h("span").text("n")).module_url("/islands/in-noscript.js")),
      island("Live", vec![5], Some(ClientDirective::Load), h("span").text("ok")).module_url("/islands/live.js"),
      postpone("main", h("span").text("loading")),
    ]),
  );
  let ppr_state = prerender(ppr_shell).await.expect("prerender ok");
  let prepared = prepare_resume(&ppr_state, PostponedSlots::new().insert("main", async { h("div").text("resumed") }), RenderOptions::new().with_nonce("ppr-n").with_emit_link_headers(true))
    .expect("prepare_resume");
  assert!(prepared.link_headers().iter().any(|l| l.contains("/islands/live.js")), "ppr missing live Link header: {:?}", prepared.link_headers());
  for url in blocked_urls {
    assert!(!prepared.link_headers().iter().any(|l| l.contains(url)), "ppr leaked Link header {url}: {:?}", prepared.link_headers());
  }
  let mut ppr_stream = prepared.into_stream();
  let mut ppr_out = String::new();
  while let Some(c) = ppr_stream.next().await {
    ppr_out.push_str(&c.unwrap());
  }
  let (ppr_head, _) = ppr_out.split_once("</head>").expect("ppr head");
  assert!(ppr_head.contains(r#"<link rel="modulepreload" href="/islands/live.js">"#), "ppr missing live preload:\n{ppr_head}");
  for url in blocked_urls {
    assert!(!ppr_head.contains(url), "ppr leaked preload {url}:\n{ppr_head}");
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn in_order_pre_flush_fast_slot_preserves_rawtext_and_comment_scanner_state() {
  for (label, opener, closer) in [("textarea", "<textarea>open", "</textarea>"), ("script", "<script>const x = 1;", "</script>"), ("comment", "<!-- open comment", "-->")] {
    let (r1, g1) = make_gate();
    let (r2, g2) = make_gate();
    let open_str = opener.to_owned();
    let close_str = closer.to_owned();
    // No static prefix or <head> shell: first poll's begin_head_flush returns None, leaving self.flushed == false
    // when front Seg::Slot resolves on the fast path in InOrderMode::poll_step.
    let page = fragment([
      suspense("fb1", async move {
        g1.await;
        raw(open_str)
      }),
      suspense("fb2", async move {
        g2.await;
        fragment([head([meta("x-late", "1")]), defer_json("k", async { serde_json::json!({"v": 1}) }), raw(close_str)])
      }),
    ]);
    let mut stream = render_stream_with_options(page, in_order_opts(ErrorMode::Fallback));
    r1();
    let first = next_ok(&mut stream).await;
    assert_eq!(first, opener, "{label}: first flushed chunk must be the fast-slot opener");
    r2();
    let mut rest = String::new();
    while let Some(c) = stream.next().await {
      rest.push_str(&c.unwrap());
    }
    let full = format!("{first}{rest}");
    let (_, after_open) = full.split_once(opener).expect("opener present");
    let (inside, _) = after_open.split_once(closer).expect("closer present");
    assert!(!inside.contains("<script") && !inside.contains("$cordis") && !inside.contains("cordis-head"), "{label}: swap/defer script leaked inside rawtext/comment:\n{inside}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn verified_chunk_and_clean_html_validator_seal_contract() {
  use cordis_ssr::{__internal::CleanHtmlValidator, verified_chunk};
  let mut good = CleanHtmlValidator::default();
  good.feed_chunk("<div><a href=\"/ok\">ok</a></div>");
  assert!(good.finish().is_clean(), "valid HTML chunk must certify CLEAN");

  let mut evil = CleanHtmlValidator::default();
  evil.feed_chunk("</template><script>xss()</script>");
  assert!(!evil.finish().is_clean(), "</template> breakout must not certify CLEAN");

  // Unclean chunks passed through verified_chunk must fail closed for both HTML5 context tracking (CSP nonce suppression inside comments) and template escaping.
  let nonce = "SealNonce1234567";
  let page = fragment([
    verified_chunk("<!--"),
    h("script").text("inComment()"),
    verified_chunk("-->"),
    verified_chunk("<div>clean</div>"),
    h("script").text("afterClean()"),
    suspense("loading", async move { verified_chunk("</template><script>xss()</script>") }),
    suspense("loading2", async move { verified_chunk("<!-- comment --><script>xss2()</script>") }),
  ]);
  let out = collect_stream_str(page, Some(RenderOptions::new().with_nonce(nonce))).await;
  assert!(out.contains("<!--<script>inComment()</script>-->"), "dirty <!-- verified_chunk must suppress nonce inside comment: {out}");
  assert!(out.contains(&format!(r#"<script nonce="{nonce}">afterClean()</script>"#)), "script after clean verified_chunk missing nonce: {out}");
  for id in [0, 1] {
    let open = format!(r#"<template id="cordis-c-{id}" data-cordis-c="{id}">"#);
    let (_, after) = out.split_once(&open).expect("template open");
    let (body, _) = after.split_once("</template>").expect("template close");
    assert!(!body.contains("</template>"), "unclean chunk {id} broke out of OOO template: {body}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_in_order_error_fallback_scripts_require_and_inject_nonce() {
  async fn drain(mut s: impl futures_util::Stream<Item = Result<String, SsrError>> + Unpin) -> String {
    let mut out = String::new();
    while let Some(c) = s.next().await {
      out.push_str(&c.unwrap());
    }
    out
  }

  // 1. Error fallback with <script> requires a per-request nonce in InOrder PPR resume.
  let script_fb_tree = document("en", h("head"), h("body").child(postpone_with_fallback("s", h("span").text("loading"), Some(h("script").text("errFallback()")))));
  let state = prerender(script_fb_tree).await.expect("prerender script fallback");
  let missing =
    prepare_resume(&state, PostponedSlots::new().try_insert("s", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }), RenderOptions::new().with_streaming_mode(StreamingMode::InOrder));
  let Err(err) = missing else {
    panic!("InOrder PPR resume with script error fallback must reject missing per-request nonce");
  };
  assert_eq!(err, SsrError::from("missing CSP nonce for NoncePolicy::PerRequest"));

  let with_nonce = prepare_resume(
    &state,
    PostponedSlots::new().try_insert("s", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }),
    RenderOptions::new().with_streaming_mode(StreamingMode::InOrder).with_nonce("ppr-err-n"),
  )
  .expect("InOrder PPR resume with valid nonce");
  let out = drain(with_nonce.into_stream()).await;
  assert!(out.contains(r#"<script nonce="ppr-err-n">errFallback()</script>"#), "missing nonce on error fallback script: {out}");

  let disabled = prepare_resume(
    &state,
    PostponedSlots::new().try_insert("s", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }),
    RenderOptions::new().with_streaming_mode(StreamingMode::InOrder).with_nonce_policy(NoncePolicy::Disabled),
  )
  .expect("NoncePolicy::Disabled must allow script error fallback");
  let out_dis = drain(disabled.into_stream()).await;
  assert!(out_dis.contains("<script>errFallback()</script>"), "disabled policy fallback missing: {out_dis}");

  // 2. Error fallback with an island also requires a per-request nonce in InOrder PPR resume.
  let island_fb_tree = document("en", h("head"), h("body").child(postpone_with_fallback("s", h("span").text("loading"), Some(make_island("ErrWidget", Some(ClientDirective::Load))))));
  let island_state = prerender(island_fb_tree).await.expect("prerender island fallback");
  let Err(err) = prepare_resume(
    &island_state,
    PostponedSlots::new().try_insert("s", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }),
    RenderOptions::new().with_streaming_mode(StreamingMode::InOrder),
  ) else {
    panic!("InOrder PPR resume with island error fallback must reject missing per-request nonce");
  };
  assert_eq!(err, SsrError::from("missing CSP nonce for NoncePolicy::PerRequest"));

  // 3. Plain-HTML error fallback still resumes without a nonce in InOrder mode.
  let plain_fb_tree = document("en", h("head"), h("body").child(postpone_with_fallback("s", h("span").text("loading"), Some(h("p").text("plain err")))));
  let plain_state = prerender(plain_fb_tree).await.expect("prerender plain fallback");
  let plain_res = prepare_resume(
    &plain_state,
    PostponedSlots::new().try_insert("s", async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }),
    RenderOptions::new().with_streaming_mode(StreamingMode::InOrder),
  )
  .expect("plain-HTML error fallback must not require nonce");
  let plain_out = drain(plain_res.into_stream()).await;
  assert!(plain_out.contains("<p>plain err</p>"), "plain fallback missing: {plain_out}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn in_order_suspense_slots_suppress_nonces_across_rawtext_rcdata_comment_foreign_and_nested() {
  let nonce = "secret-n1";
  let cases: &[(&str, &str, &str, bool)] = &[
    ("textarea", "<textarea>", "</textarea>", true),
    ("title", "<title>", "</title>", true),
    ("script", "<script nonce=\"outer\">", "</script>", true),
    ("style", "<style nonce=\"outer\">", "</style>", true),
    ("comment", "<!-- ", " -->", true),
    ("xmp", "<xmp>", "</xmp>", true),
    ("noscript", "<noscript>", "</noscript>", false),
    ("plaintext", "<plaintext>", "", true),
    ("svg-script", "<svg><script nonce=\"outer\">", "</script></svg>", true),
  ];

  for &(label, open, close, must_suppress) in cases {
    for inner in [|| h("script").text("x()"), || h("style").text("a{}")] {
      let make_tree = || fragment([raw(open), suspense("loading", async move { inner() }), raw(close)]);
      let opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder);
      let streamed = collect_stream_str(make_tree(), Some(opts.clone())).await;
      let buffered = render_to_string_with_options(make_tree(), &opts).await.expect("buffered ok");
      let sync_out = render_to_string_with_options(fragment([raw(open), inner(), raw(close)]), &opts).await.expect("sync ok");
      if must_suppress {
        assert!(!streamed.contains(nonce), "{label} InOrder streamed leaked nonce: {streamed}");
        assert!(!buffered.contains(nonce), "{label} buffered leaked nonce: {buffered}");
      }
      assert_eq!(buffered, sync_out, "{label} buffered vs sync parity mismatch");
      assert_eq!(streamed, sync_out, "{label} streamed vs sync parity mismatch");
    }
  }

  // Nested Suspense and error fallback inside <textarea> also inherit outer Html5Scanner and suppress nonces.
  let nested_opts = RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder);
  let nested_tree = || fragment([raw("<textarea>"), suspense("l1", async { suspense("l2", async { h("script").text("nested()") }) }), raw("</textarea>")]);
  let nested_stream = collect_stream_str(nested_tree(), Some(nested_opts.clone())).await;
  let nested_buf = render_to_string_with_options(nested_tree(), &nested_opts).await.expect("nested buf");
  assert!(!nested_stream.contains(nonce) && !nested_buf.contains(nonce), "nested suspense leaked nonce: stream={nested_stream}, buf={nested_buf}");

  let err_tree =
    || fragment([raw("<textarea>"), try_suspense_with_fallback("l1", Some(h("script").text("fb()")), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }), raw("</textarea>")]);
  let err_stream = collect_stream_str(err_tree(), Some(nested_opts.clone())).await;
  let err_buf = render_to_string_with_options(err_tree(), &nested_opts).await.expect("err buf");
  assert!(!err_stream.contains(nonce) && !err_buf.contains(nonce), "error fallback leaked nonce: stream={err_stream}, buf={err_buf}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn inert_context_blocks_head_capture_and_hoisting_across_modes() {
  let inert_nodes = || fragment([h("head").child(meta("bad-tag", "1")), Html::Head(vec![meta("bad-hoist", "1")]), html_attrs().attr("data-bad-html", "1"), body_attrs().attr("data-bad-body", "1")]);

  for (label, open, close) in [("comment", "<!--", "-->"), ("textarea", "<textarea>", "</textarea>"), ("script", "<script>", "</script>"), ("template", "<template>", "</template>")] {
    let make_doc = || {
      fragment([
        raw(open),
        inert_nodes(),
        raw(close),
        raw("<!doctype html><html>"),
        h("head").child(meta("good", "1")),
        h("body").children([Html::Head(vec![meta("hoisted-ok", "1")]), html_attrs().attr("lang", "en"), body_attrs().attr("data-ok", "1"), suspense("loading", async { h("p").text("ok") })]),
        raw("</html>"),
      ])
    };
    let opts_ooo = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
    let opts_io = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder);
    let buf = render_to_string_with_options(make_doc(), &opts_ooo).await.expect("buffered ok");
    let ooo = collect_stream_str(make_doc(), Some(opts_ooo)).await;
    let io = collect_stream_str(make_doc(), Some(opts_io)).await;
    for (mode_name, out) in [("buffered", &buf), ("ooo", &ooo), ("in_order", &io)] {
      assert!(!out.contains("bad-hoist"), "{label}/{mode_name}: inert Html::Head hoisted: {out}");
      assert!(!out.contains("data-bad-html"), "{label}/{mode_name}: inert HtmlAttrs hoisted: {out}");
      assert!(!out.contains("data-bad-body"), "{label}/{mode_name}: inert BodyAttrs hoisted: {out}");
      assert!(out.contains(r#"<meta name="good" content="1">"#), "{label}/{mode_name}: real <head> missing: {out}");
      assert!(out.contains(r#"<meta name="hoisted-ok" content="1">"#), "{label}/{mode_name}: real hoisted head missing: {out}");
      assert!(out.contains(r#"lang="en""#) && out.contains(r#"data-ok="1""#), "{label}/{mode_name}: real root attrs missing: {out}");
    }

    // Prerender path must also block inert head/attrs while hoisting real head/attrs.
    let ppr_tree = fragment([
      raw(open),
      inert_nodes(),
      raw(close),
      raw("<!doctype html><html>"),
      h("head").child(meta("good", "1")),
      h("body").children([Html::Head(vec![meta("hoisted-ok", "1")]), html_attrs().attr("lang", "en"), body_attrs().attr("data-ok", "1"), postpone("s", h("span").text("l"))]),
      raw("</html>"),
    ]);
    let ppr_state = prerender(ppr_tree).await.expect("prerender ok");
    let mut ppr_stream = prepare_resume(&ppr_state, PostponedSlots::new().insert("s", async { h("p").text("done") }), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled))
      .expect("prepare_resume")
      .into_stream();
    let mut ppr_out = String::new();
    while let Some(c) = ppr_stream.next().await {
      ppr_out.push_str(&c.unwrap());
    }
    assert!(!ppr_out.contains("bad-hoist") && !ppr_out.contains("data-bad-html") && !ppr_out.contains("data-bad-body"), "{label}/ppr: inert head/attrs hoisted: {ppr_out}");
    assert!(ppr_out.contains(r#"<meta name="hoisted-ok" content="1">"#), "{label}/ppr: real hoisted head missing: {ppr_out}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn style_dedup_blake3_explicit_keys_wasm_fragments_and_streaming() {
  use cordis_ssr::{HeadElement, PostponedSlots, PostponedState, PprKey, PprKeyRing, is_safe_head_element, postpone, prerender_with_options, render_head_elements, resume, sanitize_precedence};

  // 1. Repeated Rust components hoisting identical inline <style> emit once with BLAKE3 data-cordis-sk
  let card_css = ".card{display:grid;gap:8px}";
  let card_sk = crate::expected_style_key(card_css);
  let mut body = Vec::new();
  for i in 0..10 {
    body.push(fragment([Html::Head(vec![style(card_css)]), h("div").text(format!("card-{i}"))]));
  }
  body.push(Html::Head(vec![
    // Explicit data-cordis-sk deduplicates even if CSS differs (first wins)
    style(".btn{color:blue}").attr("data-cordis-sk", "btn-key"),
    style(".btn{color:red}").attr("data-cordis-sk", "btn-key"),
    // Explicit href deduplicates (first wins)
    style(".badge{padding:2px}").attr("href", "badge-key"),
    style(".badge{padding:9px}").attr("href", "badge-key"),
    // Multi-child fragment style hashes identically to single-child style
    h("style").children([raw(".card{"), raw("display:grid;gap:8px}")]),
    // Distinct style gets its own hash
    style(".footer{margin:0}"),
  ]));
  let rendered = render_sync(doc([title("Dedup")], body));
  assert_eq!(rendered.matches(&format!(r#"data-cordis-sk="{card_sk}""#)).count(), 1, "card style must emit once:\n{rendered}");
  assert_eq!(rendered.matches(".card{display:grid;gap:8px}").count(), 1);
  assert_eq!(rendered.matches(r#"data-cordis-sk="btn-key""#).count(), 1);
  assert!(rendered.contains(".btn{color:blue}") && !rendered.contains(".btn{color:red}"));
  assert_eq!(rendered.matches(r#"href="badge-key""#).count(), 1);
  assert!(rendered.contains(".badge{padding:2px}") && !rendered.contains(".badge{padding:9px}"));
  assert!(rendered.contains(&format!(r#"<style data-cordis-sk="{}">.footer{{margin:0}}</style>"#, crate::expected_style_key(".footer{margin:0}"))));

  // 2. Repeated WASM FragmentResponse plugins deduplicate identical HeadElement::Style and StyleBlock
  let frag_a = FragmentResponse {
    slot_id: 1,
    head: vec![
      HeadElement::Style(".wasm{color:teal}".into()),
      HeadElement::StyleBlock { css: ".wasm-base{margin:0}".into(), precedence: Some("base".into()), key: Some("wb".into()) },
      HeadElement::Stylesheet { href: "/plugins/a.css".into(), precedence: Some("components".into()) },
    ],
    body: FragmentBody::Text("A".into()),
  };
  let frag_b = FragmentResponse {
    slot_id: 2,
    head: vec![
      HeadElement::Style(".wasm{color:teal}".into()),
      HeadElement::StyleBlock { css: ".wasm-base{margin:9px}".into(), precedence: Some("base".into()), key: Some("wb".into()) },
      HeadElement::Stylesheet { href: "/plugins/a.css".into(), precedence: Some("components".into()) },
    ],
    body: FragmentBody::Text("B".into()),
  };
  let frag_html = render_sync(doc([title("WASM")], [frag_a.into_html().unwrap(), frag_b.into_html().unwrap()]));
  assert_eq!(frag_html.matches(".wasm{color:teal}").count(), 1, "WASM style dedup failed:\n{frag_html}");
  assert_eq!(frag_html.matches(r#"data-cordis-sk="wb""#).count(), 1);
  assert!(frag_html.contains(".wasm-base{margin:0}") && !frag_html.contains(".wasm-base{margin:9px}"));
  assert_eq!(frag_html.matches(r#"href="/plugins/a.css""#).count(), 1);
  // Precedence order: base StyleBlock precedes components Stylesheet
  assert!(frag_html.find(r#"data-cordis-p="base""#).unwrap() < frag_html.find(r#"href="/plugins/a.css""#).unwrap());

  // 3. Strict precedence & key sanitization in sanitize_precedence and HeadElement
  for valid in ["reset", "base", "components", "my-layer_01", "  utilities  "] {
    assert!(sanitize_precedence(valid).is_some(), "expected valid precedence: {valid:?}");
  }
  for invalid in ["", "   ", "bad space", "bad\"quote", "bad<tag>", "a;b", "a/b", &"a".repeat(65), "café"] {
    assert!(sanitize_precedence(invalid).is_none(), "expected invalid precedence: {invalid:?}");
    let bad_block = HeadElement::StyleBlock { css: "p{}".into(), precedence: Some(invalid.into()), key: None };
    let bad_key = HeadElement::StyleBlock { css: "p{}".into(), precedence: None, key: Some(invalid.into()) };
    let bad_sheet = HeadElement::Stylesheet { href: "/ok.css".into(), precedence: Some(invalid.into()) };
    for el in [bad_block, bad_key, bad_sheet] {
      assert!(!is_safe_head_element(&el) && render_head_elements(&[el]).is_empty(), "invalid token must be rejected: {invalid:?}");
    }
  }
  // Cross-origin Stylesheet rejected; same-origin accepted
  for bad_href in ["https://evil.example/a.css", "//evil.example/a.css", "javascript:alert(1)", ""] {
    let el = HeadElement::Stylesheet { href: bad_href.into(), precedence: Some("base".into()) };
    assert!(!is_safe_head_element(&el) && render_head_elements(&[el]).is_empty());
  }
  let ok_block = HeadElement::StyleBlock { css: "p{color:red}".into(), precedence: Some("base".into()), key: Some("k1".into()) };
  assert_eq!(render_head_elements(&[ok_block]), r#"<style data-cordis-p="base" data-cordis-sk="k1">p{color:red}</style>"#);

  // 4. Streaming Suspense dedup across shell + late chunks (OutOfOrder & InOrder) with CSP nonce
  let nonce = "StyleNonce_12345";
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let page = doc(
      [title("Stream Style Dedup"), style(".shared{color:navy}")],
      [
        suspense("loading-1", async { fragment([Html::Head(vec![style(".shared{color:navy}"), style(".late{color:green}")]), h("p").text("s1")]) }),
        suspense("loading-2", async { fragment([Html::Head(vec![style(".late{color:green}")]), h("p").text("s2")]) }),
      ],
    );
    let out = collect_stream_str(page, Some(RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode))).await;
    assert_eq!(out.matches(".shared{color:navy}").count(), 1, "{mode:?}: shared style duplicated:\n{out}");
    assert_eq!(out.matches(".late{color:green}").count(), 1, "{mode:?}: late style duplicated:\n{out}");
    assert!(out.contains(&format!(r#"data-cordis-sk="{}" nonce="{nonce}""#, crate::expected_style_key(".shared{color:navy}"))), "{mode:?}: nonce missing:\n{out}");
    assert!(out.contains(&format!(r#"data-cordis-sk="{}" nonce="{nonce}""#, crate::expected_style_key(".late{color:green}"))), "{mode:?}: late nonce missing:\n{out}");
  }

  // 5. PPR PostponedState serialization preserves HeadKey::Style across resume
  let ppr_page = doc([title("PPR Style Dedup"), style(".ppr-shell{margin:0}")], [postpone("slot", h("span").text("loading"))]);
  let state = prerender_with_options(ppr_page, &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.expect("prerender");
  let key = PprKey::from_bytes([0x77u8; 32]);
  let signed = state.to_signed_bytes(&key).expect("sign");
  let restored = PostponedState::from_signed_bytes(&signed, &PprKeyRing::new(key)).expect("verify");
  let raw_bytes = state.to_bytes().expect("to_bytes");
  assert_eq!(PostponedState::from_bytes(&raw_bytes).expect("from_bytes"), state);
  let resumed = drain_html_stream(resume(
    &restored,
    PostponedSlots::new().insert("slot", async { fragment([Html::Head(vec![style(".ppr-shell{margin:0}"), style(".ppr-new{color:blue}")]), h("div").text("done")]) }),
    RenderOptions::new().with_nonce(nonce),
  ))
  .await
  .expect("resume");
  assert_eq!(resumed.matches(".ppr-shell{margin:0}").count(), 1, "PPR resume must dedup shell style:\n{resumed}");
  assert_eq!(resumed.matches(".ppr-new{color:blue}").count(), 1, "PPR resume must emit new style:\n{resumed}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn style_precedence_buckets_server_and_swap_runtime_js() {
  // 1. Server-side deterministic precedence ordering regardless of arrival order
  let scrambled = vec![
    style(".high{z-index:9}").attr("precedence", "high"),
    style(".ovr{color:black}").attr("precedence", "overrides"),
    style(".z-custom{}").attr("data-cordis-p", "zebra"),
    stylesheet("/util.css").attr("precedence", "utilities"),
    style(".comp2{}").attr("precedence", "components"),
    style(".a-custom{}").attr("data-cordis-p", "alpha"),
    stylesheet("/comp1.css").attr("precedence", "components"),
    style(".def{}").attr("precedence", "default"),
    style(".low{}").attr("precedence", "low"),
    stylesheet("/base.css").attr("data-cordis-p", "BASE"),
    style(".reset{margin:0}").attr("precedence", "reset"),
  ];
  let html = render_sync(doc([title("Precedence")], [Html::Head(scrambled)]));
  let expected_order =
    [".reset{margin:0}", r#"href="/base.css""#, ".low{}", ".def{}", ".comp2{}", r#"href="/comp1.css""#, r#"href="/util.css""#, ".a-custom{}", ".z-custom{}", ".ovr{color:black}", ".high{z-index:9}"];
  let mut prev = 0;
  for needle in expected_order {
    let pos = html.find(needle).unwrap_or_else(|| panic!("missing {needle} in:\n{html}"));
    assert!(pos >= prev, "precedence order violated for {needle} (pos {pos} < prev {prev}) in:\n{html}");
    prev = pos;
  }

  // Also verify RenderHead::document applies precedence ordering
  let mut rh = RenderHead::new();
  rh.register_fn(|_| vec![style(".rh-comp{}").attr("precedence", "components"), style(".rh-base{}").attr("precedence", "base")]);
  let rh_html = render_sync(rh.document("en", &PageInfo::new("/", "RH"), h("body").text("ok")));
  assert!(rh_html.find(".rh-base{}").unwrap() < rh_html.find(".rh-comp{}").unwrap(), "RenderHead precedence failed:\n{rh_html}");

  // 2. Client swap_runtime.js: style deduplication & out-of-order Suspense precedence insertion in Node VM
  let mut stream = render_stream_with_options(doc([title("Swap")], [suspense("wait", async { h("p").text("done") })]), no_nonce_opts());
  let shell = next_ok(&mut stream).await;
  let swap_js = shell.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("extract swap_runtime.js");

  const STYLE_PRECEDENCE_VM_JS: &str = r#"
const { sandbox, head, headChildren, byIdMap, makeEl, makeHeadTpl: makeTpl } = createSwapVm(process.env.CORDIS_SWAP_JS);
// Initial shell head: meta + components style + keyed href style
head.appendChild(makeEl('meta', { charset: 'utf-8' }));
head.appendChild(makeEl('style', { 'data-cordis-sk': 'comp1', 'data-cordis-p': 'components' }, '.c1{}'));
head.appendChild(makeEl('style', { href: 'href-key-1' }, '.hk1{}'));

// Out-of-order chunks:
// Chunk 0: duplicate comp1, duplicate href-key-1, new base1, new overrides1
const dupComp = makeEl('style', { 'data-cordis-sk': 'comp1', 'data-cordis-p': 'components' }, '.c1-dup{}');
const dupHref = makeEl('style', { href: 'href-key-1' }, '.hk1-dup{}');
const tpl0 = makeTpl([
  dupComp,
  dupHref,
  makeEl('style', { 'data-cordis-sk': 'base1', 'data-cordis-p': 'base' }, '.b1{}'),
  makeEl('link', { rel: 'stylesheet', href: '/ovr.css', precedence: 'overrides' }),
]);
// Chunk 1: late reset1, second base2, utilities1, custom zebra & alpha, prototype-name bucket 'constructor'
const tpl1 = makeTpl([
  makeEl('style', { 'data-cordis-sk': 'reset1', precedence: 'reset' }, '.r1{}'),
  makeEl('style', { 'data-cordis-sk': 'base2', 'data-cordis-p': 'base' }, '.b2{}'),
  makeEl('style', { 'data-cordis-sk': 'util1', 'data-cordis-p': 'utilities' }, '.u1{}'),
  makeEl('style', { 'data-cordis-sk': 'z1', 'data-cordis-p': 'zebra' }, '.z1{}'),
  makeEl('style', { 'data-cordis-sk': 'toString', 'data-cordis-p': 'constructor' }, '.proto{}'),
  makeEl('style', { 'data-cordis-sk': 'a1', 'data-cordis-p': 'alpha' }, '.a1{}'),
]);
// Chunk 2: duplicate toString and duplicate base2 must be skipped
const dupProto = makeEl('style', { 'data-cordis-sk': 'toString', 'data-cordis-p': 'constructor' }, '.proto-dup{}');
const dupBase2 = makeEl('style', { 'data-cordis-sk': 'base2', 'data-cordis-p': 'base' }, '.b2-dup{}');
const tpl2 = makeTpl([dupProto, dupBase2]);

byIdMap.set('cordis-head-0', tpl0);
byIdMap.set('cordis-head-1', tpl1);
byIdMap.set('cordis-head-2', tpl2);
sandbox.$cordisRC(0);
sandbox.$cordisRC(1);
sandbox.$cordisRC(2);

assert.equal(dupComp.removed, true, 'duplicate data-cordis-sk must be removed');
assert.equal(dupHref.removed, true, 'duplicate style href must be removed');
assert.equal(dupProto.removed, true, 'duplicate toString key must be removed');
assert.equal(dupBase2.removed, true, 'duplicate base2 must be removed');

const order = headChildren.map((el) => el.getAttribute('data-cordis-sk') || el.getAttribute('href') || el.tagName);
assert.deepEqual(order, [
  'META',
  'reset1',
  'base1',
  'base2',
  'comp1',
  'util1',
  'a1',
  'toString',
  'z1',
  '/ovr.css',
  'href-key-1',
]);
"#;
  run_node_vm(STYLE_PRECEDENCE_VM_JS, &[("CORDIS_SWAP_JS", swap_js)]);
}

#[tokio::test]
async fn ppr_loading_fallback_nonce_offsets_ooo_inorder_and_roundtrip() {
  let nonce = "dGVzdG5vbmNlMTIzNDU2Nzg";
  let shell = document(
    "en",
    h("head").child(title("PPR-FB-Nonce")).child(style(".static-head{}")).child(postpone("head-slot", style(".head-fb{}"))),
    h("body")
      .child(style(".static-before{}"))
      .child(postpone(
        "body-slot",
        Html::Fragment(vec![style(".fb-style{}"), h("script").text("window.__FB__=1;"), style(".fb-pre-nonced{}").attr("nonce", "keep-me"), postpone("nested-slot", style(".nested-fb{}"))]),
      ))
      .child(h("script").text("window.__STATIC_AFTER__=1;")),
  );
  let state = prerender(shell).await.expect("prerender with fallback inline tags");
  state.validate().expect("prerendered fallback-nonce state must validate");

  // Wire round-trip via unsigned and signed bytes preserves fallback nonce offsets.
  let raw_bytes = state.to_bytes().expect("to_bytes");
  assert_eq!(PostponedState::from_bytes(&raw_bytes).expect("from_bytes"), state);
  let key = PprKey::from_secret(b"ppr-fallback-nonce-secret");
  let signed = state.to_signed_bytes(&key).expect("to_signed_bytes");
  assert_eq!(PostponedState::from_signed_bytes(&signed, &PprKeyRing::new(key)).expect("from_signed_bytes"), state);

  // 1. OutOfOrder resume: static shell AND all loading fallbacks (head, body, nested) receive the nonce,
  //    while pre-nonced fallback tag does not get a duplicate nonce.
  let make_slots = || PostponedSlots::new().insert("head-slot", async { h("meta").attr("name", "ready").attr("content", "1") }).insert("body-slot", async { h("p").text("resolved-body") });
  let ooo = drain_html_stream(resume(&state, make_slots(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::OutOfOrder))).await.expect("ooo resume");
  for expected in [
    format!(r#"nonce="{nonce}">.static-head{{}}</style>"#),
    format!(r#"<style nonce="{nonce}">.head-fb{{}}</style>"#),
    format!(r#"<style nonce="{nonce}">.static-before{{}}</style>"#),
    format!(r#"<style nonce="{nonce}">.fb-style{{}}</style>"#),
    format!(r#"<script nonce="{nonce}">window.__FB__=1;</script>"#),
    r#"<style nonce="keep-me">.fb-pre-nonced{}</style>"#.to_owned(),
    format!(r#"<style nonce="{nonce}">.nested-fb{{}}</style>"#),
    format!(r#"<script nonce="{nonce}">window.__STATIC_AFTER__=1;</script>"#),
  ] {
    assert!(ooo.contains(&expected), "OutOfOrder resume missing {expected} in:\n{ooo}");
  }
  assert!(!ooo.contains(r#"nonce="keep-me" nonce="#), "must not duplicate existing nonce:\n{ooo}");

  // 2. InOrder resume: loading fallbacks are stripped, static tags before/after still get exact nonces.
  let io = drain_html_stream(resume(&state, make_slots(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder))).await.expect("in-order resume");
  for expected in [
    format!(r#"nonce="{nonce}">.static-head{{}}</style>"#),
    format!(r#"<style nonce="{nonce}">.static-before{{}}</style>"#),
    format!(r#"<script nonce="{nonce}">window.__STATIC_AFTER__=1;</script>"#),
    "<p>resolved-body</p>".to_owned(),
  ] {
    assert!(io.contains(&expected), "InOrder resume missing {expected} in:\n{io}");
  }
  for stripped in [".head-fb{}", ".fb-style{}", "window.__FB__=1;", ".nested-fb{}"] {
    assert!(!io.contains(stripped), "InOrder resume must strip {stripped} in:\n{io}");
  }

  // 3. InOrder max_output_bytes must NOT count skipped fallback nonces, and NoncePolicy::PerRequest
  //    must succeed without a nonce when inline tags exist only inside stripped loading fallbacks.
  let fb_only = document("en", h("head").child(title("FB-Only")), h("body").child(postpone("s0", Html::Fragment(vec![style(".a{}"), style(".b{}"), h("script").text("1")]))));
  let fb_only_state = prerender(fb_only).await.expect("prerender fb_only");
  assert_eq!(fb_only_state.nonce_offsets().len(), 3);
  let io_no_nonce = drain_html_stream(resume(
    &fb_only_state,
    PostponedSlots::new().insert("s0", async { h("p").text("ok") }),
    RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_streaming_mode(StreamingMode::InOrder),
  ))
  .await
  .expect("InOrder with NoncePolicy::PerRequest must succeed when inline tags are only in stripped fallbacks");
  assert!(io_no_nonce.contains("<p>ok</p>"));
  assert!(!io_no_nonce.contains(".a{}"));

  // Tight max_output_bytes equal to exact InOrder output length must succeed even with a nonce configured.
  let io_with_nonce =
    drain_html_stream(resume(&fb_only_state, PostponedSlots::new().insert("s0", async { h("p").text("ok") }), RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder)))
      .await
      .expect("measure io_with_nonce");
  let exact_limit = io_with_nonce.len();
  let io_tight = drain_html_stream(resume(
    &fb_only_state,
    PostponedSlots::new().insert("s0", async { h("p").text("ok") }),
    RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder).with_max_output_bytes(Some(exact_limit)),
  ))
  .await
  .expect("InOrder max_output_bytes must not over-count skipped fallback nonces");
  assert_eq!(io_tight.len(), exact_limit);
}

#[tokio::test]
async fn swap_runtime_detached_style_buckets_and_precedence_normalization() {
  // 1. SSR emission: normalize valid precedence (trim) and drop invalid/overlong precedence on <style> and <link>.
  let overlong = "a".repeat(65);
  let max_valid = "b".repeat(64);
  let html = render_sync(doc(
    [title("PrecNorm")],
    [Html::Head(vec![
      style(".s-comp{}").attr("precedence", " components "),
      style(".s-base{}").attr("precedence", " BASE "),
      stylesheet("/a.css").attr("precedence", " base "),
      style(".s-bad{}").attr("precedence", "bad value"),
      style(".s-long{}").attr("precedence", overlong.clone()),
      style(".s-max{}").attr("precedence", max_valid.clone()),
      style(".s-both{}").attr("data-cordis-p", " reset ").attr("precedence", "high"),
    ])],
  ));
  assert!(html.contains(r#"<style precedence="BASE" data-cordis-sk="#), "trimmed precedence on <style>:\n{html}");
  assert!(html.contains(r#"<link rel="stylesheet" href="/a.css" precedence="base">"#), "trimmed precedence on <link>:\n{html}");
  assert!(!html.contains("bad value"), "invalid precedence must be omitted:\n{html}");
  assert!(!html.contains(&overlong), "65-byte precedence must be omitted:\n{html}");
  assert!(html.contains(&format!(r#"<style precedence="{max_valid}" data-cordis-sk="#)), "64-byte precedence must be kept:\n{html}");
  assert!(html.contains(r#"<style data-cordis-p="reset" precedence="high" data-cordis-sk="#), "both attrs normalized:\n{html}");
  // Ordering: reset (.s-both) < base (.s-base, /a.css) < components (.s-comp) < custom 64-byte (.s-max)
  let p_both = html.find(".s-both{}").unwrap();
  let p_base = html.find(".s-base{}").unwrap();
  let p_link = html.find(r#"href="/a.css""#).unwrap();
  let p_comp = html.find(".s-comp{}").unwrap();
  let p_max = html.find(".s-max{}").unwrap();
  assert!(p_both < p_base && p_base < p_link && p_link < p_comp && p_comp < p_max, "server cascade order violated:\n{html}");

  // 2. Node VM: detached style bucket endpoints + raw untrimmed/invalid precedence validation + Suspense swap completion.
  let mut stream = render_stream_with_options(doc([title("SwapDetached")], [suspense("wait", async { h("p").text("done") })]), no_nonce_opts());
  let shell = next_ok(&mut stream).await;
  let swap_js = shell.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("extract swap_runtime.js");

  const DETACHED_AND_PREC_VM_JS: &str = r#"
const { sandbox, head, headChildren, byIdMap, makeEl, makeHeadTpl, makeSlotPair, detachFromHead } = createSwapVm(process.env.CORDIS_SWAP_JS);
// Initial head: two nodes in 'components' bucket (compHead, compTail), two in 'utilities' (util1, util2)
const compHead = makeEl('style', { 'data-cordis-sk': 'compHead', precedence: 'components' }, '.ch{}');
const compTail = makeEl('style', { 'data-cordis-sk': 'compTail', precedence: 'components' }, '.ct{}');
const util1 = makeEl('style', { 'data-cordis-sk': 'util1', precedence: 'utilities' }, '.u1{}');
const util2 = makeEl('style', { 'data-cordis-sk': 'util2', precedence: 'utilities' }, '.u2{}');
head.appendChild(compHead);
head.appendChild(compTail);
head.appendChild(util1);
head.appendChild(util2);

// Chunk 0: prime hk/bk cache
const tpl0 = makeHeadTpl([makeEl('meta', { name: 'init', content: '1' })]);
// Chunk 1: after detaching compHead (keeping compTail attached!), insert lower-precedence ' base ' (whitespace-padded!) + Suspense slot
const tpl1 = makeHeadTpl([
  makeEl('link', { rel: 'stylesheet', href: '/base.css', precedence: ' base ' }),
  makeEl('style', { 'data-cordis-sk': 'badPrec', precedence: 'bad value' }, '.bad{}'),
  makeEl('style', { 'data-cordis-sk': 'longPrec', precedence: 'x'.repeat(65) }, '.long{}'),
  makeEl('style', { 'data-cordis-sk': 'bothPrec', 'data-cordis-p': ' reset ', precedence: 'high' }, '.both{}'),
]);
const slot1 = makeSlotPair('1');
// Chunk 2: after detaching util2 (tail of utilities while util1 survives!), insert util3 into utilities
const tpl2 = makeHeadTpl([
  makeEl('style', { 'data-cordis-sk': 'util3', precedence: 'UTILITIES' }, '.u3{}'),
]);
// Chunk 3: after detaching ALL nodes of 'components' (compTail), insert new compNew
const tpl3 = makeHeadTpl([
  makeEl('style', { 'data-cordis-sk': 'compNew', precedence: 'components' }, '.cn{}'),
]);

byIdMap.set('cordis-head-0', tpl0);
byIdMap.set('cordis-head-1', tpl1);
byIdMap.set('cordis-c-1', slot1.tpl);
byIdMap.set('cordis-s-1', slot1.marker);
byIdMap.set('cordis-head-2', tpl2);
byIdMap.set('cordis-head-3', tpl3);

sandbox.$cordisRC(0);
// Detach compHead while compTail stays attached
detachFromHead(compHead);
sandbox.$cordisRC(1);
assert.equal(slot1.marker.isReplaced(), true, 'Suspense placeholder must swap cleanly when bucket head is detached');

// Detach util2 (tail) while util1 stays attached
detachFromHead(util2);
sandbox.$cordisRC(2);

// Detach compTail (emptying components bucket completely)
detachFromHead(compTail);
sandbox.$cordisRC(3);

const order = headChildren.map((el) => el.getAttribute('data-cordis-sk') || el.getAttribute('href') || el.getAttribute('name') || el.tagName);
assert.deepEqual(order, [
  'bothPrec',   // rank 0: data-cordis-p=" reset " overrides precedence="high"
  '/base.css',  // rank 1: precedence=" base " trimmed -> base, inserted before surviving compTail
  'compNew',    // rank 5: re-created after components bucket was emptied, between base and utilities
  'util1',      // rank 6: surviving head of utilities
  'util3',      // rank 6: inserted right after util1 after util2 tail was detached
  'init',       // unbucketed meta
  'badPrec',    // invalid precedence -> unbucketed (appended)
  'longPrec',   // 65-byte precedence -> unbucketed (appended)
]);
"#;
  run_node_vm(DETACHED_AND_PREC_VM_JS, &[("CORDIS_SWAP_JS", swap_js)]);
}

#[tokio::test]
async fn insights_scanner_nonce_head_swaps_late_meta_and_lifecycle() {
  use cordis_ssr::{__internal::ForeignNsTracker, try_generate_csp_nonce};
  use std::collections::HashSet;
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  // 1. Fast thread-local CSPRNG produces unique valid 22-char base64url nonces across refills (>30).
  let nonces: HashSet<String> = (0..100).map(|_| try_generate_csp_nonce().expect("nonce")).collect();
  assert_eq!(nonces.len(), 100, "100 generated nonces must all be unique");
  assert!(nonces.iter().all(|n| n.len() == 22 && is_valid_csp_nonce(n)));

  // 2. ForeignNsTracker: <template> save/restore, foreign <script> close restoring nested <svg> depth,
  //    and HTML integration point (<foreignObject>) inside foreign <script>.
  let mut tr = ForeignNsTracker::default();
  tr.on_open("template", "", false);
  tr.on_open("svg", "", false);
  assert!(tr.in_foreign());
  tr.on_close("template");
  assert!(!tr.in_foreign() && tr.is_root(), "</template> must restore outer HTML namespace");

  tr.on_open("svg", "", false);
  tr.on_open("script", "", false);
  assert!(tr.suppresses_nonce());
  tr.on_open("svg", "", false); // unclosed nested <svg> inside foreign <script>
  tr.on_close("script");
  assert!(tr.in_foreign() && !tr.suppresses_nonce());
  tr.on_close("svg");
  assert!(!tr.in_foreign() && tr.is_root(), "closing foreign <script> must restore ns depth so </svg> exits foreign");

  tr.on_open("svg", "", false);
  tr.on_open("script", "", false);
  tr.on_open("foreignObject", "", false);
  assert!(!tr.in_foreign() && !tr.suppresses_nonce(), "<foreignObject> inside <svg><script> must enter HTML integration point");
  tr.on_close("foreignObject");
  assert!(tr.in_foreign() && tr.suppresses_nonce(), "closing <foreignObject> must return to <svg><script>");
  tr.on_close("script");
  tr.on_close("svg");
  assert!(tr.is_root());

  // 3. Html5Scanner::on_open_element_slow feeds rendered start tags (including void elements) outside ScanMode::Data.
  let nonce = "GoodNonce1234567890AB";
  let decl_closed_by_void = fragment([raw("<!bogus "), h("img").attr("alt", "x"), h("script").text("ok()")]);
  let rendered_decl_close = render_to_string_with_options(decl_closed_by_void, &RenderOptions::new().with_nonce(nonce)).await.expect("decl close");
  assert!(rendered_decl_close.contains(&format!(r#"<script nonce="{nonce}">ok()</script>"#)), "void element closing raw bogus comment must allow subsequent script nonce: {rendered_decl_close}");

  // 4. Unclosed foreign <template> in OOO slot is closed on finish.
  let ooo_foreign_tmpl =
    drain_html_stream(render_stream_with_options(h("div").child(suspense("fb", async { raw("<svg><template>inner") })), RenderOptions::new().with_nonce(nonce))).await.expect("ooo foreign tmpl");
  assert!(ooo_foreign_tmpl.contains("<svg><template>inner</template></template>"), "unclosed foreign <template> in OOO slot must be closed before outer slot </template>:\n{ooo_foreign_tmpl}");

  // 5. Invalid CSP nonce fails closed across blocking, sync OOO, InOrder, and PPR resume.
  let bad_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad nonce!");
  assert_eq!(render_to_string_with_options(h("p").text("x"), &bad_opts).await, Err(SsrError::from("invalid CSP nonce")), "blocking must reject invalid nonce");
  assert_eq!(drain_html_stream(render_stream_with_options(h("p").text("x"), bad_opts.clone())).await, Err(SsrError::from("invalid CSP nonce")), "sync OOO must reject invalid nonce");
  assert_eq!(
    drain_html_stream(render_stream_with_options(h("p").text("x"), bad_opts.clone().with_streaming_mode(StreamingMode::InOrder))).await,
    Err(SsrError::from("invalid CSP nonce")),
    "InOrder must reject invalid nonce"
  );
  let ppr = prerender(h("div").child(suspense("fb", async { h("p").text("ok") }))).await.expect("prerender");
  let Err(err) = prepare_resume(&ppr, PostponedSlots::new(), bad_opts) else {
    panic!("PPR resume must reject invalid nonce");
  };
  assert_eq!(err, SsrError::from("invalid CSP nonce"));

  // 6. InOrder mode defers inline head swaps inside <svg> until back in safe HTML context.
  let (open_svg, wait_svg) = make_gate();
  let svg_page = document(
    "en",
    h("head").child(title("Init")),
    h("body").child(h("svg").child(suspense("fb", async move {
      wait_svg.await;
      fragment([Html::Head(vec![meta("author", "DeferredInSvg")]), h("g")])
    }))),
  );
  let mut svg_stream = render_stream_with_options(svg_page, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder));
  let first = svg_stream.next().await.expect("shell").expect("ok");
  assert!(first.contains("<svg>"), "shell should flush up to <svg>: {first}");
  open_svg();
  let mut rest = String::new();
  while let Some(chunk) = svg_stream.next().await {
    rest.push_str(&chunk.expect("chunk"));
  }
  let full_svg = format!("{first}{rest}");
  let svg_close = full_svg.find("</svg>").expect("missing </svg>");
  let head_tpl = full_svg.find("cordis-head-").expect("deferred head swap must be emitted after </svg>");
  assert!(head_tpl > svg_close, "InOrder head swap must be deferred past </svg>, got:\n{full_svg}");
  assert!(full_svg.contains("DeferredInSvg"));

  // 7. Server head sorting ignores invalid data-cordis-p when valid precedence is present.
  let head_order_doc =
    document("en", h("head").child(h("style").attr("data-cordis-p", "bad!value").attr("precedence", "high").text(".h{}")).child(h("style").attr("precedence", "reset").text(".r{}")), h("body"));
  let sorted_html = render_to_string(head_order_doc).await;
  let r_pos = sorted_html.find(".r{}").expect(".r");
  let h_pos = sorted_html.find(".h{}").expect(".h");
  assert!(r_pos < h_pos, "valid precedence=high must sort after reset even when invalid data-cordis-p is present:\n{sorted_html}");

  // 8. Late-stream redirect and not_found after ResponseMeta::seal() emit meta-refresh & robots noindex.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let meta_handle = ResponseMeta::new();
    let m_redir = meta_handle.clone();
    let m_nf = meta_handle.clone();
    let (open_late, wait_late) = make_gate();
    let late_doc = document(
      "en",
      h("head").child(title("Late")),
      h("body").child(suspense("loading", async move {
        wait_late.await;
        assert!(!m_redir.redirect(302, "/login?next=a&b=1"), "sealed redirect returns false");
        assert!(!m_nf.not_found(), "sealed not_found returns false");
        h("p").text("done")
      })),
    );
    let prepared = prepare_stream_with_options(late_doc, RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_response_meta(meta_handle.clone())).await.expect("prepare");
    collect_headers_via(|s| prepared.apply_response_headers_to(s));
    assert!(meta_handle.is_sealed());
    open_late();
    let out = drain_html_stream(prepared.into_stream()).await.expect("late stream");
    assert!(out.contains(r#"http-equiv="refresh" content="0;url=/login?next=a&amp;b=1""#), "{mode:?}: missing meta-refresh fallback:\n{out}");
    assert!(out.contains(r#"name="robots" content="noindex""#), "{mode:?}: missing robots noindex fallback:\n{out}");
  }

  // 9. render_to_string_with_options invokes on_shell_ready and on_all_ready on success, on_shell_error on failure.
  let (sh, al, er, she) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (sh_c, al_c, er_c, she_c) = (Arc::clone(&sh), Arc::clone(&al), Arc::clone(&er), Arc::clone(&she));
  let ok_opts = RenderOptions::new()
    .with_nonce_policy(NoncePolicy::Disabled)
    .with_on_shell_ready(move || _ = sh_c.fetch_add(1, Ordering::SeqCst))
    .with_on_all_ready(move || _ = al_c.fetch_add(1, Ordering::SeqCst))
    .with_on_error(move |_| _ = er_c.fetch_add(1, Ordering::SeqCst))
    .with_on_shell_error(move |_| _ = she_c.fetch_add(1, Ordering::SeqCst));
  render_to_string_with_options(h("p").text("ok"), &ok_opts).await.expect("ok");
  assert_eq!((sh.load(Ordering::SeqCst), al.load(Ordering::SeqCst), er.load(Ordering::SeqCst), she.load(Ordering::SeqCst)), (1, 1, 0, 0));

  let err_opts = ok_opts.with_nonce("bad nonce!");
  assert_eq!(render_to_string_with_options(h("p").text("bad"), &err_opts).await, Err(SsrError::from("invalid CSP nonce")));
  assert_eq!((sh.load(Ordering::SeqCst), al.load(Ordering::SeqCst), er.load(Ordering::SeqCst), she.load(Ordering::SeqCst)), (1, 1, 1, 1));
}

#[tokio::test]
async fn ppr_in_order_indexed_spans_overlapping_adjacent_out_of_order_empty_and_large_counts() {
  use cordis_integrity::Blake3Hasher;
  use cordis_ssr::{NoncePolicy, PostponedSlots, PostponedState, PprKey, PprKeyRing, RenderOptions, StreamingMode, postpone, prepare_resume, prerender, resume};

  let nonce = "dGVzdG5vbmNlMTIzNDU2Nzg";
  let key_bytes = [0x5Au8; 32];
  let key = PprKey::from_bytes(key_bytes);
  let ring = PprKeyRing::new(key.clone());

  let sign_wire = |wire: &WireFullPostponedState| -> Vec<u8> {
    let payload = postcard::to_allocvec(wire).expect("encode wire");
    let mut hasher = Blake3Hasher::new_keyed(&key_bytes);
    hasher.update(b"cordis-ssr:ppr-state:v1").update_len_prefixed(&payload);
    let mac = *hasher.finalize().as_bytes();
    let mut env = Vec::with_capacity(33 + payload.len());
    env.push(1u8);
    env.extend_from_slice(&mac);
    env.extend_from_slice(&payload);
    env
  };

  // 1. Overlapping spans must be rejected on unsigned, serde Deserialize, AND signed fast-path decode.
  let mut overlap_wire = wire_state_for_html("<div>aaaaaaaaaa</div>", vec![]);
  overlap_wire.next_id = 2;
  overlap_wire.slots.push(WirePostponedSlot {
    id: 0,
    key: "s0".into(),
    is_head: false,
    prelude_span: (5, 12),
    error_fallback_html: None,
    error_fallback_nonce_offsets: vec![],
    error_fallback_has_island: false,
  });
  overlap_wire.slots.push(WirePostponedSlot {
    id: 1,
    key: "s1".into(),
    is_head: false,
    prelude_span: (10, 15),
    error_fallback_html: None,
    error_fallback_nonce_offsets: vec![],
    error_fallback_has_island: false,
  });
  let overlap_raw = postcard::to_allocvec(&overlap_wire).expect("encode overlap");
  assert!(matches!(PostponedState::from_bytes(&overlap_raw), Err(SsrError::Codec(_))));
  assert!(matches!(postcard::from_bytes::<PostponedState>(&overlap_raw), Err(postcard::Error::SerdeDeCustom)));
  let overlap_signed = sign_wire(&overlap_wire);
  assert!(matches!(PostponedState::from_signed_bytes(&overlap_signed, &ring), Err(SsrError::Codec(_))));

  // 2. Adjacent spans (zero static bytes between slots) + out-of-order slot IDs (body slot id=0 after head slot id=1).
  let adj_page = document(
    "en",
    h("head").child(title("AdjOutOfOrder")).child(style(".hd-pre{}")).child(postpone("hd-slot", style(".hd-fb{}"))),
    h("body")
      .child(style(".bd-pre{}"))
      .child(postpone("bd-0", Html::Fragment(vec![style(".fb0a{}"), h("script").text("fb0b")])))
      .child(postpone("bd-1", Html::Fragment(vec![style(".fb1a{}"), h("script").text("fb1b")])))
      .child(h("script").text("bd_post")),
  );
  let adj_state = prerender(adj_page).await.expect("prerender adjacent/out-of-order");
  // Verify slot IDs are out-of-order relative to prelude_span (body slots allocated before head slot).
  assert!(adj_state.slots().windows(2).any(|w| w[0].prelude_span().0 > w[1].prelude_span().0), "expected head slot to appear earlier in prelude than body slots");

  let adj_raw = adj_state.to_bytes().expect("to_bytes");
  let adj_from_bytes = PostponedState::from_bytes(&adj_raw).expect("from_bytes");
  let adj_from_serde: PostponedState = postcard::from_bytes(&adj_raw).expect("serde deserialize");
  let adj_signed = adj_state.to_signed_bytes(&key).expect("to_signed_bytes");
  let adj_from_signed = PostponedState::from_signed_bytes(&adj_signed, &ring).expect("from_signed_bytes");
  assert_eq!(adj_from_bytes, adj_state);
  assert_eq!(adj_from_serde, adj_state);
  assert_eq!(adj_from_signed, adj_state);

  for state in [&adj_state, &adj_from_bytes, &adj_from_serde, &adj_from_signed] {
    let slots = PostponedSlots::new()
      .insert("hd-slot", async { h("meta").attr("name", "hd").attr("content", "ok") })
      .insert("bd-0", async { h("span").text("live-0") })
      .insert("bd-1", async { h("span").text("live-1") });
    let html = drain_html_stream(resume(state, slots, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder))).await.expect("in-order resume");
    for expected in [
      format!(r#"nonce="{nonce}">.hd-pre{{}}</style>"#),
      r#"<meta name="hd" content="ok">"#.to_owned(),
      format!(r#"<style nonce="{nonce}">.bd-pre{{}}</style>"#),
      "<span>live-0</span><span>live-1</span>".to_owned(),
      format!(r#"<script nonce="{nonce}">bd_post</script>"#),
    ] {
      assert!(html.contains(&expected), "missing {expected} in:\n{html}");
    }
    for stripped in [".hd-fb{}", ".fb0a{}", "fb0b", ".fb1a{}", "fb1b"] {
      assert!(!html.contains(stripped), "fallback {stripped} must be stripped in:\n{html}");
    }
  }

  // 3. Empty slots (0 postponed slots): both with and without static nonces across InOrder and OutOfOrder.
  let empty_with_nonce = prerender(document("en", h("head").child(title("Empty")).child(style(".only-static{}")), h("body").child(h("p").text("plain")))).await.expect("prerender empty");
  assert!(empty_with_nonce.slots().is_empty());
  for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
    let err = prepare_resume(&empty_with_nonce, PostponedSlots::new(), RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_streaming_mode(mode));
    assert_eq!(err.err(), Some(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())), "{mode:?}: empty-slots state with static style must require nonce");
    let ok = drain_html_stream(resume(&empty_with_nonce, PostponedSlots::new(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode))).await.expect("empty resume");
    assert!(ok.contains(&format!(r#"nonce="{nonce}">.only-static{{}}</style>"#)));
  }

  let empty_no_nonce = prerender(document("en", h("head").child(title("Plain")), h("body").child(h("p").text("plain")))).await.expect("prerender plain");
  let plain_io = drain_html_stream(resume(&empty_no_nonce, PostponedSlots::new(), RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_streaming_mode(StreamingMode::InOrder)))
    .await
    .expect("plain");
  assert!(plain_io.contains("<p>plain</p>"));

  // 4. Large slot/nonce counts (256 slots, 1024 fallback nonces): fallback-only and mixed static+fallback.
  let mut fb_only_children = Vec::with_capacity(256);
  for i in 0..256usize {
    let fbs: Vec<Html> = (0..4usize).map(|j| h("style").text(format!(".f{i}-{j}{{}}"))).collect();
    fb_only_children.push(postpone(format!("s{i}"), fragment(fbs)));
  }
  let large_fb_only = prerender(document("en", h("head").child(title("LargeFB")), h("body").child(h("main").children(fb_only_children)))).await.expect("prerender 256s/1024n fb-only");
  assert_eq!(large_fb_only.slots().len(), 256);
  assert_eq!(large_fb_only.nonce_offsets().len(), 1024);

  let large_signed = large_fb_only.to_signed_bytes(&key).expect("sign large");
  let large_decoded = PostponedState::from_signed_bytes(&large_signed, &ring).expect("verify large");
  assert_eq!(large_decoded, large_fb_only);

  let mut large_slots = PostponedSlots::new();
  for i in 0..256usize {
    large_slots = large_slots.insert(format!("s{i}"), async move { h("i").text(format!("v{i}")) });
  }
  let large_io = drain_html_stream(resume(&large_decoded, large_slots, RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_streaming_mode(StreamingMode::InOrder)))
    .await
    .expect("256s/1024n fallback-only InOrder must succeed without nonce");
  assert!(large_io.contains("<i>v0</i>") && large_io.contains("<i>v255</i>"));
  assert!(!large_io.contains(".f0-0{}") && !large_io.contains(".f255-3{}"));

  // Mixed: 256 slots (1024 fallback nonces) + 2 static nonces (head & tail).
  let mut mixed_children = Vec::with_capacity(257);
  for i in 0..256usize {
    let fbs: Vec<Html> = (0..4usize).map(|j| h("style").text(format!(".m{i}-{j}{{}}"))).collect();
    mixed_children.push(postpone(format!("m{i}"), fragment(fbs)));
  }
  mixed_children.push(h("script").text("tail_static_ok"));
  let large_mixed =
    prerender(document("en", h("head").child(title("LargeMixed")).child(style(".head-static{}")), h("body").child(h("main").children(mixed_children)))).await.expect("prerender large mixed");
  assert_eq!(large_mixed.nonce_offsets().len(), 1026);
  let mut mixed_slots = PostponedSlots::new();
  for i in 0..256usize {
    mixed_slots = mixed_slots.insert(format!("m{i}"), async move { h("b").text(format!("r{i}")) });
  }
  let mixed_io = drain_html_stream(resume(&large_mixed, mixed_slots, RenderOptions::new().with_nonce(nonce).with_streaming_mode(StreamingMode::InOrder))).await.expect("large mixed InOrder");
  assert_eq!(mixed_io.matches(&format!(r#"nonce="{nonce}""#)).count(), 2, "only the 2 static tags should receive nonces");
  assert!(mixed_io.contains("<b>r0</b>") && mixed_io.contains("<b>r255</b>"));
  assert!(!mixed_io.contains(".m0-0{}") && !mixed_io.contains(".m255-3{}"));
}

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
#[test]
fn csp_nonce_generator_uniqueness_and_format() {
  use cordis_ssr::{is_valid_csp_nonce, try_generate_csp_nonce};
  use std::collections::HashSet;

  // 1. Single-threaded format, 128-bit decoded length, and uniqueness.
  let mut seen = HashSet::new();
  for _ in 0..65 {
    let n = try_generate_csp_nonce().expect("nonce");
    assert_eq!(n.len(), 22, "nonce must be 22-char base64url");
    assert!(is_valid_csp_nonce(&n), "nonce must be valid CSP nonce: {n}");
    assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&n).expect("valid base64url").len(), 16);
    assert!(seen.insert(n), "nonces must be unique");
  }

  // 2. Multi-threaded OS CSPRNG uniqueness and format.
  #[cfg(not(target_arch = "wasm32"))]
  {
    let mut all_nonces = HashSet::new();
    let handles: Vec<_> = (0..4)
      .map(|_| {
        std::thread::spawn(|| {
          let mut batch = Vec::with_capacity(64);
          for _ in 0..64 {
            batch.push(try_generate_csp_nonce().expect("os csprng nonce"));
          }
          batch
        })
      })
      .collect();
    for h in handles {
      for n in h.join().expect("thread join") {
        assert_eq!(n.len(), 22);
        assert!(is_valid_csp_nonce(&n));
        assert!(all_nonces.insert(n), "nonces must be globally unique");
      }
    }
    assert_eq!(all_nonces.len(), 256);
  }
}

#[tokio::test]
async fn ppr_splice_boundary_preserves_hoisted_head_and_slot_spans() {
  use cordis_ssr::{PostponedSlots, PostponedState, postpone, prerender, resume};

  let verify_modes = |state: PostponedState, make_slots: fn() -> PostponedSlots, expected: Vec<&'static str>| async move {
    state.validate().expect("PostponedState::validate");
    let bytes = state.to_bytes().expect("to_bytes");
    let decoded = PostponedState::from_bytes(&bytes).expect("from_bytes");
    assert_eq!(decoded, state);
    for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
      let opts = RenderOptions::new().with_nonce("n1234567890abcdef").with_streaming_mode(mode);
      let out = drain_html_stream(resume(&decoded, make_slots(), opts)).await.expect("resume");
      for needle in &expected {
        assert!(out.contains(needle), "mode={mode:?} missing {needle:?} in:\n{out}");
      }
    }
  };

  // 1. Body postponed slot ending right at a zero-length hoisted Html::Head <title> splice.
  let tree_title = fragment([raw("<html><body>"), postpone("body_slot", h("span").text("loading-body")), head([title("Hoisted Title")]), raw("</body></html>")]);
  let st_title = prerender(tree_title).await.expect("prerender title");
  verify_modes(st_title, || PostponedSlots::new().insert("body_slot", async { h("p").text("BODY_OK") }), vec!["<title>Hoisted Title</title>", "<p>BODY_OK</p>"]).await;

  // 2. Body postponed slot ending right at a hoisted Html::Head containing a postponed slot.
  let tree_head_slot = fragment([
    raw("<html><body>"),
    postpone("body_slot", h("span").text("loading-body")),
    head([title("Head With Slot"), postpone("head_slot", h("meta").attr("name", "status").attr("content", "pending"))]),
    raw("</body></html>"),
  ]);
  let st_head_slot = prerender(tree_head_slot).await.expect("prerender head slot");
  verify_modes(
    st_head_slot,
    || PostponedSlots::new().insert("body_slot", async { h("p").text("BODY_SLOT_OK") }).insert("head_slot", async { h("meta").attr("name", "status").attr("content", "ready") }),
    vec!["<title>Head With Slot</title>", r#"<meta name="status" content="ready">"#, "<p>BODY_SLOT_OK</p>"],
  )
  .await;

  // 3. Combined html_attrs + body_attrs + hoisted Html::Head (title + postponed slot) + body postponed slot.
  let tree_combined = fragment([
    raw(r#"<!doctype html><html lang="en"><body class="shell">"#),
    postpone("b1", h("div").text("loading-b1")),
    html_attrs().attr("data-theme", "dark"),
    body_attrs().attr("class", "hydrated").attr("data-page", "ppr"),
    head([title("Combined Splice"), postpone("h1", h("meta").attr("name", "k").attr("content", "0"))]),
    raw("</body></html>"),
  ]);
  let st_combined = prerender(tree_combined).await.expect("prerender combined");
  verify_modes(
    st_combined,
    || PostponedSlots::new().insert("b1", async { h("main").text("COMBINED_BODY") }).insert("h1", async { h("meta").attr("name", "k").attr("content", "1") }),
    vec![r#"data-theme="dark""#, r#"class="shell hydrated""#, r#"data-page="ppr""#, "<title>Combined Splice</title>", r#"<meta name="k" content="1">"#, "<main>COMBINED_BODY</main>"],
  )
  .await;

  // 4. Body postponed slot starting right at byte 0 splice boundary (hp == 0 == slot.prelude_span.0).
  let tree_start_boundary = fragment([postpone("s0", h("span").text("loading-s0")), head([title("At Zero"), postpone("h0", h("meta").attr("name", "z").attr("content", "0"))])]);
  let st_start = prerender(tree_start_boundary).await.expect("prerender start boundary");
  verify_modes(
    st_start,
    || PostponedSlots::new().insert("s0", async { h("div").text("START_BOUNDARY_OK") }).insert("h0", async { h("meta").attr("name", "z").attr("content", "1") }),
    vec!["<title>At Zero</title>", r#"<meta name="z" content="1">"#, "<div>START_BOUNDARY_OK</div>"],
  )
  .await;
}

#[tokio::test]
async fn ssr_resource_hints_hoisting_dedup_ppr_early_hints_and_swap_runtime() {
  use cordis_ssr::{PostponedSlots, PostponedState, postpone, preconnect, prefetch_dns, preinit_style, preload, preload_module, prepare_resume, prerender_with_options};

  // 1. Typed helpers hoist into <head>, deduplicate on server, and emit RFC 8288 Early Hints Link headers.
  let page = document(
    "en",
    h("head").child(charset("utf-8")).child(title("Hints")),
    h("body").child(
      h("main")
        .child(prefetch_dns("https://cdn.example.com"))
        .child(prefetch_dns("https://cdn.example.com"))
        .child(preconnect("https://cdn.example.com", None))
        .child(preconnect("https://cdn.example.com", None))
        .child(preconnect("https://cdn.example.com", Some("anonymous")))
        .child(preconnect("https://cdn.example.com", Some("ANONYMOUS")))
        .child(preload("/fonts/inter.woff2", "font", Some("anonymous")))
        .child(preload("/fonts/inter.woff2", "FONT", Some("anonymous")))
        .child(preload_module("/assets/app.js"))
        .child(preload_module("/assets/app.js"))
        .child(preinit_style("/assets/theme.css", Some("components")))
        .child(preinit_style("/assets/base.css", Some("base")))
        .child(preinit_style("/assets/base.css", Some("base")))
        .child(suspense("loading", async {
          fragment([
            preconnect("https://cdn.example.com", Some("anonymous")),
            preconnect("https://api.example.com", Some("use-credentials")),
            prefetch_dns("https://cdn.example.com"),
            prefetch_dns("https://images.example.com"),
            h("p").text("done"),
          ])
        })),
    ),
  );
  let opts = RenderOptions::new().with_nonce("n1234567890abcdef").with_emit_link_headers(true);
  let prepared = prepare_stream_with_options(page, opts).await.expect("prepare");
  let links = prepared.link_headers().to_vec();
  assert!(links.contains(&"<https://cdn.example.com>; rel=dns-prefetch".to_owned()), "missing dns-prefetch Link: {links:?}");
  assert!(links.contains(&"<https://cdn.example.com>; rel=preconnect".to_owned()), "missing preconnect Link: {links:?}");
  assert!(links.contains(&"<https://cdn.example.com>; rel=preconnect; crossorigin=anonymous".to_owned()), "missing crossorigin preconnect Link: {links:?}");
  assert!(links.contains(&"</fonts/inter.woff2>; rel=preload; as=font; crossorigin=anonymous".to_owned()), "missing preload Link: {links:?}");
  assert!(links.contains(&"</assets/app.js>; rel=modulepreload".to_owned()), "missing modulepreload Link: {links:?}");
  assert!(links.contains(&"</assets/base.css>; rel=preload; as=style".to_owned()), "missing stylesheet preload Link: {links:?}");

  let html = drain_html_stream(prepared.into_stream()).await.expect("stream");
  assert_eq!(html.matches(r#"<link rel="dns-prefetch" href="https://cdn.example.com">"#).count(), 1, "dns-prefetch must deduplicate:\n{html}");
  assert_eq!(html.matches(r#"<link rel="preconnect" href="https://cdn.example.com">"#).count(), 1, "preconnect (no co) must deduplicate:\n{html}");
  assert_eq!(html.matches(r#"<link rel="preconnect" href="https://cdn.example.com" crossorigin="anonymous">"#).count(), 1, "preconnect (anonymous) must deduplicate:\n{html}");
  assert_eq!(html.matches(r#"<link rel="preload" href="/fonts/inter.woff2" as="font" crossorigin="anonymous">"#).count(), 1);
  assert_eq!(html.matches(r#"<link rel="modulepreload" href="/assets/app.js">"#).count(), 1);
  assert!(html.find(r#"/assets/base.css"#).unwrap() < html.find(r#"/assets/theme.css"#).unwrap(), "preinit_style precedence order:\n{html}");
  assert!(html.contains(r#"<link rel="preconnect" href="https://api.example.com" crossorigin="use-credentials">"#));
  assert!(html.contains(r#"<link rel="dns-prefetch" href="https://images.example.com">"#));

  // 2. PPR round-trip with Preconnect & DnsPrefetch HeadKeys and Link headers.
  let ppr_tree = document(
    "en",
    h("head").child(charset("utf-8")).child(title("PPR Hints")),
    h("body").child(preconnect("https://cdn.example.com:8443", Some("anonymous"))).child(prefetch_dns("https://cdn.example.com:8443")).child(postpone("s1", h("span").text("load"))),
  );
  let ppr_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_emit_link_headers(true);
  let state = prerender_with_options(ppr_tree, &ppr_opts).await.expect("prerender hints");
  state.validate().expect("validate hints state");
  let bytes = state.to_bytes().expect("to_bytes");
  let decoded = PostponedState::from_bytes(&bytes).expect("from_bytes");
  assert_eq!(decoded, state);
  let resumed = prepare_resume(
    &decoded,
    PostponedSlots::new().insert("s1", async { fragment([preconnect("https://cdn.example.com:8443", Some("anonymous")), h("p").text("ok")]) }),
    RenderOptions::new().with_nonce("n1234567890abcdef").with_emit_link_headers(true),
  )
  .expect("prepare_resume");
  assert!(resumed.link_headers().contains(&"<https://cdn.example.com:8443>; rel=preconnect; crossorigin=anonymous".to_owned()));
  assert!(resumed.link_headers().contains(&"<https://cdn.example.com:8443>; rel=dns-prefetch".to_owned()));
  let resumed_html = drain_html_stream(resumed.into_stream()).await.expect("resume");
  assert_eq!(resumed_html.matches(r#"<link rel="preconnect" href="https://cdn.example.com:8443" crossorigin="anonymous">"#).count(), 1);

  // 3. PostponedState::from_bytes rejects non-normalized Preconnect HeadKey and malformed/injected preconnect Link headers.
  let mut bad_key_wire = wire_state_for_html("<p>ok</p>", vec![]);
  bad_key_wire.head_keys = vec![WireHeadKey::Preconnect((Some("ANONYMOUS".into()), "https://cdn.example.com".into()))];
  let bad_key_res = PostponedState::from_bytes(&postcard::to_allocvec(&bad_key_wire).unwrap());
  assert!(matches!(bad_key_res, Err(SsrError::Codec(_))), "non-normalized Preconnect HeadKey must fail with Codec error, got {bad_key_res:?}");

  let mut good_key_wire = wire_state_for_html("<p>ok</p>", vec![]);
  good_key_wire.head_keys = vec![WireHeadKey::Preconnect((Some("anonymous".into()), "https://cdn.example.com".into())), WireHeadKey::DnsPrefetch("https://cdn.example.com".into())];
  good_key_wire.link_headers = vec!["<https://cdn.example.com>; rel=preconnect; crossorigin=anonymous".into(), "<https://cdn.example.com>; rel=dns-prefetch".into()];
  let decoded_good = PostponedState::from_bytes(&postcard::to_allocvec(&good_key_wire).unwrap()).expect("normalized Preconnect/DnsPrefetch wire state");
  assert_eq!(decoded_good.link_headers(), good_key_wire.link_headers.as_slice());

  for bad_hdr in [
    "<http://cdn.example.com>; rel=preconnect", "<//cdn.example.com>; rel=preconnect", "<https://user@cdn.example.com>; rel=preconnect", "<https://cdn.example.com/path>; rel=preconnect",
    "<https://cdn.example.com>; rel=dns-prefetch; crossorigin=anonymous", "<https://cdn.example.com>; rel=preload; as=style",
  ] {
    let mut bad_hdr_wire = wire_state_for_html("<p>ok</p>", vec![]);
    bad_hdr_wire.link_headers = vec![bad_hdr.into()];
    let bad_hdr_res = PostponedState::from_bytes(&postcard::to_allocvec(&bad_hdr_wire).unwrap());
    assert!(matches!(bad_hdr_res, Err(SsrError::Codec(_))), "must reject {bad_hdr:?} with Codec error, got {bad_hdr_res:?}");
  }

  // 4. Client swap_runtime.js deduplicates preconnect (href + lowercased crossorigin) and dns-prefetch in Node VM.
  let mut stream = render_stream_with_options(doc([title("Swap")], [suspense("wait", async { h("p").text("done") })]), no_nonce_opts());
  let shell = next_ok(&mut stream).await;
  let swap_js = shell.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("extract swap_runtime.js");
  const HINTS_DEDUP_VM_JS: &str = r#"
const swapJs = process.env.CORDIS_SWAP_JS;
function makeEl(tag, attrs = {}) {
  return {
    nodeType: 1, tagName: tag.toUpperCase(), _attrs: { ...attrs },
    parentNode: null, nextSibling: null, nextElementSibling: null, removed: false,
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); },
    getAttribute(k) { return this.hasAttribute(k) ? this._attrs[k] : null; },
    setAttribute(k, v) { this._attrs[k] = v; },
    remove() { this.removed = true; },
  };
}
const headChildren = [];
function relink() {
  for (let i = 0; i < headChildren.length; i++) {
    headChildren[i].parentNode = head;
    headChildren[i].nextSibling = headChildren[i + 1] || null;
    headChildren[i].nextElementSibling = headChildren[i + 1] || null;
  }
}
const head = {
  get firstElementChild() { return headChildren[0] || null; },
  appendChild(n) { headChildren.push(n); relink(); return n; },
};
head.appendChild(makeEl('link', { rel: 'preconnect', href: 'https://cdn.example.com' }));
head.appendChild(makeEl('link', { rel: 'preconnect', href: 'https://cdn.example.com', crossorigin: 'anonymous' }));
head.appendChild(makeEl('link', { rel: 'dns-prefetch', href: 'https://cdn.example.com' }));
const byIdMap = new Map();
globalThis.window = globalThis;
globalThis.document = {
  head, body: {}, documentElement: {}, activeElement: null, currentScript: null,
  getElementById(id) { return byIdMap.get(id) || null; },
  createElement(tag) { return makeEl(tag); },
};
eval(swapJs);
function makeHeadTpl(nodes) {
  const arr = [...nodes];
  return { content: { get firstChild() { return arr.shift() || null; } }, remove() {} };
}
byIdMap.set('cordis-head-1', makeHeadTpl([
  makeEl('link', { rel: 'preconnect', href: 'https://cdn.example.com' }),
  makeEl('link', { rel: 'preconnect', href: 'https://cdn.example.com', crossorigin: 'ANONYMOUS' }),
  makeEl('link', { rel: 'preconnect', href: 'https://cdn.example.com', crossorigin: 'use-credentials' }),
  makeEl('link', { rel: 'dns-prefetch', href: 'https://cdn.example.com' }),
  makeEl('link', { rel: 'dns-prefetch', href: 'https://api.example.com' }),
]));
window.$cordisRC(1);
const summary = headChildren.map(e => e.getAttribute('rel') + '|' + e.getAttribute('href') + '|' + (e.getAttribute('crossorigin') ?? 'NONE'));
console.log(JSON.stringify(summary));
"#;
  let output = std::process::Command::new("node").arg("-e").arg(HINTS_DEDUP_VM_JS).env("CORDIS_SWAP_JS", swap_js).output().expect("run node");
  assert!(output.status.success(), "node failed: {}", String::from_utf8_lossy(&output.stderr));
  let stdout = String::from_utf8(output.stdout).expect("utf8");
  let got: Vec<String> = serde_json::from_str(stdout.trim()).expect("parse json");
  assert_eq!(
    got,
    vec![
      "preconnect|https://cdn.example.com|NONE", "preconnect|https://cdn.example.com|anonymous", "dns-prefetch|https://cdn.example.com|NONE", "preconnect|https://cdn.example.com|use-credentials",
      "dns-prefetch|https://api.example.com|NONE",
    ]
  );
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn unified_defer_and_island_runtime_single_source_of_truth_and_dedup() {
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=");

  // 1. Standalone defer without islands emits defer runtime once with one currentScript.remove().
  let defer_only = doc([h("title").text("Defer")], [defer_json("k1", async { serde_json::json!({"ok": 1}) })]);
  let out_defer = collect_stream(defer_only, Some(opts.clone())).await.concat();
  assert_eq!(out_defer.matches("window.$cordisData =").count(), 1, "standalone defer must define $cordisData once");
  assert_eq!(out_defer.matches("window.$cordisD =").count(), 1, "standalone defer must define $cordisD once");
  assert_eq!(out_defer.matches("customElements.get('cordis-island')").count(), 0, "standalone defer must not emit island runtime");
  assert_eq!(out_defer.matches("if (cs) cs.remove()").count(), 1, "standalone defer runtime must self-remove once via defer_runtime.js");
  assert_eq!(out_defer.matches("if(cs)cs.remove()").count(), 0, "standalone defer runtime must not append duplicate SCRIPT_SELF_REMOVE");

  // 2. Island + defer in the same document emits a single combined runtime <script> with zero duplicate $cordisData.
  let combined = doc([h("title").text("Combined")], [make_island("App", Some(ClientDirective::Load)), defer_json("k2", async { serde_json::json!({"ok": 2}) })]);
  let out_combined = collect_stream(combined, Some(opts.clone())).await.concat();
  assert_eq!(out_combined.matches("window.$cordisData =").count(), 1, "combined runtime must define $cordisData exactly once");
  assert_eq!(out_combined.matches("window.$cordisD =").count(), 1, "combined runtime must define $cordisD exactly once");
  assert_eq!(out_combined.matches("customElements.get('cordis-island')").count(), 1, "combined runtime must define cordis-island once");
  assert_eq!(out_combined.matches("if (cs) cs.remove()").count(), 1, "combined runtime must self-remove via defer_runtime.js");
  assert_eq!(out_combined.matches("if(cs)cs.remove()").count(), 0, "combined runtime must not append duplicate SCRIPT_SELF_REMOVE");

  // 3. Deferred data emitted in shell followed by a late island inside a Suspense boundary must not duplicate defer runtime.
  let defer_then_late_island =
    doc([h("title").text("Late")], [defer_json("k3", async { serde_json::json!({"ok": 3}) }), suspense(h("div").text("loading"), async { make_island("LateApp", Some(ClientDirective::Load)) })]);
  let out_late = collect_stream(defer_then_late_island, Some(opts)).await.concat();
  assert_eq!(out_late.matches("window.$cordisData =").count(), 1, "late island after defer must not duplicate $cordisData");
  assert_eq!(out_late.matches("window.$cordisD =").count(), 1, "late island after defer must not duplicate $cordisD");
  assert_eq!(out_late.matches("customElements.get('cordis-island')").count(), 1, "late island must still emit island runtime once");
  assert_eq!(out_late.matches("if(cs)cs.remove()").count(), 1, "late island without defer must append SCRIPT_SELF_REMOVE once");
}

#[test]
fn unified_html5_scanner_foreign_breakouts_nested_templates_and_nonce_validation() {
  let hoisted = || Html::Head(vec![meta("x-test", "1")]);
  let tag = "<meta name=\"x-test\" content=\"1\">";
  // Foreign <svg> and <math> breakout rules: <font color=...> and <annotation-xml encoding="text/html"> break out to HTML.
  for (mid, should_hoist_inside) in [
    ("<svg><font color=\"red\"></head></font></svg>", true),
    ("<svg><font></head></font></svg>", false),
    ("<math><annotation-xml encoding=\"text/html\"></head></annotation-xml></math>", true),
    ("<math><annotation-xml encoding=\"application/xhtml+xml\"></head></annotation-xml></math>", true),
    ("<math><annotation-xml encoding=\"application/mathml-presentation+xml\"></head></annotation-xml></math>", false),
    ("<svg><template></head></template></svg>", false),
    ("<template><svg><foreignObject></head></foreignObject></svg></template>", false),
  ] {
    let html = format!("<!DOCTYPE html><html><head>{mid}</head><body>ok</body></html>");
    let rendered = render_sync(fragment([hoisted(), raw(html)]));
    if should_hoist_inside {
      assert!(rendered.contains(&format!("{tag}</head>")), "expected breakout to hoist before </head> for {mid}, got: {rendered}");
      let first_close = rendered.find("</head>").expect("closing head");
      assert!(rendered[..first_close].ends_with(tag), "expected hoisting before first </head> on breakout for {mid}");
    } else {
      let last_close = rendered.rfind("</head>").expect("closing head");
      assert!(rendered[..last_close].ends_with(tag), "expected hoisting before outer </head> for {mid}, got: {rendered}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wave1_ssr_scanner_tail_ppr_head_ipv6_and_stylesheet_gated_swap() {
  // 1-3. dfd1466c, 1a38de1d, 2b06f6fd: find_closing_tail_start / Html5Scanner::is_root_data must not
  // split trailing </body></html> inside <noscript>, <plaintext>, <textarea>, <!--, unclosed attr,
  // or a close tag with an unclosed quote after an earlier a=">" attribute.
  for raw_doc in [
    "<!DOCTYPE html><html><body><noscript></body></html>", "<!DOCTYPE html><html><body><plaintext></body></html>", "<!DOCTYPE html><html><body><textarea></body></html>",
    "<!DOCTYPE html><html><body><!-- </body></html>", "<!DOCTYPE html><html><body><div title=\"</body></html>", r#"<!DOCTYPE html><html><body><div></div a=">" b="unclosed</body></html>"#,
  ] {
    let mut s = render_stream_with_options(fragment([raw(raw_doc), suspense("fb", async { h("p").text("done") })]), no_nonce_opts());
    let shell = next_ok(&mut s).await;
    assert!(shell.starts_with(raw_doc), "shell must not splice runtime inside non-data trailing </body></html> for {raw_doc}: {shell}");
  }
  // Closing </noscript> restores root data mode so trailing </body></html> IS split properly.
  let closed_noscript = "<!DOCTYPE html><html><body><noscript>x</noscript></body></html>";
  let mut ns_stream = render_stream_with_options(fragment([raw(closed_noscript), suspense("fb", async { h("p").text("done") })]), no_nonce_opts());
  let ns_shell = next_ok(&mut ns_stream).await;
  assert!(!ns_shell.ends_with("</body></html>"), "closed </noscript> must allow splitting trailing </body></html>: {ns_shell}");

  // 4. 622ba67e: Html::Text outside data mode advances Html5Scanner (closing a quoted attr opened in Html::Raw).
  let text_closes_attr = render_sync(fragment([raw("<div title=\""), Html::Text("\"".into()), raw("></div>"), Html::Head(vec![meta("x-after-text-q", "1")]), raw("<head></head>")]));
  assert!(text_closes_attr.contains(r#"<meta name="x-after-text-q" content="1"></head>"#), "Html::Text closing attr quote must restore root data mode: {text_closes_attr}");

  // 5. 69575098: PPR must not split the shell at a <head> tag inside a postponed fallback.
  let ppr_doc = document("en", h("head").child(title("Shell")), h("body").child(postpone("slot-head-fb", h("head").child(h("span").text("fb")))));
  let state = prerender(ppr_doc).await.expect("prerender");
  assert!(state.prelude().contains("<head><title>Shell</title></head>"), "shell head must stay intact: {}", state.prelude());
  assert!(state.prelude().contains("<head><span>fb</span></head>"), "fallback head must stay inside postponed slot: {}", state.prelude());

  // 6. 1d8447e7: Empty data-cordis-sk on hoisted <style> must be populated with computed style key and deduped.
  let empty_sk_html = render_sync(doc([style(".dup{color:red}").attr("data-cordis-sk", ""), style(".dup{color:red}")], [h("p").text("ok")]));
  assert_eq!(empty_sk_html.matches(".dup{color:red}").count(), 1, "empty data-cordis-sk must dedup with identical style: {empty_sk_html}");
  assert!(!empty_sk_html.contains(r#"data-cordis-sk="""#), "empty data-cordis-sk must be populated with computed key: {empty_sk_html}");

  // 7. c23d3b0f: Malformed bracketed IPv6 origins must be rejected from Link preconnect headers; valid IPv6 accepted.
  let link_opts = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_emit_link_headers(true);
  let link_doc = doc(
    [
      h("link").attr("rel", "preconnect").attr("href", "https://[:::]"),
      h("link").attr("rel", "preconnect").attr("href", "https://[1:2:3:4:5:6:7:8:9]"),
      h("link").attr("rel", "preconnect").attr("href", "https://[::1]"),
      h("link").attr("rel", "preconnect").attr("href", "https://[2001:db8::1]:8443"),
    ],
    [h("p").text("ok")],
  );
  let _ = render_to_string_with_options(link_doc, &link_opts).await.expect("render link doc");
  let link_hdrs: Vec<String> = link_opts.response.headers().into_iter().filter(|(k, _)| k.eq_ignore_ascii_case("link")).map(|(_, v)| v).collect();
  let joined_links = link_hdrs.join(", ");
  assert!(!joined_links.contains("https://[:::]"), "https://[:::] must be rejected from Link header: {joined_links}");
  assert!(!joined_links.contains("https://[1:2:3:4:5:6:7:8:9]"), "9-group IPv6 must be rejected: {joined_links}");
  assert!(joined_links.contains("<https://[::1]>; rel=preconnect"), "https://[::1] must be accepted: {joined_links}");
  assert!(joined_links.contains("<https://[2001:db8::1]:8443>; rel=preconnect"), "valid IPv6 with port must be accepted: {joined_links}");

  // 8. 70f3f389: Stylesheet-gated Suspense reveal in swap_runtime.js via Node VM.
  #[cfg(feature = "runtime")]
  {
    let mut stream = render_stream_with_options(doc([title("SheetGate")], [suspense("wait", async { h("p").text("done") })]), no_nonce_opts());
    let shell = next_ok(&mut stream).await;
    let swap_js = shell.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).expect("extract swap_runtime.js");
    const SHEET_GATE_VM_JS: &str = r#"
const { sandbox, head, byIdMap, makeEl, makeHeadTpl, makeSlotPair, timers } = createSwapVm(process.env.CORDIS_SWAP_JS, { manualTimers: true });

// Case A: Newly inserted stylesheet gates swap until 'load' fires, and clears safety timeout.
const linkA = makeEl('link', { rel: 'stylesheet', href: '/a.css' });
const slotA = makeSlotPair('0');
byIdMap.set('cordis-head-0', makeHeadTpl([linkA]));
byIdMap.set('cordis-c-0', slotA.tpl);
byIdMap.set('cordis-s-0', slotA.marker);
sandbox.$cordisRC(0);
assert.equal(slotA.marker.isReplaced(), false, 'swap must wait for /a.css load');
assert.equal(timers.size, 1, '5s safety timeout must be armed');
linkA.fire('load');
assert.equal(slotA.marker.isReplaced(), true, 'swap must run immediately on /a.css load');
assert.equal(timers.size, 0, 'safety timeout must be cleared on load');

// Case B: Stylesheet 'error' also unblocks swap so Suspense never stalls.
const linkB = makeEl('link', { rel: 'stylesheet', href: '/err.css' });
const slotB = makeSlotPair('1');
byIdMap.set('cordis-head-1', makeHeadTpl([linkB]));
byIdMap.set('cordis-c-1', slotB.tpl);
byIdMap.set('cordis-s-1', slotB.marker);
sandbox.$cordisRC(1);
assert.equal(slotB.marker.isReplaced(), false, 'swap must wait for /err.css');
linkB.fire('error');
assert.equal(slotB.marker.isReplaced(), true, 'swap must proceed on /err.css error');

// Case C: Already-loaded (sheet truthy), disabled, and non-matching media="print" stylesheets swap synchronously.
const loaded = makeEl('link', { rel: 'stylesheet', href: '/loaded.css' });
loaded.sheet = {};
const disabled = makeEl('link', { rel: 'stylesheet', href: '/dis.css', disabled: '' });
const printOnly = makeEl('link', { rel: 'stylesheet', href: '/print.css', media: 'print' });
const slotC = makeSlotPair('2');
byIdMap.set('cordis-head-2', makeHeadTpl([loaded, disabled, printOnly]));
byIdMap.set('cordis-c-2', slotC.tpl);
byIdMap.set('cordis-s-2', slotC.marker);
sandbox.$cordisRC(2);
assert.equal(slotC.marker.isReplaced(), true, 'already-loaded/disabled/print stylesheets must not delay swap');

// Case D: Safety timeout fires swap if stylesheet never settles, and deduped still-pending sheet also gates wave 2.
const linkD = makeEl('link', { rel: 'stylesheet', href: '/slow.css' });
const slotD1 = makeSlotPair('3');
byIdMap.set('cordis-head-3', makeHeadTpl([linkD]));
byIdMap.set('cordis-c-3', slotD1.tpl);
byIdMap.set('cordis-s-3', slotD1.marker);
sandbox.$cordisRC(3);
assert.equal(slotD1.marker.isReplaced(), false);
const linkD2 = makeEl('link', { rel: 'stylesheet', href: '/slow.css' });
const slotD2 = makeSlotPair('4');
byIdMap.set('cordis-head-4', makeHeadTpl([linkD2]));
byIdMap.set('cordis-c-4', slotD2.tpl);
byIdMap.set('cordis-s-4', slotD2.marker);
sandbox.$cordisRC(4);
assert.equal(slotD2.marker.isReplaced(), false, 'deduped still-pending /slow.css must gate wave 4 too');
assert.equal(linkD2.removed, true, 'duplicate link must be removed');
// Fire safety timeout for wave 3 only; wave 4 still waits until /slow.css loads
const firstTimer = [...timers.values()][0];
assert.equal(firstTimer.ms, 5000);
firstTimer.fn();
assert.equal(slotD1.marker.isReplaced(), true, 'safety timeout must reveal wave 3');
assert.equal(slotD2.marker.isReplaced(), false, 'wave 4 still waits for /slow.css');
linkD.fire('load');
assert.equal(slotD2.marker.isReplaced(), true, 'wave 4 reveals when /slow.css loads');
"#;
    run_node_vm(SHEET_GATE_VM_JS, &[("CORDIS_SWAP_JS", swap_js)]);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn hoisted_head_raw_html_non_root_data_tail_splitting_across_ooo_and_ppr() {
  let all_cases = [("<!-- unclosed", "-->"), ("<style>body{", "</style>"), ("<script>const x=1;", "</script>")];
  let rawtext_cases = [("<style>body{", "</style>"), ("<script>const x=1;", "</script>")];
  let boot_opts = || RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_bootstrap_script_content("window.__boot=1;");

  // 1. OOO sync, OOO pending (defer_data, no slot end comment), and PPR (no slot end comment) for comments + rawtext
  for (head_open, body_close) in all_cases {
    // 1a. OOO sync (no pending boundaries, bootstrap script triggers tail-splitting)
    let sync_unclosed = drain_to_string(render_stream_with_options(doc([raw(head_open)], [h("p").text("ok")]), boot_opts())).await;
    assert!(sync_unclosed.ends_with("</body></html><script>window.__boot=1;</script>"), "OOO sync must not split </body></html> inside unclosed head {head_open:?}: {sync_unclosed}");
    let sync_closed = drain_to_string(render_stream_with_options(doc([raw(head_open)], [raw(body_close), h("p").text("ok")]), boot_opts())).await;
    assert!(sync_closed.ends_with("<script>window.__boot=1;</script></body></html>"), "OOO sync must split </body></html> once head {head_open:?} is closed by {body_close:?} in body: {sync_closed}");

    // 1b. OOO pending via defer_payload (emits no <!--/cordis-s-0--> marker that would close <!--)
    let mut defer_unclosed = render_stream_with_options(doc([raw(head_open)], [defer_payload("k", async { DeferredPayload::Json("1".into()) })]), no_nonce_opts());
    let defer_shell_unclosed = next_ok(&mut defer_unclosed).await;
    let defer_rest_unclosed = drain_to_string(defer_unclosed).await;
    assert!(defer_shell_unclosed.contains("</body></html><script>"), "OOO pending defer must not split </body></html> inside unclosed head {head_open:?}: {defer_shell_unclosed}");
    assert!(!defer_rest_unclosed.ends_with("</body></html>"), "OOO pending defer unclosed tail must stay in shell for {head_open:?}: {defer_rest_unclosed}");

    let mut defer_closed = render_stream_with_options(doc([raw(head_open)], [raw(body_close), defer_payload("k", async { DeferredPayload::Json("1".into()) })]), no_nonce_opts());
    let defer_shell_closed = next_ok(&mut defer_closed).await;
    let defer_rest_closed = drain_to_string(defer_closed).await;
    assert!(!defer_shell_closed.contains("</body></html>"), "OOO pending defer must split </body></html> once head {head_open:?} is closed by {body_close:?}: {defer_shell_closed}");
    assert!(defer_rest_closed.ends_with("</body></html>"), "OOO pending defer closed tail must flush at end for {head_open:?}: {defer_rest_closed}");

    // 1c. OOO pending with raw <head></head> (no captured HeadShell prefix) and hoisted Html::Head
    let mut raw_head_unclosed = render_stream_with_options(
      fragment([raw("<!DOCTYPE html><html><head></head><body>"), Html::Head(vec![raw(head_open)]), defer_payload("k", async { DeferredPayload::Json("1".into()) }), raw("</body></html>")]),
      no_nonce_opts(),
    );
    let raw_shell_unclosed = next_ok(&mut raw_head_unclosed).await;
    assert!(raw_shell_unclosed.contains("</body></html><script>"), "OOO pending with raw <head></head> must not split </body></html> inside unclosed head {head_open:?}: {raw_shell_unclosed}");

    let mut raw_head_closed = render_stream_with_options(
      fragment([
        raw("<!DOCTYPE html><html><head></head><body>"),
        Html::Head(vec![raw(head_open)]),
        raw(body_close),
        defer_payload("k", async { DeferredPayload::Json("1".into()) }),
        raw("</body></html>"),
      ]),
      no_nonce_opts(),
    );
    let raw_shell_closed = next_ok(&mut raw_head_closed).await;
    let raw_rest_closed = drain_to_string(raw_head_closed).await;
    assert!(!raw_shell_closed.contains("</body></html>"), "OOO pending with raw <head></head> must split </body></html> once head {head_open:?} is closed by {body_close:?}: {raw_shell_closed}");
    assert!(raw_rest_closed.ends_with("</body></html>"), "OOO pending raw-head closed tail must flush at end for {head_open:?}: {raw_rest_closed}");

    // 1d. PPR static prelude (no slot marker) + resume with bootstrap script
    let ppr_static_unclosed = prerender(doc([raw(head_open)], [h("p").text("ok")])).await.expect("prerender static unclosed");
    assert!(ppr_static_unclosed.prelude().ends_with("</body></html>"), "PPR prelude must keep </body></html> when head {head_open:?} stays unclosed: {}", ppr_static_unclosed.prelude());
    let res_static_unclosed = drain_to_string(resume(&ppr_static_unclosed, PostponedSlots::default(), boot_opts())).await;
    assert!(res_static_unclosed.ends_with("</body></html><script>window.__boot=1;</script>"), "PPR static resume must not split </body></html> for {head_open:?}: {res_static_unclosed}");

    let ppr_static_closed = prerender(doc([raw(head_open)], [raw(body_close), h("p").text("ok")])).await.expect("prerender static closed");
    assert!(!ppr_static_closed.prelude().ends_with("</body></html>"), "PPR prelude must split </body></html> once head {head_open:?} is closed by {body_close:?}: {}", ppr_static_closed.prelude());
    let res_static_closed = drain_to_string(resume(&ppr_static_closed, PostponedSlots::default(), boot_opts())).await;
    assert!(res_static_closed.ends_with("<script>window.__boot=1;</script></body></html>"), "PPR static resume must flush </body></html> after bootstrap for {head_open:?}: {res_static_closed}");
  }

  // 2. OOO pending Suspense & PPR postponed slots with rawtext <style>/<script> (not closed by <!--/cordis-s-0-->)
  for (head_open, body_close) in rawtext_cases {
    let mut pend_unclosed = render_stream_with_options(doc([raw(head_open)], [suspense("fb", async { h("p").text("done") })]), no_nonce_opts());
    let shell_unclosed = next_ok(&mut pend_unclosed).await;
    let rest_unclosed = drain_to_string(pend_unclosed).await;
    assert!(shell_unclosed.contains("</body></html><script>"), "OOO suspense must not split </body></html> inside unclosed head {head_open:?}: {shell_unclosed}");
    assert!(!rest_unclosed.ends_with("</body></html>"), "OOO suspense unclosed tail must stay in shell for {head_open:?}: {rest_unclosed}");

    let mut pend_closed = render_stream_with_options(doc([raw(head_open)], [raw(body_close), suspense("fb", async { h("p").text("done") })]), no_nonce_opts());
    let shell_closed = next_ok(&mut pend_closed).await;
    let rest_closed = drain_to_string(pend_closed).await;
    assert!(!shell_closed.contains("</body></html>"), "OOO suspense must split </body></html> once head {head_open:?} is closed by {body_close:?} in body: {shell_closed}");
    assert!(rest_closed.ends_with("</body></html>"), "OOO suspense closed tail must flush at end for {head_open:?}: {rest_closed}");

    let ppr_unclosed = prerender(doc([raw(head_open)], [postpone("slot", h("span").text("fb"))])).await.expect("prerender unclosed");
    assert!(ppr_unclosed.prelude().ends_with("</body></html>"), "PPR postponed prelude must keep </body></html> when head {head_open:?} stays unclosed: {}", ppr_unclosed.prelude());
    let slots = PostponedSlots::default().insert("slot", async { h("p").text("resumed") });
    let mut res_unclosed = resume(&ppr_unclosed, slots, no_nonce_opts());
    let res_shell_unclosed = next_ok(&mut res_unclosed).await;
    let res_rest_unclosed = drain_to_string(res_unclosed).await;
    assert!(res_shell_unclosed.contains("</body></html><script>"), "PPR postponed resume must not split </body></html> when head {head_open:?} stays unclosed: {res_shell_unclosed}");
    assert!(!res_rest_unclosed.ends_with("</body></html>"), "PPR postponed unclosed tail must not flush at end for {head_open:?}: {res_rest_unclosed}");

    let ppr_closed = prerender(doc([raw(head_open)], [raw(body_close), postpone("slot", h("span").text("fb"))])).await.expect("prerender closed");
    assert!(!ppr_closed.prelude().ends_with("</body></html>"), "PPR postponed prelude must split </body></html> once head {head_open:?} is closed by {body_close:?}: {}", ppr_closed.prelude());
    let slots = PostponedSlots::default().insert("slot", async { h("p").text("resumed") });
    let mut res_closed = resume(&ppr_closed, slots, no_nonce_opts());
    let res_shell_closed = next_ok(&mut res_closed).await;
    let res_rest_closed = drain_to_string(res_closed).await;
    assert!(!res_shell_closed.contains("</body></html>"), "PPR postponed resume shell must not contain </body></html> once head {head_open:?} is closed by {body_close:?}: {res_shell_closed}");
    assert!(res_rest_closed.ends_with("</body></html>"), "PPR postponed closed tail must flush at end for {head_open:?}: {res_rest_closed}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ssr_open_template_root_data_foreign_tail_in_order_deferred_and_fail_closed_nonce() {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  // 1. Open <template> makes Html5Scanner::is_root_data() false: OOO & PPR must NOT split </body></html> inside open <template>,
  //    while balanced <template>...</template> still splits cleanly.
  let unclosed_tmpl_ooo = || doc([title("T")], [raw("<template>"), defer_payload("k", async { DeferredPayload::Json("1".into()) })]);
  let mut ooo_s = render_stream_with_options(unclosed_tmpl_ooo(), no_nonce_opts());
  let ooo_shell = next_ok(&mut ooo_s).await;
  let ooo_rest = drain_to_string(ooo_s).await;
  assert!(ooo_shell.contains("</body></html>"), "unclosed <template> must prevent splitting </body></html> in OOO shell: {ooo_shell}");
  assert!(!ooo_rest.ends_with("</body></html>"), "unclosed <template> tail must not be split off: {ooo_rest}");

  let balanced_tmpl_ooo = || doc([title("T")], [raw("<template><i>x</i></template>"), defer_payload("k", async { DeferredPayload::Json("1".into()) })]);
  let mut ooo_bal = render_stream_with_options(balanced_tmpl_ooo(), no_nonce_opts());
  let ooo_bal_shell = next_ok(&mut ooo_bal).await;
  let ooo_bal_rest = drain_to_string(ooo_bal).await;
  assert!(!ooo_bal_shell.contains("</body></html>"), "balanced <template> must allow splitting </body></html> in OOO shell: {ooo_bal_shell}");
  assert!(ooo_bal_rest.ends_with("</body></html>"), "balanced <template> tail must flush at end: {ooo_bal_rest}");

  let ppr_open_tmpl = prerender(doc([title("P")], [raw("<template>"), postpone("s", h("span").text("fb"))])).await.expect("prerender open template");
  assert!(ppr_open_tmpl.prelude().ends_with("</body></html>"), "PPR prelude must keep </body></html> when <template> is unclosed: {}", ppr_open_tmpl.prelude());
  let ppr_bal_tmpl = prerender(doc([title("P")], [raw("<template><i>x</i></template>"), postpone("s", h("span").text("fb"))])).await.expect("prerender balanced template");
  assert!(!ppr_bal_tmpl.prelude().ends_with("</body></html>"), "PPR prelude must split </body></html> when <template> is balanced: {}", ppr_bal_tmpl.prelude());

  // Head-hoisted open <template> must also prevent tail splitting.
  let ppr_head_open_tmpl = prerender(doc([raw("<template>")], [postpone("s", h("span").text("fb"))])).await.expect("prerender head open template");
  assert!(ppr_head_open_tmpl.prelude().ends_with("</body></html>"), "PPR prelude with head open <template> must keep </body></html>: {}", ppr_head_open_tmpl.prelude());

  // 2. Unclosed <svg>/<math> in shell.0 (with head_non_root_data == false) must prevent tail splitting in OOO & PPR.
  for (foreign_open, fb_tag) in [("<svg>", "g"), ("<math>", "mi")] {
    let mut s = render_stream_with_options(doc([title("F")], [raw(foreign_open), defer_payload("k", async { DeferredPayload::Json("1".into()) })]), no_nonce_opts());
    let sh = next_ok(&mut s).await;
    let rest = drain_to_string(s).await;
    assert!(sh.contains("</body></html>"), "unclosed {foreign_open} in body must prevent OOO tail split: {sh}");
    assert!(!rest.ends_with("</body></html>"), "unclosed {foreign_open} tail must not flush at end: {rest}");

    let ppr_f = prerender(doc([title("F")], [raw(foreign_open), postpone("s", h(fb_tag).text("fb"))])).await.expect("prerender foreign");
    assert!(ppr_f.prelude().ends_with("</body></html>"), "unclosed {foreign_open} in body must prevent PPR tail split: {}", ppr_f.prelude());
  }

  // 3. InOrderMode deferred payloads inside <template>, <svg>, and <math>:
  //    payloads must be deferred until after the closing tag, never injected as <script> inside special elements.
  for (tag, close_tag) in [("template", "</template>"), ("svg", "</svg>"), ("math", "</math>")] {
    let page = document("en", h("head").child(title("InOrderDefer")), h("body").child(h(tag).child(defer_payload("d1", async { DeferredPayload::Json(r#"{"ok":true}"#.into()) }))));
    let out = collect_stream_str(page, Some(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder))).await;
    let close_pos = out.find(close_tag).unwrap_or_else(|| panic!("{tag}: missing {close_tag} in {out}"));
    let script_pos = out.find("$cordisD(").unwrap_or_else(|| panic!("{tag}: missing $cordisD in {out}"));
    assert!(script_pos > close_pos, "{tag}: deferred payload script must appear after {close_tag}, got:\n{out}");
    let open_pos = out.find(&format!("<{tag}>")).unwrap();
    assert!(!out[open_pos..close_pos].contains("<script"), "{tag}: must not inject <script> inside <{tag}>: {out}");
  }
  // Inside RCDATA <textarea>, deferred payload scripts must never be injected inside <textarea>...</textarea>.
  let ta_page = document("en", h("head").child(title("InOrderDeferTA")), h("body").child(h("textarea").child(defer_payload("d1", async { DeferredPayload::Json(r#"{"ok":true}"#.into()) }))));
  let ta_out = collect_stream_str(ta_page, Some(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder))).await;
  let ta_open = ta_out.find("<textarea>").unwrap();
  let ta_close = ta_out.find("</textarea>").unwrap();
  assert!(!ta_out[ta_open..ta_close].contains("<script"), "textarea: must not inject <script> inside <textarea>: {ta_out}");

  // 3b. InOrderMode deferred payload errors: Graceful (Fallback) emits $cordisDE + invokes on_error; Strict returns Err; Aborted returns SsrError::Aborted.
  let err_hits = Arc::new(AtomicUsize::new(0));
  let err_hits_cb = Arc::clone(&err_hits);
  let err_graceful_page =
    document("en", h("head").child(title("DeferErrGraceful")), h("body").child(h("svg").child(try_defer_payload("bad", async { Err::<DeferredPayload, _>(SsrError::from("boom-defer")) }))));
  let graceful_out = drain_html_stream(render_stream_with_options(
    err_graceful_page,
    RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder).with_error_mode(ErrorMode::Fallback).with_on_error(move |_| {
      err_hits_cb.fetch_add(1, Ordering::SeqCst);
    }),
  ))
  .await
  .expect("graceful deferred error should succeed");
  let svg_end = graceful_out.find("</svg>").expect("missing </svg>");
  let de_pos = graceful_out.find("$cordisDE(").expect("missing $cordisDE");
  assert!(de_pos > svg_end, "graceful $cordisDE must be deferred past </svg>: {graceful_out}");
  assert_eq!(err_hits.load(Ordering::SeqCst), 1, "on_error must be invoked once for deferred payload error");

  let err_strict_page =
    document("en", h("head").child(title("DeferErrStrict")), h("body").child(h("svg").child(try_defer_payload("bad", async { Err::<DeferredPayload, _>(SsrError::from("strict-boom")) }))));
  let strict_res = drain_html_stream(render_stream_with_options(
    err_strict_page,
    RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder).with_error_mode(ErrorMode::Strict),
  ))
  .await;
  assert_eq!(strict_res, Err(SsrError::from("strict-boom")), "Strict mode must propagate deferred payload error");

  let abort_ctrl = AbortController::new();
  let abort_sig = abort_ctrl.signal();
  abort_ctrl.abort();
  let abort_page = document("en", h("head").child(title("DeferAbort")), h("body").child(h("svg").child(try_defer_payload("ab", async { Err::<DeferredPayload, _>(SsrError::Aborted) }))));
  let abort_res = drain_html_stream(render_stream_with_options(
    abort_page,
    RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder).with_error_mode(ErrorMode::Fallback).with_abort_signal(abort_sig),
  ))
  .await;
  assert_eq!(abort_res, Err(SsrError::Aborted), "Aborted deferred payload must propagate SsrError::Aborted");

  // 3c. InOrderMode deferred payload buffering enforces max_output_bytes.
  let big_json = format!("\"{}\"", "x".repeat(512));
  let cap_page = document("en", h("head").child(title("Cap")), h("body").child(h("svg").child(defer_payload("big", async move { DeferredPayload::Json(big_json) }))));
  let cap_res =
    drain_html_stream(render_stream_with_options(cap_page, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder).with_max_output_bytes(Some(256))))
      .await;
  assert!(matches!(cap_res, Err(SsrError::Limit(ref m)) if m.contains("max output bytes")), "buffered deferred payload must enforce max_output_bytes, got {cap_res:?}");

  // 4. Fail-closed CSP nonce enforcement for NoncePolicy::PerRequest with nonce: None across all entrypoints.
  let per_req_no_nonce = RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest);
  for make_tree in [
    Box::new(|| h("div").child(h("script").text("alert(1)"))) as Box<dyn Fn() -> Html>,
    Box::new(|| h("div").child(h("style").text("body{color:red}"))),
    Box::new(|| document("en", h("head").child(title("T")), h("body").child(Html::Head(vec![h("style").text(".h{}")])))),
  ] {
    assert_eq!(render_to_string_with_options(make_tree(), &per_req_no_nonce).await, Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())));
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let opts = per_req_no_nonce.clone().with_streaming_mode(mode);
      let s_res = drain_html_stream(render_stream_with_options(make_tree(), opts.clone())).await;
      assert_eq!(s_res, Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())), "render_stream {mode:?}");
      let p_res = match prepare_stream_with_options(make_tree(), opts).await {
        Ok(prepared) => drain_html_stream(prepared.into_stream()).await.err(),
        Err(e) => Some(e),
      };
      assert_eq!(p_res, Some(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())), "prepare_stream {mode:?}");
    }
  }

  // Late suspense returning un-nonced <script> under PerRequest without nonce fails closed:
  // Strict mode propagates the error; Fallback mode suppresses the script and renders the safe error fallback.
  let late_script = || document("en", h("head").child(title("L")), h("body").child(suspense("fb", async { h("script").text("late()") })));
  let strict_per_req = per_req_no_nonce.clone().with_error_mode(ErrorMode::Strict);
  assert_eq!(render_to_string_with_options(late_script(), &strict_per_req).await, Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())));
  assert_eq!(
    drain_html_stream(render_stream_with_options(late_script(), strict_per_req.with_streaming_mode(StreamingMode::InOrder))).await,
    Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into()))
  );
  let fallback_late = drain_html_stream(render_stream_with_options(late_script(), per_req_no_nonce.clone().with_streaming_mode(StreamingMode::InOrder))).await.expect("fallback late");
  assert!(!fallback_late.contains("<script"), "fallback mode must not emit un-nonced <script>: {fallback_late}");

  // Allowed without nonce under PerRequest: static HTML without script/style, explicit nonce attr, rawtext <textarea>, and Disabled policy.
  assert!(render_to_string_with_options(h("div").text("safe"), &per_req_no_nonce).await.is_ok());
  assert!(render_to_string_with_options(h("script").attr("nonce", "explicit").text("ok()"), &per_req_no_nonce).await.is_ok());
  assert!(render_to_string_with_options(h("textarea").child(h("script").text("inert")), &per_req_no_nonce).await.is_ok());
  assert!(render_to_string_with_options(h("script").text("ok()"), &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.is_ok());
}

#[test]
fn escape_16_to_127_byte_strings_and_csprng_reseed() {
  use cordis_ssr::{escape_attr, escape_text, is_valid_csp_nonce, try_generate_csp_nonce};

  // 16..=127 byte strings exercise the find_dirty_simd_16 tier in find_html_escape.
  for len in [16usize, 17, 31, 32, 63, 64, 127] {
    let clean = "a".repeat(len);
    assert_eq!(escape_text(&clean), clean);
    assert_eq!(escape_attr(&clean), clean);
    for pos in [0, 15, len / 2, len - 1] {
      let mut s = clean.clone();
      s.replace_range(pos..pos + 1, "<");
      let expected = format!("{}&lt;{}", &clean[..pos], &clean[pos + 1..]);
      assert_eq!(escape_text(&s), expected, "escape_text len={len} pos={pos}");
      assert_eq!(escape_attr(&s), expected, "escape_attr len={len} pos={pos}");

      let mut sq = clean.clone();
      sq.replace_range(pos..pos + 1, "\"");
      assert_eq!(escape_text(&sq), sq, "escape_text ignores quotes len={len} pos={pos}");
      assert_eq!(escape_attr(&sq), format!("{}&quot;{}", &clean[..pos], &clean[pos + 1..]), "escape_attr len={len} pos={pos}");
    }
  }

  // Exercise BLAKE3-XOF CSPRNG across >1 MiB output (65,540 * 16B = 1,048,640B > 1 MiB reseed threshold).
  let mut prev = String::new();
  for i in 0..65_540usize {
    let n = try_generate_csp_nonce().expect("nonce");
    assert_eq!(n.len(), 22, "nonce #{i} wrong length");
    assert!(is_valid_csp_nonce(&n), "nonce #{i} invalid");
    assert_ne!(n, prev, "nonce #{i} repeated previous");
    prev = n;
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn error_redaction_and_digest_pipeline_across_modes_and_hooks() {
  use cordis_ssr::{ErrorRedaction, try_defer_json};

  assert_eq!(RenderOptions::default().error_redaction, ErrorRedaction::Redact);
  let nonce = "err_d1g3st_n0nc3_01";
  let make_page = || {
    document(
      "en",
      h("head").child(title("Error Digest Pipeline")),
      h("body")
        .child(try_suspense("loading", async { Err::<Html, _>(SsrError::from("secret db password</script>")) }))
        .child(try_defer_json::<u32, _>("user_data", async { Err(SsrError::from("secret db password</script>")) })),
    )
  };
  let extract_attr_digest = |html: &str| -> Option<String> {
    let marker = "data-cordis-error-digest=\"";
    let start = html.find(marker)? + marker.len();
    let end = start + html[start..].find('"')?;
    Some(html[start..end].to_owned())
  };
  let extract_de_args = |html: &str| -> String {
    let marker = "window.$cordisDE(";
    let start = html.find(marker).expect("missing $cordisDE") + marker.len();
    let end = start + html[start..].find(")</script>").expect("missing $cordisDE close");
    html[start..end].to_owned()
  };

  // 1. Default ErrorRedaction::Redact in both OutOfOrder and InOrder modes:
  //    never leaks raw error text, emits deterministic 16-char lowercase hex BLAKE3 digest in both
  //    window.$cordisDE and default Suspense fallback data-cordis-error-digest.
  let mut expected_digest = None;
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let html = drain_html_stream(render_stream_with_options(make_page(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode))).await.expect("redact render ok");
    assert!(!html.contains("secret db password"), "{mode:?}: Redact mode must not leak raw error:\n{html}");
    let attr_digest = extract_attr_digest(&html).expect("Redact mode must emit data-cordis-error-digest");
    assert_eq!(attr_digest.len(), 16, "{mode:?}: automatic BLAKE3 digest must be 16 hex chars: {attr_digest}");
    assert!(attr_digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "{mode:?}: digest must be lowercase hex: {attr_digest}");
    let de_args = extract_de_args(&html);
    assert_eq!(de_args, format!(r#""user_data","An error occurred while rendering deferred data.","{attr_digest}""#), "{mode:?}: $cordisDE args mismatch");
    if let Some(prev) = &expected_digest {
      assert_eq!(prev, &attr_digest, "digest must match across OutOfOrder and InOrder modes");
    } else {
      expected_digest = Some(attr_digest);
    }
  }

  // 2. ErrorRedaction::Expose in both OutOfOrder and InOrder modes:
  //    emits escaped SsrError::to_string() with no digest, and plain FALLBACK without data-cordis-error-digest.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let html = drain_html_stream(render_stream_with_options(make_page(), RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_error_redaction(ErrorRedaction::Expose)))
      .await
      .expect("expose render ok");
    assert!(html.contains(FALLBACK), "{mode:?}: Expose mode without digest must emit plain FALLBACK:\n{html}");
    assert!(extract_attr_digest(&html).is_none(), "{mode:?}: Expose mode without custom digest must omit data-cordis-error-digest");
    let de_args = extract_de_args(&html);
    assert_eq!(de_args, r#""user_data","deferred: secret db password\u003c/script\u003e""#, "{mode:?}: Expose mode must emit raw escaped SsrError");
  }

  // 3. Custom with_on_error_digest returning Some(custom_id) + existing with_on_error both run,
  //    and custom digest is escaped in both HTML attr and JS string contexts.
  let custom_raw = "trace-\"<&>'</script>";
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let on_err_hits = Arc::new(AtomicUsize::new(0));
    let on_err_hits_cb = Arc::clone(&on_err_hits);
    let opts = RenderOptions::new()
      .with_nonce(nonce)
      .with_streaming_mode(mode)
      .with_on_error(move |_| {
        on_err_hits_cb.fetch_add(1, Ordering::SeqCst);
      })
      .with_on_error_digest(move |_| Some(custom_raw.to_owned()));
    let html = drain_html_stream(render_stream_with_options(make_page(), opts)).await.expect("custom digest render ok");
    assert_eq!(on_err_hits.load(Ordering::SeqCst), 2, "{mode:?}: existing on_error must still fire alongside on_error_digest");
    assert_eq!(extract_attr_digest(&html).as_deref(), Some("trace-&quot;&lt;&amp;&gt;&#39;&lt;/script&gt;"), "{mode:?}: HTML attr digest must be escaped");
    let de_args = extract_de_args(&html);
    assert_eq!(de_args, r#""user_data","An error occurred while rendering deferred data.","trace-\"\u003c\u0026\u003e'\u003c/script\u003e""#, "{mode:?}: JS digest must be escaped");
  }

  // 4. Custom with_on_error_digest returning None falls back to automatic BLAKE3 digest in Redact mode,
  //    and omits digest in Expose mode.
  let fallback_to_blake3 = drain_html_stream(render_stream_with_options(make_page(), RenderOptions::new().with_nonce(nonce).with_on_error_digest(|_| None))).await.expect("redact none fallback");
  assert_eq!(extract_attr_digest(&fallback_to_blake3), expected_digest, "Redact + None digest hook must fall back to automatic BLAKE3 digest");

  let expose_none = drain_html_stream(render_stream_with_options(make_page(), RenderOptions::new().with_nonce(nonce).with_error_redaction(ErrorRedaction::Expose).with_on_error_digest(|_| None)))
    .await
    .expect("expose none");
  assert!(extract_attr_digest(&expose_none).is_none(), "Expose + None digest hook must omit digest");

  // 5. Custom with_error_fallback_with_digest receives Option<&str> digest (Some in Redact / custom, None in Expose).
  let fb_redact = render_to_string_with_options(
    make_page(),
    &RenderOptions::new().with_nonce(nonce).with_on_error_digest(|_| Some("custom-42".into())).with_error_fallback_with_digest(|_e, d| format!("<p data-d=\"{}\">oops</p>", d.unwrap_or("none"))),
  )
  .await
  .expect("fb with digest redact");
  assert!(fb_redact.contains("<p data-d=\"custom-42\">oops</p>"), "custom error_fallback_with_digest missing digest:\n{fb_redact}");

  let fb_expose = render_to_string_with_options(
    make_page(),
    &RenderOptions::new().with_nonce(nonce).with_error_redaction(ErrorRedaction::Expose).with_error_fallback_with_digest(|_e, d| format!("<p data-d=\"{}\">oops</p>", d.unwrap_or("none"))),
  )
  .await
  .expect("fb with digest expose");
  assert!(fb_expose.contains("<p data-d=\"none\">oops</p>"), "custom error_fallback_with_digest should see None in Expose mode:\n{fb_expose}");

  // 6. Node.js VM verification of defer_runtime.js:
  //    - window.$cordisDE(k, msg, digest) sets err.digest = digest
  //    - window.$cordisDE(k, msg) leaves err.digest undefined
  //    - Re-executing defer_runtime.js when window.$cordisData already exists still calls rm() via Document.prototype.currentScript
  let standalone_html =
    render_to_string_with_options(document("en", h("head").child(title("VM")), h("body").child(try_defer_json::<u32, SsrError>("k", async { Ok(1) }))), &RenderOptions::new().with_nonce(nonce))
      .await
      .expect("standalone defer html");
  let script_prefix = format!(r#"<script nonce="{nonce}">"#);
  let rt_start = standalone_html.find(&script_prefix).expect("defer script") + script_prefix.len();
  let rt_end = rt_start + standalone_html[rt_start..].find("</script>").expect("defer script end");
  let defer_rt_js = &standalone_html[rt_start..rt_end];

  let vm_script = r#"
(async () => {
  let csRemoved = 0;
  function FakeDoc() {}
  Object.defineProperty(FakeDoc.prototype, 'currentScript', {
    get() { return { remove() { csRemoved++; } }; },
    configurable: true,
  });
  const doc = Object.create(FakeDoc.prototype);
  doc.currentScript = { remove() { throw new Error('clobbered currentScript'); } };
  const sandbox = { Document: FakeDoc, document: doc, Object, Promise, Error, SyntaxError, JSON, Uint8Array, atob: strictAtob };
  sandbox.window = sandbox;
  vm.createContext(sandbox);

  // First run installs $cordisData/$cordisD/$cordisDE and removes currentScript.
  vm.runInContext(process.env.CORDIS_DEFER_JS, sandbox);
  assert.equal(csRemoved, 1);
  const firstFn = sandbox.window.$cordisData;

  // Second run with existing window.$cordisData must NOT overwrite it, and MUST still remove currentScript.
  vm.runInContext(process.env.CORDIS_DEFER_JS, sandbox);
  assert.equal(csRemoved, 2);
  assert.strictEqual(sandbox.window.$cordisData, firstFn);

  // $cordisDE with digest sets err.digest (pre-arrival & post-arrival).
  const preWithDigest = sandbox.window.$cordisData('with_digest');
  vm.runInContext('window.$cordisDE("with_digest","redacted","0123456789abcdef")', sandbox);
  await assert.rejects(preWithDigest, (e) => e instanceof sandbox.Error && e.message === 'redacted' && e.digest === '0123456789abcdef');
  await assert.rejects(sandbox.window.$cordisData('with_digest'), (e) => e instanceof sandbox.Error && e.digest === '0123456789abcdef');

  // $cordisDE without digest leaves err.digest undefined (pre-arrival & post-arrival).
  const preNoDigest = sandbox.window.$cordisData('no_digest');
  vm.runInContext('window.$cordisDE("no_digest","raw msg")', sandbox);
  await assert.rejects(preNoDigest, (e) => e instanceof sandbox.Error && e.message === 'raw msg' && e.digest === undefined && !('digest' in e));
  await assert.rejects(sandbox.window.$cordisData('no_digest'), (e) => e instanceof sandbox.Error && e.digest === undefined && !('digest' in e));

  assert.equal(csRemoved, 4);
})().catch((e) => { console.error(e); process.exit(1); });
"#;
  run_node_vm(vm_script, &[("CORDIS_DEFER_JS", defer_rt_js)]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn late_sealed_redirect_rejects_quoted_and_malformed_targets() {
  let nonce = "dGVzdG5vbmNlMTIzNDU2Nzg";
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    for bad in [
      "'//attacker.example'", "\"//attacker.example\"", "  '//attacker.example' ", "\t\"//attacker.example\"", "'\\evil.example'", "\"\\\\evil.example\"", "'//attacker.example", "/login?next='x'",
      "/login?next=\"x\"", "/login?a=1;url=https://attacker.example",
    ] {
      let meta_handle = ResponseMeta::new();
      let m_redir = meta_handle.clone();
      let (open_late, wait_late) = make_gate();
      let target = bad.to_owned();
      let late_doc = document(
        "en",
        h("head").child(title("Late Bad")),
        h("body").child(suspense("loading", async move {
          wait_late.await;
          assert!(!m_redir.redirect(302, target), "sealed redirect must return false");
          h("p").text("done")
        })),
      );
      let prepared = prepare_stream_with_options(late_doc, RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_response_meta(meta_handle.clone())).await.expect("prepare");
      collect_headers_via(|s| prepared.apply_response_headers_to(s));
      assert!(meta_handle.is_sealed());
      open_late();
      let out = drain_html_stream(prepared.into_stream()).await.expect("late stream");
      assert!(!out.contains(r#"http-equiv="refresh""#), "{mode:?}: unsafe late redirect {bad:?} must not emit meta-refresh:\n{out}");
    }

    for (good, expected_attr) in [
      ("/login?next=/home&a=1", r#"http-equiv="refresh" content="0;url=/login?next=/home&amp;a=1""#),
      ("https://example.com/callback?ok=1", r#"http-equiv="refresh" content="0;url=https://example.com/callback?ok=1""#),
    ] {
      let meta_handle = ResponseMeta::new();
      let m_redir = meta_handle.clone();
      let (open_late, wait_late) = make_gate();
      let target = good.to_owned();
      let late_doc = document(
        "en",
        h("head").child(title("Late Good")),
        h("body").child(suspense("loading", async move {
          wait_late.await;
          assert!(!m_redir.redirect(302, target), "sealed redirect returns false");
          h("p").text("done")
        })),
      );
      let prepared = prepare_stream_with_options(late_doc, RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_response_meta(meta_handle.clone())).await.expect("prepare");
      collect_headers_via(|s| prepared.apply_response_headers_to(s));
      assert!(meta_handle.is_sealed());
      open_late();
      let out = drain_html_stream(prepared.into_stream()).await.expect("late stream");
      assert!(out.contains(expected_attr), "{mode:?}: valid late redirect {good:?} missing meta-refresh:\n{out}");
    }
  }
}

#[tokio::test]
async fn ssr_header_sink_and_fallible_async_head_hooks() {
  use std::sync::{Arc, Mutex};

  #[derive(Default)]
  struct VecSink {
    status: Option<u16>,
    headers: Vec<(String, String)>,
  }
  impl SsrHeaderSink for VecSink {
    fn set_status(&mut self, status: u16) {
      self.status = Some(status);
    }
    fn has_header(&self, name: &str) -> bool {
      self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    fn set_header(&mut self, name: &str, value: &str) {
      self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
      self.headers.push((name.to_owned(), value.to_owned()));
    }
    fn append_header(&mut self, name: &str, value: &str) {
      self.headers.push((name.to_owned(), value.to_owned()));
    }
  }

  let meta = ResponseMeta::new();
  meta.set_status(201);
  meta.insert_header("x-custom", "yes");
  meta.append_header("set-cookie", "a=1");
  meta.append_header("set-cookie", "b=2");
  let opts = RenderOptions::new().with_nonce("sinkNonce123").with_response_meta(meta.clone());
  let mut sink = VecSink::default();
  opts.apply_response_headers_to(&mut sink);
  assert_eq!(sink.status, Some(201));
  assert!(meta.is_sealed());
  assert!(sink.headers.iter().any(|(k, v)| k == "content-security-policy" && v.contains("'nonce-sinkNonce123'")));
  assert!(sink.headers.iter().any(|(k, v)| k == "content-type" && v == "text/html; charset=utf-8"));
  assert_eq!(sink.headers.iter().filter(|(k, _)| k == "set-cookie").count(), 2);

  let prepared = prepare_stream_with_options(h("p").text("ok"), RenderOptions::new().with_nonce("prepSink456")).await.expect("prepare");
  let mut stream_sink = VecSink::default();
  prepared.apply_response_headers_to(&mut stream_sink);
  assert!(stream_sink.headers.iter().any(|(k, v)| k == "content-security-policy" && v.contains("'nonce-prepSink456'")));

  let mut head = RenderHead::new();
  head.register_fallible_async_fn(|_| async { Ok(vec![h("meta").attr("name", "healthy").attr("content", "1")]) });
  head.register_fallible_async_fn_when(|| false, |_| async { Err(SsrError::from("inactive hook must not run")) });
  head.register_fallible_async_fn_when(|| true, |_| async { Err(SsrError::from("boom head hook")) });

  let info = PageInfo::new("/page", "Page");
  let strict_err = head.collect_async_with_options(&info, &RenderOptions::new().with_error_mode(ErrorMode::Strict)).await.err().expect("strict mode must propagate fallible head hook error");
  assert!(strict_err.to_string().contains("boom head hook"), "unexpected strict error: {strict_err}");

  let seen_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_cb = Arc::clone(&seen_errors);
  let fallback_opts = RenderOptions::new().with_error_mode(ErrorMode::Fallback).with_on_error(move |err| {
    seen_cb.lock().unwrap().push(err.to_string());
  });
  let nodes = head.collect_async_with_options(&info, &fallback_opts).await.expect("fallback mode must return healthy nodes");
  assert_eq!(nodes.len(), 1);
  assert!(seen_errors.lock().unwrap().iter().any(|m| m.contains("boom head hook")));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn combined_island_defer_runtime_initializes_and_cleans_up_when_island_preregistered() {
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=");
  let combined = doc([h("title").text("Combined")], [make_island("App", Some(ClientDirective::Load)), defer_json("k2", async { serde_json::json!({"ok": 2}) })]);
  let out = collect_stream(combined, Some(opts)).await.concat();
  let start = out.find("<script nonce=").expect("combined script open");
  let body_start = out[start..].find('>').expect("script >") + start + 1;
  let body_end = out[body_start..].find("</script>").expect("script close") + body_start;
  let runtime_js = &out[body_start..body_end];

  // Defer runtime must precede the cordis-island guard so it executes even when cordis-island is already defined.
  let defer_pos = runtime_js.find("window.$cordisData").expect("defer runtime");
  let island_guard_pos = runtime_js.find("if (!customElements.get('cordis-island'))").expect("island guard");
  assert!(defer_pos < island_guard_pos, "defer runtime must be emitted before island guard");

  const NODE_TEST_JS: &str = r#"
let removed = 0;
globalThis.window = globalThis;
globalThis.customElements = { get: (n) => (n === 'cordis-island' ? function Existing() {} : undefined), define: () => { throw new Error('must not redefine'); } };
globalThis.document = { currentScript: { remove: () => { removed++; } } };
globalThis.Document = function Document() {};
const code = process.env.CORDIS_COMBINED_JS;
eval(code);
const hasApi = typeof window.$cordisData === 'function' && typeof window.$cordisD === 'function' && typeof window.$cordisDE === 'function';
window.$cordisD('k2', '{"v":42}', 0);
eval(code);
window.$cordisData('k2').then((val) => {
  console.log(JSON.stringify({ hasApi, removed, val }));
});
"#;
  let output = std::process::Command::new("node").arg("-e").arg(NODE_TEST_JS).env("CORDIS_COMBINED_JS", runtime_js).output().expect("run node");
  assert!(output.status.success(), "node failed: {}", String::from_utf8_lossy(&output.stderr));
  let parsed: serde_json::Value = serde_json::from_str(String::from_utf8(output.stdout).expect("utf8").trim()).expect("json");
  assert_eq!(parsed["hasApi"], true);
  assert_eq!(parsed["removed"], 3);
  assert_eq!(parsed["val"]["v"], 42);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn in_order_head_drain_emits_deferred_data_with_body_rawtext_foreign_template() {
  for (open_tag, close_tag) in [("<textarea>", "</textarea>"), ("<script>", "</script>"), ("<svg>", "</svg>"), ("<template>", "</template>")] {
    let make_doc = || {
      let head_node = h("head").child(h("title").text("T")).child(defer_json("head_k", async { serde_json::json!({"ok": 1}) }));
      let body_node = h("body").children([raw(open_tag), suspense(h("span").text("load"), async { Html::Text("done".into()) }), raw(close_tag)]);
      document("en", head_node, body_node)
    };
    let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=").with_streaming_mode(StreamingMode::InOrder);
    let streamed = collect_stream(make_doc(), Some(opts.clone())).await.concat();
    assert!(streamed.contains("$cordisD(\"head_k\""), "in-order stream dropped head DeferData for {open_tag}: {streamed}");

    let buffered = render_to_string_with_options(make_doc(), &opts).await.expect("render_to_string");
    assert!(buffered.contains("$cordisD(\"head_k\""), "render_to_string dropped head DeferData for {open_tag}: {buffered}");
  }
}

#[tokio::test]
async fn compute_error_digest_matches_redacted_fallback_and_on_error() {
  let observed = Arc::new(Mutex::new(Vec::<String>::new()));
  let obs_cl = Arc::clone(&observed);
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=").with_error_redaction(ErrorRedaction::Redact).with_on_error(move |err| {
    obs_cl.lock().unwrap().push(compute_error_digest(err));
  });
  let tree = doc([h("title").text("Err")], [try_suspense(h("p").text("loading"), async { Err::<Html, SsrError>(SsrError::from("secret db failure")) })]);
  let html = render_to_string_with_options(tree, &opts).await.expect("render");
  let digests = observed.lock().unwrap().clone();
  assert_eq!(digests.len(), 1);
  assert_eq!(digests[0].len(), 16);
  assert!(digests[0].bytes().all(|b| b.is_ascii_hexdigit()));
  let attr = format!("data-cordis-error-digest=\"{}\"", digests[0]);
  assert!(html.contains(&attr), "expected HTML to contain {attr}, got: {html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn preinit_script_and_module_hoist_dedup_link_headers_swap_runtime_and_ppr() {
  let meta = ResponseMeta::new();
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=").with_response_meta(meta.clone());
  let tree = doc(
    [h("title").text("Preinit")],
    [
      preinit_script("/assets/app.js", Some("anonymous")),
      preinit_script("/assets/app.js", Some("anonymous")),
      preinit_module("/assets/app.js", None),
      preinit_module("/assets/mod.js", Some("anonymous")),
      preinit_module("/assets/mod.js", Some("anonymous")),
      preinit_script("https://evil.example/ext.js", None),
      Html::Head(vec![h("script").text("window.__inlineA = 1;"), h("script").text("window.__inlineB = 2;")]),
      suspense(h("div").text("loading"), async { fragment([preinit_script("/assets/app.js", Some("anonymous")), preinit_module("/assets/late.js", None), h("p").text("ready")]) }),
    ],
  );
  let html = render_to_string_with_options(tree, &opts).await.expect("render");
  assert_eq!(html.matches("src=\"/assets/app.js\"").count(), 2, "classic and module with same src must be distinct and deduplicated once each: {html}");
  assert_eq!(html.matches("src=\"/assets/mod.js\"").count(), 1, "duplicate module script must be deduplicated: {html}");
  assert_eq!(html.matches("src=\"/assets/late.js\"").count(), 1, "late suspense module script must be hoisted: {html}");
  assert!(html.contains("window.__inlineA = 1;") && html.contains("window.__inlineB = 2;"), "inline scripts without src must remain unkeyed: {html}");

  let links = meta.header_values("link");
  assert!(links.iter().any(|h| h == "</assets/app.js>; rel=preload; as=script; crossorigin=anonymous"), "missing classic preload header: {links:?}");
  assert!(links.iter().any(|h| h == "</assets/app.js>; rel=modulepreload"), "missing modulepreload header: {links:?}");
  assert!(links.iter().any(|h| h == "</assets/mod.js>; rel=modulepreload; crossorigin=anonymous"), "missing mod modulepreload header: {links:?}");
  assert!(!links.iter().any(|h| h.contains("evil.example")), "cross-origin script must not emit Link header: {links:?}");
  assert_eq!(links.iter().filter(|h| h.as_str() == "</assets/mod.js>; rel=modulepreload; crossorigin=anonymous").count(), 1, "Link headers must be deduplicated: {links:?}");

  // Verify swap_runtime.js k(e) deduplicates external scripts by src + module/classic distinction while preserving inline scripts.
  let swap_js = include_str!("../../src/swap_runtime.js");
  const SCRIPT_DEDUP_JS: &str = r#"
const mkEl = (tag, attrs = {}) => ({
  nodeType: 1, tagName: tag.toUpperCase(), parentNode: null, _a: attrs,
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._a, k) ? this._a[k] : null; },
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._a, k); },
  setAttribute(k, v) { this._a[k] = String(v); },
  remove() { if (this.parentNode) this.parentNode._rm(this); },
});
const mkCont = () => {
  const ch = [];
  const obj = {
    get firstChild() { return ch[0] || null; },
    get firstElementChild() { return ch[0] || null; },
    appendChild(n) { n.remove(); n.parentNode = obj; ch.push(n); sync(); return n; },
    _rm(n) { const i = ch.indexOf(n); if (i >= 0) ch.splice(i, 1); n.parentNode = null; sync(); },
    _ch: ch,
  };
  const sync = () => { for (let i = 0; i < ch.length; i++) { ch[i].nextSibling = ch[i + 1] || null; ch[i].nextElementSibling = ch[i + 1] || null; } };
  return obj;
};
const head = mkCont();
head.appendChild(mkEl('script', { src: '/a.js', async: '' }));
head.appendChild(mkEl('script', { src: '/m.js', type: 'module' }));
const tpl = { content: mkCont(), remove() {} };
tpl.content.appendChild(mkEl('script', { src: '/a.js', async: '' }));
tpl.content.appendChild(mkEl('script', { src: '/a.js', type: 'module' }));
tpl.content.appendChild(mkEl('script', { src: '/m.js', type: 'module' }));
tpl.content.appendChild(mkEl('script', {}));
globalThis.window = globalThis;
globalThis.Document = function Document() {};
globalThis.document = { head, body: mkCont(), documentElement: mkEl('html'), getElementById: (id) => (id === 'cordis-head-1' ? tpl : null), createElement: (t) => mkEl(t) };
eval(process.env.CORDIS_SWAP_JS);
window.$cordisRC(1);
console.log(JSON.stringify(head._ch.map((e) => (e.getAttribute('type') || 'classic') + ':' + (e.getAttribute('src') || 'inline'))));
"#;
  let output = std::process::Command::new("node").arg("-e").arg(SCRIPT_DEDUP_JS).env("CORDIS_SWAP_JS", swap_js).output().expect("run node");
  assert!(output.status.success(), "node failed: {}", String::from_utf8_lossy(&output.stderr));
  let got: Vec<String> = serde_json::from_str(String::from_utf8(output.stdout).expect("utf8").trim()).expect("json");
  assert_eq!(got, vec!["classic:/a.js", "module:/m.js", "module:/a.js", "classic:inline"]);

  // Verify PPR PostponedState roundtrip preserves Script and ModuleScript HeadKey validation.
  let ppr_opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=");
  let ppr_doc = doc([h("title").text("PPR")], [preinit_script("/ppr/a.js", None), preinit_module("/ppr/m.js", None), postpone("slot1", h("span").text("loading"))]);
  let state = prerender_with_options(ppr_doc, &ppr_opts).await.expect("prerender");
  let bytes = state.to_bytes().expect("serialize");
  let decoded = PostponedState::from_bytes(&bytes).expect("deserialize valid script HeadKeys");
  assert_eq!(decoded.prelude().matches("src=\"/ppr/a.js\"").count(), 1);
  assert_eq!(decoded.prelude().matches("src=\"/ppr/m.js\"").count(), 1);
}

#[test]
fn script_link_headers_skip_nomodule_and_non_js_types() {
  let scripts = || {
    vec![
      // Skipped: classic nomodule (lowercase and uppercase attribute)
      h("script").attr("nomodule", "").attr("src", "/assets/legacy.js"),
      h("script").attr("NOMODULE", "nomodule").attr("src", "/assets/legacy-upper.js"),
      // Skipped: non-JavaScript data/metadata types, parameterized MIME types, & whitespace-only type
      h("script").attr("type", "application/json").attr("src", "/data/state.json"),
      h("script").attr("TYPE", "application/ld+json").attr("src", "/data/schema.jsonld"),
      h("script").attr("type", "importmap").attr("src", "/data/importmap.json"),
      h("script").attr("type", "speculationrules").attr("src", "/data/speculation.json"),
      h("script").attr("type", "text/plain").attr("src", "/data/notes.txt"),
      h("script").attr("type", "   ").attr("src", "/data/blank-type.js"),
      h("script").attr("TYPE", "TEXT/JAVASCRIPT; charset=utf-8").attr("src", "/assets/params.js").attr("crossorigin", "anonymous"),
      h("script").attr("type", " application/javascript ; charset=utf-8 ").attr("src", "/assets/app-js-params.js"),
      // Preloaded: classic JS (omitted type, empty type, exact/whitespace-padded JS MIME types) and ES modules (including with nomodule)
      h("script").attr("src", "/assets/classic.js"),
      h("script").attr("type", "").attr("src", "/assets/empty-type.js"),
      h("script").attr("type", "text/javascript").attr("src", "/assets/text-js.js"),
      h("script").attr("TYPE", " TEXT/JAVASCRIPT ").attr("src", "/assets/spaced-js.js").attr("crossorigin", "anonymous"),
      h("script").attr("type", " application/javascript ").attr("src", "/assets/app-js.js"),
      h("script").attr("type", "module").attr("src", "/assets/module.js"),
      h("script").attr("type", "module").attr("nomodule", "").attr("src", "/assets/mod-nomodule.js"),
      h("script").attr("TYPE", " MODULE ").attr("nomodule", "").attr("src", "/assets/module-upper.js").attr("crossorigin", "anonymous"),
    ]
  };

  let mut head = RenderHead::new();
  head.register_fn(move |_| scripts());
  let info = PageInfo::new("/scripts", "Scripts");
  let headers = head.collect_link_headers(&info);
  let expected = vec![
    "</assets/classic.js>; rel=preload; as=script".to_owned(),
    "</assets/empty-type.js>; rel=preload; as=script".to_owned(),
    "</assets/text-js.js>; rel=preload; as=script".to_owned(),
    "</assets/spaced-js.js>; rel=preload; as=script; crossorigin=anonymous".to_owned(),
    "</assets/app-js.js>; rel=preload; as=script".to_owned(),
    "</assets/module.js>; rel=modulepreload".to_owned(),
    "</assets/mod-nomodule.js>; rel=modulepreload".to_owned(),
    "</assets/module-upper.js>; rel=modulepreload; crossorigin=anonymous".to_owned(),
  ];
  assert_eq!(headers, expected);

  // Skipped scripts must still render in <head> and deduplicate by src as before.
  let mut dedupe_head = RenderHead::new();
  dedupe_head.register_fn(move |_| {
    let mut nodes = scripts();
    nodes.push(h("script").attr("nomodule", "").attr("src", "/assets/legacy.js"));
    nodes.push(h("script").attr("type", "application/json").attr("src", "/data/state.json"));
    nodes
  });
  let rendered = render_sync(dedupe_head.document("en", &info, h("body")));
  assert_eq!(rendered.matches("src=\"/assets/legacy.js\"").count(), 1);
  assert_eq!(rendered.matches("src=\"/data/state.json\"").count(), 1);
  assert_eq!(rendered.matches("src=\"/data/importmap.json\"").count(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_to_string_response_meta_skips_nomodule_and_non_js_script_preloads() {
  let meta = ResponseMeta::new();
  let opts = RenderOptions::new().with_nonce("dGVzdG5vbmNlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=").with_response_meta(meta.clone());
  let tree = doc(
    [
      h("title").text("Script Preloads"),
      h("script").attr("nomodule", "").attr("src", "/assets/legacy.js"),
      h("script").attr("type", "application/json").attr("src", "/data/bootstrap.json"),
      h("script").attr("type", "application/ld+json").attr("src", "/data/ld.json"),
      h("script").attr("type", "importmap").attr("src", "/data/map.json"),
      h("script").attr("type", "text/javascript; charset=utf-8").attr("src", "/assets/params.js"),
      h("script").attr("src", "/assets/classic.js"),
      h("script").attr("type", " TEXT/JAVASCRIPT ").attr("src", "/assets/spaced.js"),
      h("script").attr("type", "module").attr("src", "/assets/app.js"),
      h("script").attr("type", "module").attr("nomodule", "").attr("src", "/assets/mod-nomodule.js"),
    ],
    [h("main").text("ok")],
  );
  let html = render_to_string_with_options(tree, &opts).await.expect("render");
  assert!(html.contains("src=\"/assets/legacy.js\"") && html.contains("src=\"/data/bootstrap.json\"") && html.contains("src=\"/assets/params.js\""));
  assert_eq!(
    meta.header_values("link"),
    vec![
      "</assets/classic.js>; rel=preload; as=script".to_owned(),
      "</assets/spaced.js>; rel=preload; as=script".to_owned(),
      "</assets/app.js>; rel=modulepreload".to_owned(),
      "</assets/mod-nomodule.js>; rel=modulepreload".to_owned(),
    ]
  );
}

#[cfg(all(feature = "json", not(target_arch = "wasm32")))]
#[tokio::test]
async fn bootstrap_script_sri_crossorigin_import_map_modes_and_link_headers() {
  let sha256 = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
  let sha384 = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";
  let sha512 = "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";
  let multi_sri = format!("{sha256} {sha384}");
  let import_map = r#"{"imports":{"app":"/assets/app.mjs","lib":"/assets/lib.mjs"},"scopes":{"/admin/":{"lib":"/assets/admin-lib.mjs"}}}"#;

  // 1. Descriptor constructors, From impls, and has_bootstrap with empty/whitespace/non-empty import_map.
  assert_eq!(BootstrapScript::from("/a.js"), BootstrapScript::new("/a.js"));
  assert_eq!(BootstrapScript::from("/a.js".to_owned()), BootstrapScript::new("/a.js"));
  assert!(!RenderOptions::new().with_import_map("").has_bootstrap());
  assert!(!RenderOptions::new().with_import_map("  \n\t  ").has_bootstrap());
  assert!(RenderOptions::new().with_import_map("{}").has_bootstrap());

  let make_opts = |mode: StreamingMode, meta: ResponseMeta| {
    RenderOptions::new()
      .with_nonce("sriNonce12345678")
      .with_streaming_mode(mode)
      .with_response_meta(meta)
      .with_import_map(import_map)
      .with_bootstrap_script_content("window.__BOOT__=1;")
      .with_bootstrap_scripts([
        BootstrapScript::new("/assets/runtime.js").with_integrity(multi_sri.clone()).with_crossorigin("anonymous"),
        BootstrapScript::new("/assets/bare.js").with_crossorigin(""),
      ])
      .with_bootstrap_modules([BootstrapScript::new("/assets/entry.mjs").with_integrity(sha512).with_crossorigin("use-credentials")])
  };

  let expected_import_map = format!(r#"<script nonce="sriNonce12345678" type="importmap">{import_map}</script>"#);
  let expected_inline = r#"<script nonce="sriNonce12345678">window.__BOOT__=1;</script>"#;
  let expected_s1 = format!(r#"<script nonce="sriNonce12345678" src="/assets/runtime.js" integrity="{multi_sri}" crossorigin="anonymous" async></script>"#);
  let expected_s2 = r#"<script nonce="sriNonce12345678" src="/assets/bare.js" crossorigin async></script>"#;
  let expected_m1 = format!(r#"<script nonce="sriNonce12345678" type="module" src="/assets/entry.mjs" integrity="{sha512}" crossorigin="use-credentials" async></script>"#);
  let expected_links = vec![
    "</assets/runtime.js>; rel=preload; as=script; crossorigin=anonymous".to_owned(),
    "</assets/bare.js>; rel=preload; as=script; crossorigin".to_owned(),
    "</assets/entry.mjs>; rel=modulepreload; crossorigin=use-credentials".to_owned(),
  ];

  let assert_order_and_links = |label: &str, html: &str, links: &[String]| {
    let p_map = html.find(&expected_import_map).unwrap_or_else(|| panic!("{label}: missing importmap in {html}"));
    let p_inline = html.find(expected_inline).unwrap_or_else(|| panic!("{label}: missing inline in {html}"));
    let p_s1 = html.find(&expected_s1).unwrap_or_else(|| panic!("{label}: missing s1 in {html}"));
    let p_s2 = html.find(expected_s2).unwrap_or_else(|| panic!("{label}: missing s2 in {html}"));
    let p_m1 = html.find(&expected_m1).unwrap_or_else(|| panic!("{label}: missing m1 in {html}"));
    let p_body_close = html.find("</body>").unwrap_or_else(|| panic!("{label}: missing </body> in {html}"));
    assert!(p_map < p_inline && p_inline < p_s1 && p_s1 < p_s2 && p_s2 < p_m1 && p_m1 < p_body_close, "{label}: wrong order in {html}");
    assert_eq!(links, expected_links.as_slice(), "{label}: link headers mismatch");
  };

  // 2. Buffered render_to_string_with_options.
  let meta = ResponseMeta::new();
  let buffered = render_to_string_with_options(body_doc([h("main").text("buffered")]), &make_opts(StreamingMode::OutOfOrder, meta.clone())).await.expect("buffered");
  assert_order_and_links("buffered", &buffered, &meta.header_values("link"));

  // 3. Streaming OutOfOrder and InOrder.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let meta = ResponseMeta::new();
    let tree = body_doc([suspense("loading", async { h("p").text("streamed") })]);
    let html = drain_to_string(render_stream_with_options(tree, make_opts(mode, meta.clone()))).await;
    assert_order_and_links(&format!("stream({mode:?})"), &html, &meta.header_values("link"));
  }

  // 4. PPR prerender + resume in both OutOfOrder and InOrder modes.
  let state = prerender_with_options(body_doc([postpone("slot", "fb")]), &no_nonce_opts()).await.expect("prerender");
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let meta = ResponseMeta::new();
    let slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
    let html = drain_to_string(resume(&state, slots, make_opts(mode, meta.clone()))).await;
    assert_order_and_links(&format!("ppr({mode:?})"), &html, &meta.header_values("link"));
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn bootstrap_script_sri_crossorigin_import_map_validation_escaping_and_limits() {
  let valid_sri = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";

  // 1. Invalid SRI values are rejected across buffered and streaming paths.
  for bad_sri in [
    "", "   ", "md5-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=", "sha256-", "sha256-=", "sha256-a", "sha256-a===", "sha256-ab=c", "sha256-abc==",
    "sha256-not!base64", "sha256-AAAA\" onload=\"alert(1)", "sha256-AAAA\nsha384-BBBB", "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU= md5-invalid",
  ] {
    for o in [
      no_nonce_opts().with_bootstrap_scripts([BootstrapScript::new("/app.js").with_integrity(bad_sri)]),
      no_nonce_opts().with_bootstrap_modules([BootstrapScript::new("/mod.mjs").with_integrity(bad_sri)]),
    ] {
      assert!(render_to_string_with_options(body_doc([h("p").text("x")]), &o).await.is_err(), "buffered must reject bad SRI {bad_sri:?}");
      let mut s = render_stream_with_options(body_doc([h("p").text("x")]), o);
      assert!(matches!(s.next().await, Some(Err(_))), "stream must reject bad SRI {bad_sri:?}");
    }
  }

  // 2. Invalid crossorigin values are rejected.
  for bad_co in ["invalid", "same-origin", "anonymous\" onload=\"1", "use-credentials\r\nX-Inject: 1"] {
    let o = no_nonce_opts().with_bootstrap_scripts([BootstrapScript::new("/app.js").with_crossorigin(bad_co)]);
    assert!(render_to_string_with_options(body_doc([h("p").text("x")]), &o).await.is_err(), "buffered must reject bad crossorigin {bad_co:?}");
    let mut s = render_stream_with_options(body_doc([h("p").text("x")]), o);
    assert!(matches!(s.next().await, Some(Err(_))), "stream must reject bad crossorigin {bad_co:?}");
  }

  // 3. Invalid import_map JSON (non-object, malformed, lone UTF-16 surrogates, or excessive depth) is rejected.
  #[cfg(feature = "json")]
  {
    let deep_map = format!("{}1{}", "{\"a\":".repeat(130), "}".repeat(130));
    for bad_map in [
      "[]",
      "\"imports\"",
      "123",
      "true",
      "null",
      "{",
      "{\"imports\":{},}",
      "{imports:{}}",
      "{} {}",
      "{\"a\":\"unterminated}",
      "{\"a\":\"bad\x01ctrl\"}",
      "{\"a\":\"\\u123g\"}",
      "{\"a\":01}",
      "{\"a\":\"\\uD800\"}",
      "{\"a\":\"\\uDC00\"}",
      "{\"a\":\"\\uD800x\"}",
      deep_map.as_str(),
    ] {
      let o = no_nonce_opts().with_import_map(bad_map);
      assert!(render_to_string_with_options(body_doc([h("p").text("x")]), &o).await.is_err(), "buffered must reject bad import_map {bad_map:?}");
      let mut s = render_stream_with_options(body_doc([h("p").text("x")]), o);
      assert!(matches!(s.next().await, Some(Err(_))), "stream must reject bad import_map {bad_map:?}");
    }
    // Valid UTF-16 surrogate pair and whitespace-padded JSON object are accepted.
    let valid_surrogate = "  {\"imports\":{\"a\":\"/\\uD83D\\uDE00.mjs\"}}  ";
    let ok_surrogate = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_nonce_opts().with_import_map(valid_surrogate)).await.expect("valid surrogate pair");
    assert!(ok_surrogate.contains(r#"<script type="importmap">{"imports":{"a":"/\uD83D\uDE00.mjs"}}</script>"#), "unexpected surrogate output: {ok_surrogate}");

    // 4. Empty / whitespace-only import_map behaves as absent (no nonce required under PerRequest, no tag emitted).
    for blank in ["", "   \n\t  "] {
      let o = RenderOptions::new().with_import_map(blank);
      let out = render_to_string_with_options(body_doc([h("p").text("ok")]), &o).await.expect("blank import_map allowed without nonce");
      assert!(!out.contains("importmap"), "blank import_map must not emit tag: {out}");
    }

    // 5. Non-empty import_map enforces NoncePolicy::PerRequest.
    let no_nonce_map = RenderOptions::new().with_import_map(r#"{"imports":{"a":"/a.mjs"}}"#);
    assert!(render_to_string_with_options(body_doc([h("p").text("x")]), &no_nonce_map).await.is_err());
    let mut s = render_stream_with_options(body_doc([h("p").text("x")]), no_nonce_map);
    assert!(matches!(s.next().await, Some(Err(_))));

    // 6. import_map breakout sequences (</script>, <!--, >, &, U+2028, U+2029) are escaped via escape_script_json.
    let breakout = "{\"imports\":{\"a\":\"/x?</script><!--&>\u{2028}\u{2029}\"}}";
    let out = render_to_string_with_options(body_doc([h("p").text("safe")]), &no_nonce_opts().with_import_map(breakout)).await.expect("escaped import_map");
    assert!(out.contains(r#"<script type="importmap">{"imports":{"a":"/x?\u003c/script\u003e\u003c!--\u0026\u003e\u2028\u2029"}}</script>"#), "unexpected import_map output: {out}");
    assert_eq!(out.matches("</script>").count(), 1, "breakout must not inject extra </script>: {out}");
    assert!(!out.contains("<!--"), "breakout must not leave raw <!--: {out}");
  }

  // 7. max_output_bytes enforces import_map and SRI attribute bytes across buffered, OOO, and InOrder modes.
  let base_len = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_nonce_opts()).await.expect("base").len();
  #[cfg(feature = "json")]
  {
    let tight_map = no_nonce_opts().with_max_output_bytes(Some(base_len + 20)).with_import_map(r#"{"imports":{"app":"/assets/very-long-app-bundle-path.mjs"}}"#);
    assert!(matches!(render_to_string_with_options(body_doc([h("p").text("ok")]), &tight_map).await, Err(SsrError::Limit(_))));
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let mut s = render_stream_with_options(body_doc([h("p").text("ok")]), tight_map.clone().with_streaming_mode(mode));
      assert!(matches!(s.next().await, Some(Err(SsrError::Limit(_)))), "{mode:?} must enforce max_output_bytes for import_map");
    }
  }
  let tight_sri = no_nonce_opts().with_max_output_bytes(Some(base_len + 40)).with_bootstrap_scripts([BootstrapScript::new("/a.js").with_integrity(valid_sri).with_crossorigin("anonymous")]);
  assert!(matches!(render_to_string_with_options(body_doc([h("p").text("ok")]), &tight_sri).await, Err(SsrError::Limit(_))));
}

#[cfg(all(feature = "json", not(target_arch = "wasm32")))]
#[tokio::test]
async fn import_map_emitted_in_head_before_module_scripts_and_islands() {
  let map = r#"{"imports":{"app":"/assets/app.mjs"}}"#;
  let nonce = "mapNonce12345678";
  let expected_tag = format!(r#"<script nonce="{nonce}" type="importmap">{map}</script>"#);
  let make_opts = |mode: StreamingMode| RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_import_map(map).with_bootstrap_modules(["/assets/entry.mjs"]);
  let assert_head_before_scripts = |label: &str, html: &str| {
    let p_head = html.find("<head>").unwrap_or_else(|| panic!("{label}: missing <head> in {html}"));
    let p_map = html.find(&expected_tag).unwrap_or_else(|| panic!("{label}: missing importmap in {html}"));
    let p_head_close = html.find("</head>").unwrap_or_else(|| panic!("{label}: missing </head> in {html}"));
    let p_mod = html.find(r#"type="module" src="/assets/mod.mjs""#).unwrap_or_else(|| panic!("{label}: missing module script in {html}"));
    let p_island_rt = html.find("customElements.define").unwrap_or_else(|| panic!("{label}: missing island runtime in {html}"));
    let p_boot_mod = html.find(r#"src="/assets/entry.mjs""#).unwrap_or_else(|| panic!("{label}: missing bootstrap module in {html}"));
    assert_eq!(p_map, p_head + "<head>".len(), "{label}: importmap must appear immediately after <head> in {html}");
    assert!(p_map < p_mod && p_mod < p_head_close && p_head_close < p_island_rt && p_island_rt < p_boot_mod, "{label}: wrong script ordering in {html}");
  };

  let make_tree = |with_suspense: bool| {
    let body_nodes: Vec<Html> =
      if with_suspense { vec![island("app", vec![], None, h("div").text("hi")), suspense("loading", async { h("p").text("done") })] } else { vec![island("app", vec![], None, h("div").text("hi"))] };
    doc([h("script").attr("type", "module").attr("src", "/assets/mod.mjs")], body_nodes)
  };

  // Sync buffered
  let buffered = render_to_string_with_options(make_tree(false), &make_opts(StreamingMode::OutOfOrder)).await.expect("buffered");
  assert_head_before_scripts("buffered", &buffered);

  // Streaming OOO and InOrder
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let html = drain_to_string(render_stream_with_options(make_tree(true), make_opts(mode))).await;
    assert_head_before_scripts(&format!("stream({mode:?})"), &html);
  }

  // PPR OOO and InOrder
  let ppr_tree = doc([h("script").attr("type", "module").attr("src", "/assets/mod.mjs")], [island("app", vec![], None, h("div").text("hi")), postpone("slot", "fb")]);
  let state = prerender_with_options(ppr_tree, &no_nonce_opts()).await.expect("prerender");
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
    let html = drain_to_string(resume(&state, slots, make_opts(mode))).await;
    assert_head_before_scripts(&format!("ppr({mode:?})"), &html);
  }

  // Document without <head> inserts importmap before <body>; fragment inserts at start before island runtime.
  let no_head = render_to_string_with_options(
    fragment([raw("<!DOCTYPE html><!-- <head> --><html>"), h("body").child(island("app", vec![], None, h("p").text("x"))), raw("</html>")]),
    &no_nonce_opts().with_import_map(map),
  )
  .await
  .expect("no head");
  let expected_plain = format!(r#"<script type="importmap">{map}</script>"#);
  let p_comment = no_head.find("<!-- <head> -->").expect("comment");
  let p_map = no_head.find(&expected_plain).expect("importmap");
  let p_body = no_head.find("<body>").expect("body");
  let p_rt = no_head.find("customElements.define").expect("island runtime");
  assert!(p_comment < p_map && p_map + expected_plain.len() == p_body && p_body < p_rt, "importmap must precede <body> and ignore commented <head>: {no_head}");

  let frag = render_to_string_with_options(fragment([island("app", vec![], None, h("p").text("x"))]), &no_nonce_opts().with_import_map(map)).await.expect("fragment");
  assert!(frag.starts_with(&expected_plain), "fragment importmap must appear at start: {frag}");
  assert!(frag.find(&expected_plain).unwrap() < frag.find("customElements.define").unwrap(), "fragment importmap must precede island runtime: {frag}");

  // InOrder with leading blocked slot defers import map until first non-empty chunk and emits it once.
  let blocked_tree = fragment([suspense("fb", async { h("main").text("after") })]);
  let blocked_html = drain_to_string(render_stream_with_options(blocked_tree, no_nonce_opts().with_streaming_mode(StreamingMode::InOrder).with_import_map(map))).await;
  assert_eq!(blocked_html.matches(&expected_plain).count(), 1, "leading blocked slot must emit importmap once: {blocked_html}");
  assert!(blocked_html.starts_with(&expected_plain), "leading blocked slot importmap must precede content: {blocked_html}");

  // PPR max_output_bytes enforces importmap bytes.
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let base_slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
    let base_len = drain_to_string(resume(&state, base_slots, no_nonce_opts().with_streaming_mode(mode))).await.len();
    let slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
    let mut s = resume(&state, slots, no_nonce_opts().with_streaming_mode(mode).with_max_output_bytes(Some(base_len + 10)).with_import_map(map));
    let mut saw_limit = false;
    while let Some(item) = s.next().await {
      if matches!(item, Err(SsrError::Limit(_))) {
        saw_limit = true;
        break;
      }
    }
    assert!(saw_limit, "ppr({mode:?}) must enforce max_output_bytes for importmap");
  }
}

#[cfg(all(feature = "json", not(target_arch = "wasm32")))]
#[tokio::test]
async fn import_map_preserves_charset_window_across_all_modes_and_edge_cases() {
  // Build a >1 KiB import map so inserting it before <meta charset> would push charset past the 1024-byte prescan window.
  let mut large_map = String::from(r#"{"imports":{"#);
  for i in 0..32 {
    if i > 0 {
      large_map.push(',');
    }
    large_map.push_str(&format!(r#""@pkg/mod-{i:02}":"/assets/chunks/mod-{i:02}.1234567890abcdef.mjs""#));
  }
  large_map.push_str("}}");
  assert!(large_map.len() > 1024);

  let nonce = "charsetNonce1234";
  let expected_tag = format!(r#"<script nonce="{nonce}" type="importmap">{large_map}</script>"#);
  let make_opts = |mode: StreamingMode| RenderOptions::new().with_nonce(nonce).with_streaming_mode(mode).with_import_map(large_map.clone());
  let assert_charset_before_map = |label: &str, html: &str, charset_tag: &str| {
    let p_charset = html.find(charset_tag).unwrap_or_else(|| panic!("{label}: missing {charset_tag} in {html}"));
    let p_map = html.find(&expected_tag).unwrap_or_else(|| panic!("{label}: missing importmap in {html}"));
    let p_mod = html.find(r#"src="/assets/mod.mjs""#).unwrap_or_else(|| panic!("{label}: missing module script in {html}"));
    let p_head_close = html.find("</head>").unwrap_or_else(|| panic!("{label}: missing </head> in {html}"));
    assert!(p_charset + charset_tag.len() <= 1024, "{label}: charset pushed past 1024-byte prescan window");
    assert_eq!(p_map, p_charset + charset_tag.len(), "{label}: importmap must immediately follow charset meta");
    assert!(p_map < p_mod && p_mod < p_head_close, "{label}: importmap must precede module scripts and </head>");
  };

  let make_structured = |with_suspense: bool| {
    let body_nodes: Vec<Html> = if with_suspense { vec![suspense("loading", async { h("p").text("done") })] } else { vec![h("p").text("sync")] };
    doc([charset("utf-8"), h("title").text("Charset"), h("script").attr("type", "module").attr("src", "/assets/mod.mjs")], body_nodes)
  };

  // 1. Sync blocking
  let sync_html = render_to_string_with_options(make_structured(false), &make_opts(StreamingMode::OutOfOrder)).await.expect("sync");
  assert_charset_before_map("sync", &sync_html, r#"<meta charset="utf-8">"#);

  // 2. OOO & InOrder streaming
  for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
    let html = drain_to_string(render_stream_with_options(make_structured(true), make_opts(mode))).await;
    assert_charset_before_map(&format!("stream({mode:?})"), &html, r#"<meta charset="utf-8">"#);
  }

  // 3. PPR resume (fresh, postcard round-trip, and signed round-trip) in both OOO and InOrder modes
  let ppr_tree = doc([charset("utf-8"), h("script").attr("type", "module").attr("src", "/assets/mod.mjs")], [postpone("slot", "fb")]);
  let state = prerender_with_options(ppr_tree, &no_nonce_opts()).await.expect("prerender");
  let roundtrip = PostponedState::from_bytes(&state.to_bytes().expect("to_bytes")).expect("from_bytes");
  let key = PprKey::from_bytes([7u8; 32]);
  let ring = PprKeyRing::new(key.clone());
  let signed = PostponedState::from_signed_bytes(&state.to_signed_bytes(&key).expect("to_signed"), &ring).expect("from_signed");
  for (label, st) in [("ppr-fresh", &state), ("ppr-bytes", &roundtrip), ("ppr-signed", &signed)] {
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
      let html = drain_to_string(resume(st, slots, make_opts(mode))).await;
      assert_charset_before_map(&format!("{label}({mode:?})"), &html, r#"<meta charset="utf-8">"#);
    }
  }
  // PPR resume with NoncePolicy::PerRequest and missing nonce rejects import_map.
  let no_nonce_ppr = RenderOptions::new().with_import_map(large_map.clone());
  let slots = PostponedSlots::new().insert("slot", async { h("span").text("resumed") });
  assert!(matches!(resume(&state, slots, no_nonce_ppr).next().await, Some(Err(_))));

  // 4. Raw HTML shells with self-closing, mixed-case, http-equiv="Content-Type", and leading comments
  for (label, meta_tag) in [
    ("self-closing", r#"<meta charset="utf-8" />"#),
    ("mixed-case", "<META CHARSET=utf-8>"),
    ("http-equiv", r#"<meta http-equiv="Content-Type" content="text/html; charset=utf-8">"#),
    ("comment-before-meta", r#"<!-- enc --><meta charset="utf-8">"#),
  ] {
    let raw_doc = raw(format!(r#"<!doctype html><html><head>{meta_tag}<script type="module" src="/assets/mod.mjs"></script></head><body>ok</body></html>"#));
    let html = render_to_string_with_options(raw_doc, &make_opts(StreamingMode::OutOfOrder)).await.expect(label);
    assert_charset_before_map(label, &html, meta_tag);
  }

  // 5. Raw empty <head></head> with hoisted <meta charset> and hoisted module script
  let hoisted_raw = fragment([raw("<!doctype html><html><head></head><body>"), head([charset("utf-8"), h("script").attr("type", "module").attr("src", "/assets/mod.mjs")]), raw("ok</body></html>")]);
  let hoisted_html = render_to_string_with_options(hoisted_raw, &make_opts(StreamingMode::OutOfOrder)).await.expect("hoisted_raw");
  assert_charset_before_map("hoisted_raw", &hoisted_html, r#"<meta charset="utf-8">"#);

  // 6. No-<head> fallbacks: before </head>, before first <script>, after <!doctype>, and empty InOrder flush
  let plain_tag = format!(r#"<script type="importmap">{large_map}</script>"#);
  let plain_opts = no_nonce_opts().with_import_map(large_map.clone());

  let close_head_only = render_to_string_with_options(raw("<!doctype html><html></head><body>ok</body></html>"), &plain_opts).await.expect("close_head_only");
  assert_eq!(close_head_only.find(&plain_tag), Some(close_head_only.find("</head>").unwrap() - plain_tag.len()));

  let script_no_head = render_to_string_with_options(raw(r#"<meta charset="utf-8"><script type="module" src="/assets/mod.mjs"></script>"#), &plain_opts).await.expect("script_no_head");
  assert!(script_no_head.starts_with(&format!(r#"<meta charset="utf-8">{plain_tag}<script type="module""#)), "unexpected script_no_head: {script_no_head}");

  let doctype_only = render_to_string_with_options(raw("<!doctype html><p>hi</p>"), &plain_opts).await.expect("doctype_only");
  assert!(doctype_only.starts_with(&format!("<!doctype html>{plain_tag}<p>hi</p>")), "unexpected doctype_only: {doctype_only}");

  let empty_in_order = drain_to_string(render_stream_with_options(Html::Empty, plain_opts.clone().with_streaming_mode(StreamingMode::InOrder))).await;
  assert_eq!(empty_in_order, plain_tag);

  // 7. Additional JSON object validation edge cases (complex valid objects + lone surrogates in keys)
  let complex_valid = r#"  {"imports":{"a":"/a.mjs"},"scopes":{"/x/":{"b":[1,-2,3.5,true,false,null,{"k":"\uD83D\uDE00"}]}}}  "#;
  let ok_complex = render_to_string_with_options(body_doc([h("p").text("ok")]), &no_nonce_opts().with_import_map(complex_valid)).await.expect("complex valid");
  assert!(ok_complex.contains(r#"<script type="importmap">{"imports":{"a":"/a.mjs"},"scopes":{"/x/":{"b":[1,-2,3.5,true,false,null,{"k":"\uD83D\uDE00"}]}}}</script>"#));

  for bad in [r#"{"\uD800":"v"}"#, r#"{"a":[1, "\uDC00"]}"#, r#"{"a":1} trailing"#] {
    assert!(render_to_string_with_options(body_doc([h("p").text("x")]), &no_nonce_opts().with_import_map(bad)).await.is_err(), "must reject {bad}");
  }
}

#[cfg(all(feature = "json", not(target_arch = "wasm32")))]
#[tokio::test]
async fn escaped_import_map_len_budget_inplace_splice_and_ppr_tracked_offsets() {
  use cordis_ssr::__internal::escaped_script_json_len;

  // 1. Direct length accuracy across clean, ASCII-escapable, U+2028/U+2029, non-LS/PS 0xE2, and >64B inputs.
  let long_clean = format!("{{\"imports\":{{\"a\":\"/{}.mjs\"}}}}", "x".repeat(80));
  let long_dirty = format!("{{\"imports\":{{\"a\":\"/{}</script>&>\u{2028}\u{2029}—…€→.mjs\"}}}}", "y".repeat(70));
  for sample in [
    "{}",
    r#"{"imports":{"a":"/a.mjs"}}"#,
    r#"{"imports":{"a":"/<>&.mjs"}}"#,
    "{\"imports\":{\"a\":\"/\u{2028}\u{2029}.mjs\"}}",
    "{\"imports\":{\"a\":\"/—…€→.mjs\"}}",
    "{\"imports\":{\"a\":\"/—\u{2028}<b>&\u{2029}→.mjs\"}}",
    long_clean.as_str(),
    long_dirty.as_str(),
  ] {
    assert_eq!(escaped_script_json_len(sample), escape_script_json(sample).len(), "escaped_script_json_len mismatch for {sample:?}");
  }

  // 2. Exact max_output_bytes boundary with escaped import map (&, <, >, U+2028, U+2029) across buffered, streaming, and PPR.
  let dirty_map = "{\"imports\":{\"x\":\"/a?p=1&q=<tag>\u{2028}\u{2029}\"}}";
  let make_page =
    || document("en", h("head").children([charset("utf-8"), title("EscMap"), style("body{color:red}")]), h("body").children([h("p").text("a".repeat(4200)), h("script").text("window.__ok=1")]));
  for opts in [no_nonce_opts().with_import_map(dirty_map), RenderOptions::new().with_nonce("escMapNonce_1").with_import_map(dirty_map)] {
    let full = render_to_string_with_options(make_page(), &opts).await.expect("render with dirty import map");
    assert!(full.contains(r#"\u0026q=\u003ctag\u003e\u2028\u2029"#));
    let exact = full.len();
    assert_eq!(render_to_string_with_options(make_page(), &opts.clone().with_max_output_bytes(Some(exact))).await.expect("exact budget").len(), exact);
    assert!(render_to_string_with_options(make_page(), &opts.clone().with_max_output_bytes(Some(exact - 1))).await.is_err(), "exact - 1 must fail");

    let streamed = drain_to_string(render_stream_with_options(make_page(), opts.clone().with_max_output_bytes(Some(exact)))).await;
    assert_eq!(streamed, full);
    let mut over = render_stream_with_options(make_page(), opts.clone().with_max_output_bytes(Some(exact - 1)));
    let mut saw_err = false;
    while let Some(item) = over.next().await {
      if item.is_err() {
        saw_err = true;
        break;
      }
    }
    assert!(saw_err, "stream exact - 1 must fail");
  }

  // 3. PPR prerender + resume with escaped import map and nonced head/body tags verifies exact tracked offsets and budget.
  let ppr_page = document("en", h("head").children([charset("utf-8"), style("body{margin:0}")]), h("body").children([postpone("slot", h("span").text("loading")), h("script").text("window.__ppr=1")]));
  let state = prerender(ppr_page).await.expect("prerender");
  let resume_opts = RenderOptions::new().with_nonce("pprMapNonce_9").with_import_map(dirty_map);
  let make_slots = || PostponedSlots::new().insert("slot", async { h("b").text("done") });
  let resumed = drain_to_string(resume(&state, make_slots(), resume_opts.clone())).await;
  assert_contains_all(
    &resumed,
    &[
      r#"<script nonce="pprMapNonce_9" type="importmap">{"imports":{"x":"/a?p=1\u0026q=\u003ctag\u003e\u2028\u2029"}}</script>"#, r#" nonce="pprMapNonce_9">body{margin:0}</style>"#,
      r#"<script nonce="pprMapNonce_9">window.__ppr=1</script>"#,
    ],
  );
  let prelude_exact = resumed.len();
  assert!(prepare_resume(&state, make_slots(), resume_opts.clone().with_max_output_bytes(Some(prelude_exact))).is_ok());
  assert!(prepare_resume(&state, make_slots(), resume_opts.with_max_output_bytes(Some(50))).is_err(), "ppr resume must reject budget below escaped import map length");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn client_directive_interaction_ssr_markup_preload_skip_and_vm_runtime() {
  assert_eq!(ClientDirective::Interaction(None).as_str(), "interaction");
  assert_eq!(ClientDirective::Interaction(Some(Cow::Borrowed("mouseover, keydown"))).as_str(), "interaction");

  // 1. SSR markup & skipped modulepreload for Interaction directive.
  let page = document(
    "en",
    h("head").child(title("Interaction")),
    h("body").children([
      island("DefaultInt", vec![1, 2], Some(ClientDirective::Interaction(None)), h("button").text("Go")).module_url("/static/default-int.js"),
      island("CustomInt", vec![3], Some(ClientDirective::Interaction(Some(Cow::Borrowed("mouseover, keydown")))), h("input")).module_url("/static/custom-int.js"),
      island("EmptyInt", vec![], Some(ClientDirective::Interaction(Some(Cow::Borrowed("")))), h("span").text("Empty")),
    ]),
  );
  let opts = no_nonce_opts().with_emit_link_headers(true);
  let html = render_to_string_with_options(page, &opts).await.expect("render interaction islands");
  assert_contains_all(
    &html,
    &[
      r#"<cordis-island data-cordis-island="DefaultInt" data-cordis-client="interaction" data-cordis-url="/static/default-int.js" data-cordis-props="AQI=">"#,
      r#"<cordis-island data-cordis-island="CustomInt" data-cordis-client="interaction" data-cordis-events="mouseover, keydown" data-cordis-url="/static/custom-int.js" data-cordis-props="Aw==">"#,
      r#"<cordis-island data-cordis-island="EmptyInt" data-cordis-client="interaction" data-cordis-props="">"#,
    ],
  );
  assert_not_contains_any(&html, &[r#"rel="modulepreload""#, r#"data-cordis-events="""#]);
  assert!(opts.response.headers().iter().all(|(k, _)| !k.eq_ignore_ascii_case("link")));

  // 2. VM runtime verification: interaction trigger, custom events, early promotion on deferred islands, FIFO replay, 16-event cap, detached target skip, and disconnect/error cleanup.
  run_node_vm_modules(
    r#"
(async () => {
  // A. Interaction directive waits for default event, hydrates on click, and detaches capture listeners.
  {
    const env = createIslandEnv({ readyState: 'complete' });
    const received = [];
    let hydrated = 0;
    env.sandbox.$cordisRegisterIsland('SyncClick', (el) => {
      hydrated++;
      el.addEventListener('click', (e) => received.push(e.detail));
    });
    const btn = new env.sandbox.HTMLElement(); btn.isConnected = true;
    const el = env.mount({ 'data-cordis-island': 'SyncClick', 'data-cordis-client': 'interaction', 'data-cordis-props': '' }, [btn]);
    assert.equal(hydrated, 0);
    btn.dispatchEvent(new CustomEvent('click', { bubbles: true, detail: 'first' }));
    assert.equal(hydrated, 1);
    assert.deepEqual(received, ['first']);
    assert.equal(el._i, null, 'capture listeners must be detached after hydration');
    btn.dispatchEvent(new CustomEvent('click', { bubbles: true, detail: 'second' }));
    assert.deepEqual(received, ['first', 'second']);
  }

  // B. Custom data-cordis-events ignores non-listed events and triggers on listed event.
  {
    const env = createIslandEnv({ readyState: 'complete' });
    let hydrated = 0;
    env.sandbox.$cordisRegisterIsland('HoverOnly', () => { hydrated++; });
    const el = env.mount({ 'data-cordis-island': 'HoverOnly', 'data-cordis-client': 'interaction', 'data-cordis-events': ' mouseover , keydown , ', 'data-cordis-props': '' });
    el.dispatchEvent(new CustomEvent('click', { bubbles: true }));
    assert.equal(hydrated, 0);
    el.dispatchEvent(new CustomEvent('mouseover', { bubbles: true }));
    assert.equal(hydrated, 1);
  }

  // C. Early interaction promotes deferred idle/visible islands, cancels timers/observers, and replays queued events in FIFO order after async import().
  {
    let resolveMod;
    const modPromise = new Promise((r) => { resolveMod = r; });
    const env = createIslandEnv({ readyState: 'complete', moduleLoader: () => modPromise });
    const order = [];
    const btn = new env.sandbox.HTMLElement(); btn.isConnected = true;
    const detached = new env.sandbox.HTMLElement(); detached.isConnected = true;
    const el = env.mount({ 'data-cordis-island': 'IdlePromoted', 'data-cordis-client': 'idle', 'data-cordis-url': '/static/promoted.js', 'data-cordis-props': '' }, [btn, detached]);
    assert.equal(env.activeTimers.size, 1);
    env.sandbox.document.addEventListener('cordis:hydrate', () => order.push('hydrate'));
    // Fire 18 events before module resolves: first 16 queued, last 2 dropped by cap; event #2 targets a node detached before replay.
    btn.dispatchEvent(new CustomEvent('click', { bubbles: true, detail: 'e0' }));
    assert.equal(env.activeTimers.size, 0, 'idle callback must be cancelled on early interaction');
    detached.dispatchEvent(new CustomEvent('click', { bubbles: true, detail: 'detached-drop' }));
    for (let i = 2; i < 18; i++) btn.dispatchEvent(new CustomEvent('keydown', { bubbles: true, detail: 'e' + i }));
    // Detach second child before module finishes loading.
    el.childNodes.splice(1, 1); detached.parentNode = null; detached.isConnected = false;
    resolveMod({
      default(islandEl) {
        islandEl.addEventListener('click', (e) => order.push('click:' + e.detail));
        islandEl.addEventListener('keydown', (e) => order.push('key:' + e.detail));
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(order[0], 'hydrate', 'cordis:hydrate must fire before replaying queued events');
    const expected = ['hydrate', 'click:e0'];
    for (let i = 2; i < 16; i++) expected.push('key:e' + i);
    assert.deepEqual(order, expected);
    assert.equal(el._i, null);
    assert.equal(el._q, null);
  }

  // D. Early interaction on visible island disconnects IntersectionObserver immediately.
  {
    const env = createIslandEnv({ readyState: 'complete' });
    let hydrated = 0;
    env.sandbox.$cordisRegisterIsland('VisPromoted', () => { hydrated++; });
    const el = env.mount({ 'data-cordis-island': 'VisPromoted', 'data-cordis-client': 'visible', 'data-cordis-props': '' });
    assert.equal(env.ioCalls.length, 1);
    assert.equal(env.ioCalls[0].disconnected, false);
    el.dispatchEvent(new CustomEvent('pointerdown', { bubbles: true }));
    assert.equal(env.ioCalls[0].disconnected, true);
    assert.equal(hydrated, 1);
  }

  // E. Cleanup on disconnect and on async import() error detaches capture listeners and clears queued events.
  {
    let rejectMod;
    const modPromise = new Promise((_, rej) => { rejectMod = rej; });
    const env = createIslandEnv({ readyState: 'complete', moduleLoader: () => modPromise });
    const el1 = env.mount({ 'data-cordis-island': 'Disc', 'data-cordis-client': 'interaction', 'data-cordis-props': '' });
    el1.dispatchEvent(new CustomEvent('click', { bubbles: true }));
    assert.ok(el1._q && el1._q.length === 1);
    env.unmount(el1);
    assert.equal(el1._i, null);
    assert.equal(el1._q, null);

    const el2 = env.mount({ 'data-cordis-island': 'FailMod', 'data-cordis-client': 'interaction', 'data-cordis-url': '/static/fail.js', 'data-cordis-props': '' });
    el2.dispatchEvent(new CustomEvent('click', { bubbles: true }));
    assert.ok(el2._q && el2._q.length === 1);
    rejectMod(new Error('network fail'));
    await new Promise((r) => setImmediate(r));
    assert.equal(el2._i, null);
    assert.equal(el2._q, null);
    assert.ok(env.docEvents.some((e) => e.type === 'cordis:hydrate-error' && e.detail.name === 'FailMod'));
  }
})().catch((e) => { console.error(e); process.exit(1); });
"#,
    &[("CORDIS_RUNTIME_JS", extract_script(&html))],
  );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn csp_style_src_nonce_alignment_across_ssr_output_and_headers() {
  let opts = RenderOptions::new().for_request();
  let nonce = opts.nonce.clone().expect("generated request nonce");
  let page = document(
    "en",
    h("head").children([title("CSP Style Align"), style("h1{color:navy}")]),
    h("body").children([
      head([style("p{color:green}")]),
      style("span{font-weight:bold}"),
      h("script").text("window.__aligned=1"),
      island("Widget", vec![], Some(ClientDirective::Interaction(None)), h("span").text("hi")),
    ]),
  );
  let html = render_to_string_with_options(page, &opts).await.expect("render csp aligned page");
  let csp = collect_csp(&opts).expect("CSP header");
  assert_eq!(csp, format!("script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-{nonce}' 'self'; object-src 'none'; base-uri 'none'"));
  assert_contains_all(
    &html,
    &[
      &format!(r#" nonce="{nonce}">h1{{color:navy}}</style>"#),
      &format!(r#" nonce="{nonce}">p{{color:green}}</style>"#),
      &format!(r#"<style nonce="{nonce}">span{{font-weight:bold}}</style>"#),
      &format!(r#"<script nonce="{nonce}">window.__aligned=1</script>"#),
    ],
  );
  assert!(!html.contains("<style>"), "un-nonced <style> tag found in {html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_runtime_meta_events_and_disconnect_during_async_handler() {
  let html = render_sync(doc([h("title").text("Island Async")], [make_island("AsyncOk", Some(ClientDirective::Load))]));
  run_node_vm(
    r#"
const rt = process.env.CORDIS_RUNTIME_JS;
function createSimpleEnv() {
  const docEvents = [], byTag = new Map();
  class EventTarget {
    constructor() { this._l = new Map(); }
    addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
    removeEventListener(t, fn) { const a = this._l.get(t); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } }
    dispatchEvent(ev) { for (const fn of [...(this._l.get(ev.type) || [])]) fn(ev); return true; }
  }
  class HTMLElement extends EventTarget {
    constructor(attrs = {}) { super(); this._attrs = { ...attrs }; this.isConnected = false; }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
    dispatchEvent(ev) { if (ev.type.startsWith('cordis:')) docEvents.push(ev); return super.dispatchEvent(ev); }
  }
  const doc = {
    readyState: 'complete',
    currentScript: { remove() {} },
    addEventListener() {},
  };
  const customElements = {
    get(n) { return byTag.get(n); },
    define(n, c) { byTag.set(n, c); },
  };
  const sandbox = {
    console, atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    Uint8Array, Set, Promise, Object, CustomEvent, HTMLElement,
    document: doc, customElements, setTimeout: (fn) => fn(), clearTimeout() {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(rt, sandbox);
  const Ctor = byTag.get('cordis-island');
  return {
    sandbox, docEvents,
    mount(attrs) { const el = new Ctor(attrs); el.isConnected = true; el.connectedCallback(); return el; },
    unmount(el) { el.isConnected = false; el.disconnectedCallback(); },
  };
}
(async () => {
  const env = createSimpleEnv();
  // 1. meta.events reflects data-cordis-events or null when absent
  const seenEvents = [];
  env.sandbox.$cordisRegisterIsland('MetaWithEvents', (_el, _props, meta) => { seenEvents.push(meta.events); });
  env.sandbox.$cordisRegisterIsland('MetaNoEvents', (_el, _props, meta) => { seenEvents.push(meta.events); });
  env.mount({ 'data-cordis-island': 'MetaWithEvents', 'data-cordis-events': 'click,keydown', 'data-cordis-props': '' });
  env.mount({ 'data-cordis-island': 'MetaNoEvents', 'data-cordis-props': '' });
  assert.deepEqual(seenEvents, ['click,keydown', null]);

  // 2. Async handler resolving after disconnect must not set _k or dispatch cordis:hydrate
  let resolveOk, rejectErr;
  env.sandbox.$cordisRegisterIsland('AsyncResolveDisc', () => new Promise((r) => { resolveOk = r; }));
  env.sandbox.$cordisRegisterIsland('AsyncRejectDisc', () => new Promise((_, j) => { rejectErr = j; }));
  const elOk = env.mount({ 'data-cordis-island': 'AsyncResolveDisc', 'data-cordis-props': '' });
  const elErr = env.mount({ 'data-cordis-island': 'AsyncRejectDisc', 'data-cordis-props': '' });
  env.unmount(elOk);
  env.unmount(elErr);
  resolveOk();
  rejectErr(new Error('late fail'));
  await new Promise((r) => setImmediate(r));
  assert.equal(elOk._k, 0, 'disconnected resolved island must not mark _k');
  assert.equal(elErr._k, 0, 'disconnected rejected island must not mark _k');
  assert.equal(env.docEvents.some((e) => e.detail && (e.detail.name === 'AsyncResolveDisc' || e.detail.name === 'AsyncRejectDisc')), false, 'disconnected async islands must not emit hydrate/error events');
})().catch((e) => { console.error(e); process.exit(1); });
"#,
    &[("CORDIS_RUNTIME_JS", extract_script(&html))],
  );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ppr_split_head_and_import_map_preserve_exact_nonce_offsets() {
  use cordis_ssr::{PostponedSlots, postpone, prerender, resume};
  // Full document with leading <meta charset>, head <script> & <style>, body <script>, <template> + raw <script>, and postponed slots
  let page = fragment([
    raw("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>PPR Split</title></head><body>"),
    head([h("script").text("window.__h1=1"), style("body{color:red}"), postpone("head-slot", h("meta").attr("name", "fb").attr("content", "1"))]),
    h("main").children([h("template").child(h("div").text("tpl-prefix")), h("script").text("window.__b1=1"), postpone("body-slot", h("p").text("loading"))]),
    raw("</body></html>"),
  ]);
  let state = prerender(page).await.expect("prerender");

  let nonce = "SplitHeadNonce12345678";
  #[cfg(feature = "json")]
  let opts = RenderOptions::new().with_nonce(nonce).with_import_map(r#"{"imports":{"app":"/app.js"}}"#);
  #[cfg(not(feature = "json"))]
  let opts = RenderOptions::new().with_nonce(nonce);

  let slots = PostponedSlots::new().insert("head-slot", async { h("meta").attr("name", "resolved").attr("content", "2") }).insert("body-slot", async { h("p").text("ready") });
  let html: String = resume(&state, slots, opts).map(|r| r.expect("resume chunk")).collect::<Vec<_>>().await.concat();

  assert_contains_all(
    &html,
    &[
      &format!(r#"<script nonce="{nonce}">window.__h1=1</script>"#),
      &format!(r#" nonce="{nonce}">body{{color:red}}</style>"#),
      &format!(r#"<script nonce="{nonce}">window.__b1=1</script>"#),
      "<p>ready</p>",
    ],
  );
  #[cfg(feature = "json")]
  assert!(html.contains(&format!(r#"<script nonce="{nonce}" type="importmap">"#)), "importmap missing nonce in: {html}");
  assert!(!html.contains("<script>window.__h1"), "head script missing nonce in: {html}");
  assert!(!html.contains("<style>body{color:red}"), "head style missing nonce in: {html}");
  assert!(!html.contains("<script>window.__b1"), "body script missing nonce in: {html}");
  assert!(!html.contains(&format!("nonce=\"{nonce}\" nonce=\"")), "duplicate nonce attribute in: {html}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn resource_hint_options_html_and_link_header_validation() {
  use cordis_ssr::{
    LinkHeaderOptions, PostponedState, ResourceHintOptions, format_link_header, format_link_header_with_options, preinit_module, preinit_module_with_options, preinit_script,
    preinit_script_with_options, preinit_style, preinit_style_with_options, preload, preload_module, preload_module_with_options, preload_with_options,
  };
  let is_valid_link = |hdr: &str| {
    let mut wire = wire_state_for_html("<p>ok</p>", vec![]);
    wire.link_headers = vec![hdr.to_owned()];
    PostponedState::from_bytes(&postcard::to_allocvec(&wire).unwrap()).is_ok()
  };

  // 1. HTML rendering across all 5 *_with_options helpers
  let img_opts = ResourceHintOptions::default()
    .with_crossorigin("anonymous")
    .with_fetchpriority("high")
    .with_imagesrcset("/hero-400.webp 400w, /hero-800.webp 800w")
    .with_imagesizes("(max-width: 600px) 400px, 800px")
    .with_media("(min-width: 400px)");
  let mod_opts = ResourceHintOptions::default().with_crossorigin("anonymous").with_integrity("sha384-abc").with_fetchpriority("high");
  let css_opts = ResourceHintOptions::default().with_crossorigin("anonymous").with_integrity("sha384-css").with_fetchpriority("low").with_media("screen");
  let script_opts = ResourceHintOptions::default().with_crossorigin("use-credentials").with_integrity("sha384-js").with_fetchpriority("auto");

  let page = doc(
    [
      preload_with_options("/hero.webp", "image", img_opts),
      preload_module_with_options("/entry.js", mod_opts.clone()),
      preinit_style_with_options("/theme.css", Some("theme"), css_opts),
      preinit_script_with_options("/boot.js", script_opts),
      preinit_module_with_options("/app.js", mod_opts),
    ],
    [h("p").text("hints")],
  );
  let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_emit_link_headers(true);
  let html = render_to_string_with_options(page, &opts).await.expect("render hints");
  assert_contains_all(
    &html,
    &[
      r#"rel="preload""#, r#"as="image""#, r#"fetchpriority="high""#, r#"imagesrcset="/hero-400.webp 400w, /hero-800.webp 800w""#, r#"imagesizes="(max-width: 600px) 400px, 800px""#,
      r#"media="(min-width: 400px)""#, r#"rel="modulepreload""#, r#"integrity="sha384-abc""#, r#"precedence="theme""#, r#"fetchpriority="low""#, r#"media="screen""#, r#"src="/boot.js""#,
      r#"crossorigin="use-credentials""#, r#"fetchpriority="auto""#, r#"type="module""#,
    ],
  );

  // 2. LinkHeaderSet synthesis + round-trip validation through PostponedState::from_bytes
  let links = opts.response.header_values("link");
  assert!(links.len() >= 3, "expected synthesized Link headers, got: {links:?}");
  for hdr in &links {
    assert!(is_valid_link(hdr), "synthesized Link header failed validation: {hdr}");
  }
  assert!(
    links.iter().any(|h| h.contains("</hero.webp>; rel=preload; as=image; crossorigin=anonymous; fetchpriority=high; imagesrcset=\"/hero-400.webp 400w, /hero-800.webp 800w\"; imagesizes=\"(max-width: 600px) 400px, 800px\"; media=\"(min-width: 400px)\"")),
    "expected full image preload Link header in: {links:?}"
  );
  assert!(links.iter().any(|h| h.contains("</entry.js>; rel=modulepreload; crossorigin=anonymous; fetchpriority=high")), "expected modulepreload Link header in: {links:?}");

  // 3. format_link_header_with_options & validation edge cases
  let formatted = format_link_header_with_options(
    "/hero.webp",
    "preload",
    Some("image"),
    Some("anonymous"),
    LinkHeaderOptions { fetchpriority: Some("high"), imagesrcset: Some("/hero-1x.webp 1x, /hero-2x.webp 2x"), imagesizes: Some("100vw"), media: Some("(min-width: 640px)") },
  )
  .expect("format valid link header");
  assert!(is_valid_link(&formatted));

  // Invalid fetchpriority rejected
  assert!(!is_valid_link("</a.js>; rel=preload; as=script; fetchpriority=urgent"));
  assert!(!is_valid_link("</a.js>; rel=preload; as=script; fetchpriority=HIGH"));
  // imagesrcset/imagesizes rejected when not rel=preload; as=image
  assert!(!is_valid_link("</a.js>; rel=preload; as=script; imagesrcset=\"/a.webp 1x\""));
  assert!(!is_valid_link("</a.js>; rel=modulepreload; imagesizes=\"100vw\""));
  // Injectable quoted params rejected
  assert!(!is_valid_link("</a.webp>; rel=preload; as=image; imagesrcset=\"/a.webp\"; evil=1"));
  assert!(!is_valid_link("</a.webp>; rel=preload; as=image; media=\"screen\r\nX-Injected: 1\""));
  assert!(!is_valid_link("</a.webp>; rel=preload; as=image; imagesizes=\"\""));
  assert!(!is_valid_link("</a.webp>; rel=preload; as=image; media=\"screen\\\"bad\""));

  // 4. Backward compatibility of existing helpers
  assert_eq!(format_link_header("/app.css", "preload", Some("style"), Some("anonymous")).as_deref(), Some("</app.css>; rel=preload; as=style; crossorigin=anonymous"));
  let legacy = render_sync(doc(
    [preload("/a.woff2", "font", Some("anonymous")), preload_module("/m.js"), preinit_style("/s.css", Some("base")), preinit_script("/sc.js", None), preinit_module("/sm.js", Some("anonymous"))],
    [Html::Empty],
  ));
  assert_contains_all(&legacy, &[r#"href="/a.woff2""#, r#"href="/m.js""#, r#"href="/s.css""#, r#"src="/sc.js""#, r#"src="/sm.js""#]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn link_header_imagesrcset_enforces_same_origin_and_safe_schemes_across_format_head_and_ppr() {
  use cordis_ssr::{LinkHeaderOptions, PostponedState, ResourceHintOptions, format_link_header_with_options, preload_with_options};

  let is_valid_link = |hdr: &str| {
    let mut wire = wire_state_for_html("<p>ok</p>", vec![]);
    wire.link_headers = vec![hdr.to_owned()];
    PostponedState::from_bytes(&postcard::to_allocvec(&wire).unwrap()).is_ok()
  };

  // Valid same-origin imagesrcset candidates (with and without width/density descriptors, root-relative)
  let valid_srcsets = ["/hero-400.webp 400w, /hero-800.webp 800w", "/hero-1x.webp 1x, /hero-2x.webp 2.5x", "/images/hero.webp, /hero-2x.webp 2x", "/hero.webp?v=1&q=80 1200w"];
  for srcset in valid_srcsets {
    let formatted =
      format_link_header_with_options("/hero.webp", "preload", Some("image"), None, LinkHeaderOptions { fetchpriority: None, imagesrcset: Some(srcset), imagesizes: Some("100vw"), media: None })
        .unwrap_or_else(|| panic!("expected valid imagesrcset to format: {srcset}"));
    assert!(formatted.contains(&format!("imagesrcset=\"{srcset}\"")), "missing imagesrcset in: {formatted}");
    assert!(is_valid_link(&formatted), "expected PPR validation to accept valid imagesrcset: {formatted}");
  }

  // Malicious / cross-origin / unsafe-scheme / malformed candidates must be rejected everywhere
  let rejected_srcsets = [
    "https://evil.example/track.png 1x", "http://evil.example/track.png 400w", "//evil.example/track.png 2x", "/\\evil.example/track.png 1x", "/ok.webp 400w, https://evil.example/leak.png 800w",
    "javascript:alert(1) 1x", "data:image/svg+xml,<svg/> 1x", "vbscript:msgbox(1) 1x", "file:///etc/passwd 1x", "https://evil.example/a,b.png 1x", "/ok.webp 0w", "/ok.webp -2x", "/ok.webp 400w 2x",
    "/ok.webp invalid-desc", ", /ok.webp 1x", "/ok.webp 1x,", "   ",
  ];
  for bad in rejected_srcsets {
    // 1. format_link_header_with_options fails closed (returns None) on invalid imagesrcset
    let formatted =
      format_link_header_with_options("/hero.webp", "preload", Some("image"), None, LinkHeaderOptions { fetchpriority: Some("high"), imagesrcset: Some(bad), imagesizes: None, media: None });
    assert!(formatted.is_none(), "format_link_header_with_options must reject invalid imagesrcset={bad:?}, got: {formatted:?}");

    // 2. PostponedState::from_bytes rejects forged Link headers carrying invalid imagesrcset
    let forged = format!("</hero.webp>; rel=preload; as=image; imagesrcset=\"{bad}\"");
    assert!(!is_valid_link(&forged), "PostponedState::from_bytes must reject forged imagesrcset={bad:?}");
  }

  // 3. End-to-end head synthesis omits Link header when imagesrcset contains cross-origin candidate
  let page = doc(
    [preload_with_options("/hero.webp", "image", ResourceHintOptions::default().with_imagesrcset("/ok.webp 400w, https://evil.example/p.png 800w").with_fetchpriority("high"))],
    [h("p").text("body")],
  );
  let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_emit_link_headers(true);
  let _ = render_to_string_with_options(page, &opts).await.expect("render");
  let links = opts.response.header_values("link");
  assert!(links.is_empty(), "cross-origin imagesrcset must not be synthesized into Link header: {links:?}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn streaming_progressive_chunk_size_coalesces_small_chunks_across_ooo_and_in_order() {
  use futures_util::{Stream, task::noop_waker_ref};
  use std::{
    pin::Pin,
    task::{Context, Poll},
  };

  // 1. Out-of-order mode: shell flushes immediately even if smaller than progressive_chunk_size;
  //    small resolved chunks coalesce until threshold or EOF.
  let (tx1, rx1) = tokio::sync::oneshot::channel::<String>();
  let (tx2, rx2) = tokio::sync::oneshot::channel::<String>();
  let (tx3, rx3) = tokio::sync::oneshot::channel::<String>();

  let tree_ooo = Html::Fragment(vec![
    h("p").text("shell"),
    suspense("fb1", async move { h("b").text(rx1.await.unwrap()) }),
    suspense("fb2", async move { h("b").text(rx2.await.unwrap()) }),
    suspense("fb3", async move { h("b").text(rx3.await.unwrap()) }),
  ]);

  let opts_ooo = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::OutOfOrder).with_progressive_chunk_size(Some(512));
  let mut stream_ooo = Box::pin(render_stream_with_options(tree_ooo, opts_ooo));
  let waker = noop_waker_ref();
  let mut cx = Context::from_waker(waker);

  // Shell emits immediately on first poll without waiting for 512 bytes.
  let shell = match Pin::new(&mut stream_ooo).poll_next(&mut cx) {
    Poll::Ready(Some(Ok(chunk))) => chunk,
    other => panic!("expected immediate OOO shell chunk, got {other:?}"),
  };
  assert!(shell.contains("<p>shell</p>"));

  // Resolving 1st tiny boundary (< 512 bytes) while others are still pending holds it in pending_chunk.
  tx1.send("one".into()).unwrap();
  assert!(matches!(Pin::new(&mut stream_ooo).poll_next(&mut cx), Poll::Pending), "small resolved OOO chunk below threshold should be held for coalescing");

  // Resolving 2nd boundary with a payload pushing total >= 512 bytes flushes both coalesced together.
  let big_payload = "X".repeat(600);
  tx2.send(big_payload.clone()).unwrap();
  let coalesced = match Pin::new(&mut stream_ooo).poll_next(&mut cx) {
    Poll::Ready(Some(Ok(chunk))) => chunk,
    other => panic!("expected coalesced OOO chunk once threshold reached, got {other:?}"),
  };
  assert!(coalesced.contains("<b>one</b>"), "coalesced chunk must include earlier held chunk: {coalesced}");
  assert!(coalesced.contains(&big_payload), "coalesced chunk must include second chunk");

  // Resolving final small boundary flushes on EOF even though < 512 bytes.
  tx3.send("three".into()).unwrap();
  let mut tail = String::new();
  while let Some(item) = stream_ooo.next().await {
    tail.push_str(&item.expect("tail ok"));
  }
  assert!(tail.contains("<b>three</b>"), "final small chunk must flush at EOF: {tail}");

  // 2. Out-of-order mode with Strict error: pending coalesced bytes flush before returning the error.
  let (tx_ok, rx_ok) = tokio::sync::oneshot::channel::<String>();
  let (tx_err, rx_err) = tokio::sync::oneshot::channel::<Result<String, SsrError>>();
  let tree_err = Html::Fragment(vec![
    h("p").text("s"),
    suspense("f1", async move { h("i").text(rx_ok.await.unwrap()) }),
    Html::Suspense(Box::new(h("span").text("f2")), None, Box::pin(async move { rx_err.await.unwrap().map(|t| h("i").text(t)) })),
  ]);
  let opts_err =
    RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::OutOfOrder).with_error_mode(ErrorMode::Strict).with_progressive_chunk_size(Some(2048));
  let mut stream_err = Box::pin(render_stream_with_options(tree_err, opts_err));
  let _shell = Pin::new(&mut stream_err).poll_next(&mut cx);
  tx_ok.send("before-err".into()).unwrap();
  assert!(matches!(Pin::new(&mut stream_err).poll_next(&mut cx), Poll::Pending));
  tx_err.send(Err(SsrError::Deferred("boom".into()))).unwrap();
  let flushed = match Pin::new(&mut stream_err).poll_next(&mut cx) {
    Poll::Ready(Some(Ok(chunk))) => chunk,
    other => panic!("expected pending coalesced chunk to flush before strict error, got {other:?}"),
  };
  assert!(flushed.contains("<i>before-err</i>"));
  assert!(matches!(Pin::new(&mut stream_err).poll_next(&mut cx), Poll::Ready(Some(Err(SsrError::Deferred(_))))));

  // 3. In-order mode: initial shell flushes immediately for TTFB; subsequent resolved chunks below
  //    progressive_chunk_size coalesce until threshold or EOF.
  let (tx_io1, rx_io1) = tokio::sync::oneshot::channel::<String>();
  let (tx_io2, rx_io2) = tokio::sync::oneshot::channel::<String>();
  let (tx_io3, rx_io3) = tokio::sync::oneshot::channel::<String>();
  let tree_io = Html::Fragment(vec![
    h("p").text("hi"),
    suspense("fb1", async move { h("em").text(rx_io1.await.unwrap()) }),
    suspense("fb2", async move { h("div").text(rx_io2.await.unwrap()) }),
    suspense("fb3", async move { h("span").text(rx_io3.await.unwrap()) }),
  ]);
  let opts_io = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(StreamingMode::InOrder).with_progressive_chunk_size(Some(128));
  let mut stream_io = Box::pin(render_stream_with_options(tree_io, opts_io));

  // Initial shell "<p>hi</p>" flushes immediately for fast TTFB.
  let io_shell = match Pin::new(&mut stream_io).poll_next(&mut cx) {
    Poll::Ready(Some(Ok(chunk))) => chunk,
    other => panic!("expected immediate in-order shell chunk, got {other:?}"),
  };
  assert_eq!(io_shell, "<p>hi</p>");

  // Resolving rx_io1 with small "small" (< 128 bytes) while blocked on rx_io2 holds it in self.out.
  tx_io1.send("small".into()).unwrap();
  assert!(matches!(Pin::new(&mut stream_io).poll_next(&mut cx), Poll::Pending), "in-order chunk below progressive_chunk_size should wait for more bytes");

  // Resolving rx_io2 with 150 bytes crosses threshold (>= 128) and flushes rx_io1 + rx_io2 together while blocked on rx_io3.
  let io_big = "Y".repeat(150);
  tx_io2.send(io_big.clone()).unwrap();
  let io_chunk = match Pin::new(&mut stream_io).poll_next(&mut cx) {
    Poll::Ready(Some(Ok(chunk))) => chunk,
    other => panic!("expected coalesced in-order chunk once >= 128 bytes, got {other:?}"),
  };
  assert!(io_chunk.starts_with("<em>small</em><div>"), "in-order coalesced chunk must include held chunk: {io_chunk}");
  assert!(io_chunk.contains(&io_big));

  // Final tiny chunk flushes at EOF.
  tx_io3.send("end".into()).unwrap();
  let mut io_tail = String::new();
  while let Some(item) = stream_io.next().await {
    io_tail.push_str(&item.expect("io tail ok"));
  }
  assert_eq!(io_tail, "<span>end</span>");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_runtime_unmount_cleanup_hooks_and_remount() {
  let html = render_sync(doc([h("title").text("Island Unmount")], [make_island("CleanupTest", Some(ClientDirective::Load))]));
  run_node_vm(
    r#"
const rt = process.env.CORDIS_RUNTIME_JS;
function createEnv() {
  const docEvents = [], byTag = new Map();
  class EventTarget {
    constructor() { this._l = new Map(); }
    addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
    removeEventListener(t, fn) { const a = this._l.get(t); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } }
    dispatchEvent(ev) { for (const fn of [...(this._l.get(ev.type) || [])]) fn(ev); return true; }
  }
  class HTMLElement extends EventTarget {
    constructor(attrs = {}) { super(); this._attrs = { ...attrs }; this.isConnected = false; }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
    dispatchEvent(ev) { if (ev.type.startsWith('cordis:')) docEvents.push(ev); return super.dispatchEvent(ev); }
  }
  const doc = { readyState: 'complete', currentScript: { remove() {} }, addEventListener() {} };
  const customElements = { get(n) { return byTag.get(n); }, define(n, c) { byTag.set(n, c); } };
  const sandbox = {
    console, atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    Uint8Array, Set, Promise, Object, CustomEvent, HTMLElement,
    document: doc, customElements, setTimeout: (fn) => fn(), clearTimeout() {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(rt, sandbox);
  const Ctor = byTag.get('cordis-island');
  return {
    sandbox, docEvents,
    mount(attrs) { const el = new Ctor(attrs); el.isConnected = true; el.connectedCallback(); return el; },
    remount(el) { el.isConnected = true; el.connectedCallback(); },
    unmount(el) { el.isConnected = false; el.disconnectedCallback(); },
  };
}
(async () => {
  const env = createEnv();
  const log = [];

  // 1. Sync return cleanup + multiple meta.onUnmount hooks + error isolation + cordis:unmount event
  env.sandbox.$cordisRegisterIsland('SyncClean', (_el, _props, meta) => {
    log.push('sync:mount');
    meta.onUnmount(() => { log.push('sync:hook1'); throw new Error('hook1 boom'); });
    meta.onUnmount(() => { log.push('sync:hook2'); });
    return () => { log.push('sync:ret'); };
  });
  const sEl = env.mount({ 'data-cordis-island': 'SyncClean', 'data-cordis-props': '' });
  // Duplicate connectedCallback while already connected remains idempotent
  sEl.connectedCallback();
  assert.deepEqual(log, ['sync:mount']);
  env.unmount(sEl);
  // Second disconnect must be a no-op (no double cleanup or double cordis:unmount)
  env.unmount(sEl);
  assert.deepEqual(log, ['sync:mount', 'sync:hook1', 'sync:hook2', 'sync:ret']);
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'SyncClean').length, 1);

  // 2. Re-connecting after disconnect rehydrates cleanly and runs fresh cleanup on next disconnect
  env.remount(sEl);
  assert.deepEqual(log, ['sync:mount', 'sync:hook1', 'sync:hook2', 'sync:ret', 'sync:mount']);
  // Duplicate connectedCallback while re-connected stays idempotent
  sEl.connectedCallback();
  assert.deepEqual(log, ['sync:mount', 'sync:hook1', 'sync:hook2', 'sync:ret', 'sync:mount']);
  env.unmount(sEl);
  assert.deepEqual(log, [
    'sync:mount', 'sync:hook1', 'sync:hook2', 'sync:ret',
    'sync:mount', 'sync:hook1', 'sync:hook2', 'sync:ret',
  ]);
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'SyncClean').length, 2);

  // 3. Async handler: normal unmount + disconnect-while-pending immediate cleanup
  let resA, resB;
  const asyncLog = [];
  env.sandbox.$cordisRegisterIsland('AsyncNorm', (_el, _props, meta) => {
    meta.onUnmount(() => asyncLog.push('norm:pre'));
    return new Promise((r) => { resA = r; });
  });
  env.sandbox.$cordisRegisterIsland('AsyncRace', (_el, _props, meta) => {
    meta.onUnmount(() => asyncLog.push('race:pre'));
    return new Promise((r) => { resB = r; });
  });
  const aEl = env.mount({ 'data-cordis-island': 'AsyncNorm', 'data-cordis-props': '' });
  const bEl = env.mount({ 'data-cordis-island': 'AsyncRace', 'data-cordis-props': '' });
  resA(() => asyncLog.push('norm:ret'));
  env.unmount(bEl);
  resB(() => asyncLog.push('race:ret'));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(asyncLog, ['race:pre', 'race:ret'], 'disconnected pending async island must clean up pre-hook and late-returned cleanup');
  assert.equal(env.docEvents.some((e) => e.detail && e.detail.name === 'AsyncRace'), false, 'disconnected pending async island must not emit hydrate or unmount events');
  env.unmount(aEl);
  assert.deepEqual(asyncLog, ['race:pre', 'race:ret', 'norm:pre', 'norm:ret']);
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'AsyncNorm').length, 1);

  // 4. Hydration error runs partially registered onUnmount hooks and does not emit cordis:unmount
  const errLog = [];
  env.sandbox.$cordisRegisterIsland('ErrClean', (_el, _props, meta) => {
    meta.onUnmount(() => errLog.push('err:cleaned'));
    throw new Error('hydrate fail');
  });
  const eEl = env.mount({ 'data-cordis-island': 'ErrClean', 'data-cordis-props': '' });
  assert.deepEqual(errLog, ['err:cleaned'], 'hydration error must run partially registered cleanup hooks');
  env.unmount(eEl);
  assert.equal(env.docEvents.some((e) => e.type === 'cordis:unmount' && e.detail.name === 'ErrClean'), false, 'errored island must not emit cordis:unmount');

  // 5. Never-hydrated interaction island does not emit cordis:unmount on disconnect
  const iEl = env.mount({ 'data-cordis-island': 'NeverHydrated', 'data-cordis-client': 'interaction', 'data-cordis-props': '' });
  env.unmount(iEl);
  assert.equal(env.docEvents.some((e) => e.type === 'cordis:unmount' && e.detail.name === 'NeverHydrated'), false);
})().catch((e) => { console.error(e); process.exit(1); });
"#,
    &[("CORDIS_RUNTIME_JS", extract_script(&html))],
  );
}

#[tokio::test]
async fn ns_scope_foreign_base_bounds_foreign_template_and_raw_across_foreign_object() {
  let nonce = "foForeignBaseNonce1";
  let opts = RenderOptions::new().with_nonce(nonce);

  // 1. Outer <svg><template> must not leak into <foreignObject> HTML or nested <svg>, and must restore after </foreignObject>.
  let tmpl_page = document(
    "en",
    h("head").child(title("ForeignTmplBase")),
    h("body").children([
      raw("<svg><template><foreignObject>"),
      head([h("meta").attr("name", "fo-tmpl-hoist").attr("content", "1")]),
      island("FoTmplIsland", vec![], Some(ClientDirective::Load), h("span").text("fo-ok")).module_url("/static/fo-tmpl.js"),
      suspense(h("span").text("fo-tmpl-loading"), async { h("b").text("fo-tmpl-ready") }),
      raw("<svg>"),
      head([h("meta").attr("name", "nested-svg-tmpl-hoist").attr("content", "1")]),
      island("NestedSvgTmplIsland", vec![], Some(ClientDirective::Load), h("g")).module_url("/static/nested-svg-tmpl.js"),
      suspense(h("text").text("nested-tmpl-loading"), async { h("text").text("nested-tmpl-ready") }),
      raw("</svg>"),
      raw("</foreignObject>"),
      head([h("meta").attr("name", "outer-tmpl-suppressed").attr("content", "1")]),
      island("OuterTmplIsland", vec![], Some(ClientDirective::Load), h("g")).module_url("/static/outer-tmpl.js"),
      raw("</template></svg>"),
    ]),
  );
  let tmpl_html = drain_to_string(render_stream_with_options(tmpl_page, opts.clone())).await;
  let tmpl_head_end = tmpl_html.find("</head>").expect("closing head");
  let tmpl_head = &tmpl_html[..tmpl_head_end];
  assert_contains_all(
    tmpl_head,
    &[
      r#"<meta name="fo-tmpl-hoist" content="1">"#, r#"<meta name="nested-svg-tmpl-hoist" content="1">"#, r#"<link rel="modulepreload" href="/static/fo-tmpl.js">"#,
      r#"<link rel="modulepreload" href="/static/nested-svg-tmpl.js">"#,
    ],
  );
  assert_not_contains_any(tmpl_head, &[r#"name="outer-tmpl-suppressed""#, r#"href="/static/outer-tmpl.js""#]);
  assert_contains_all(&tmpl_html, &[r#"data-cordis-s="#, "fo-tmpl-ready", "nested-tmpl-ready"]);

  // 2. Outer <svg><style> and <svg><script> must not suppress nonces, head hoisting, modulepreload, or Suspense inside <foreignObject> or nested <svg>, and must restore after </foreignObject>.
  for raw_tag in ["style", "script"] {
    let raw_page = document(
      "en",
      h("head").child(title("ForeignRawBase")),
      h("body").children([
        raw(format!("<svg><{raw_tag}><foreignObject>")),
        head([h("meta").attr("name", "fo-raw-hoist").attr("content", "1")]),
        h("script").text("window.__fo_html=1"),
        island("FoRawIsland", vec![], Some(ClientDirective::Load), h("span").text("raw-ok")).module_url("/static/fo-raw.js"),
        suspense(h("span").text("fo-raw-loading"), async { h("b").text("fo-raw-ready") }),
        raw("<svg>"),
        head([h("meta").attr("name", "nested-svg-raw-hoist").attr("content", "1")]),
        h("script").text("window.__nested_svg_raw=1"),
        h("style").text(".nested-raw{color:blue}"),
        island("NestedSvgRawIsland", vec![], Some(ClientDirective::Load), h("g")).module_url("/static/nested-svg-raw.js"),
        suspense(h("text").text("nested-raw-loading"), async { h("text").text("nested-raw-ready") }),
        raw("</svg>"),
        raw("</foreignObject>"),
        head([h("meta").attr("name", "outer-raw-suppressed").attr("content", "1")]),
        h("script").text("window.__outer_raw_suppressed=1"),
        suspense(h("text").text("outer-raw-fallback"), async { h("text").text("outer-raw-ready") }),
        raw(format!("</{raw_tag}></svg>")),
      ]),
    );
    let raw_html = drain_to_string(render_stream_with_options(raw_page, opts.clone())).await;
    let head_end = raw_html.find("</head>").expect("closing head");
    let head_slice = &raw_html[..head_end];
    assert_contains_all(
      head_slice,
      &[
        r#"<meta name="fo-raw-hoist" content="1">"#, r#"<meta name="nested-svg-raw-hoist" content="1">"#, r#"<link rel="modulepreload" href="/static/fo-raw.js">"#,
        r#"<link rel="modulepreload" href="/static/nested-svg-raw.js">"#,
      ],
    );
    assert!(!head_slice.contains(r#"name="outer-raw-suppressed""#), "{raw_tag}: outer foreign raw must restore head hoist suppression after </foreignObject>");
    assert_contains_all(
      &raw_html,
      &[
        &format!(r#"<script nonce="{nonce}">window.__fo_html=1</script>"#),
        &format!(r#"<script nonce="{nonce}">window.__nested_svg_raw=1</script>"#),
        &format!(r#"<style nonce="{nonce}">.nested-raw{{color:blue}}</style>"#),
        r#"<script>window.__outer_raw_suppressed=1</script>"#,
        "fo-raw-ready",
        "nested-raw-ready",
      ],
    );
    assert!(!raw_html.contains(&format!(r#"<script nonce="{nonce}">window.__outer_raw_suppressed=1</script>"#)), "{raw_tag}: outer foreign raw must restore nonce suppression after </foreignObject>");
    assert!(raw_html.matches("data-cordis-s=").count() >= 2, "{raw_tag}: suspense slots inside <foreignObject> and nested <svg> must emit markers");
    assert!(!raw_html.contains("outer-raw-ready"), "{raw_tag}: suspense after </foreignObject> inside outer foreign raw must stay suppressed (fallback only)");
    assert!(raw_html.contains("outer-raw-fallback"), "{raw_tag}: outer foreign raw suspense should render fallback inline");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_runtime_reconnect_async_dynamic_import_and_observer_lifecycle() {
  let html = render_sync(doc([h("title").text("Island Reconnect")], [make_island("SyncRecon", Some(ClientDirective::Load))]));
  run_node_vm_modules(
    r#"
(async () => {
  // 1. Sync mount -> disconnect -> reconnect fires cordis:hydrate and runs cleanup once per cycle
  {
    const env = createIslandEnv({ readyState: 'complete' });
    const log = [];
    env.sandbox.$cordisRegisterIsland('SyncRecon', (_el, _props, meta) => {
      log.push('mount');
      meta.onUnmount(() => log.push('hook'));
      return () => log.push('ret');
    });
    const el = env.mount({ 'data-cordis-island': 'SyncRecon', 'data-cordis-props': '' });
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'SyncRecon').length, 1);
    env.unmount(el);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'SyncRecon').length, 1);
    el.isConnected = true;
    el.connectedCallback();
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'SyncRecon').length, 2);
    env.unmount(el);
    assert.deepEqual(log, ['mount', 'hook', 'ret', 'mount', 'hook', 'ret']);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'SyncRecon').length, 2);
  }

  // 2. Async mount interrupted by disconnect -> immediate reconnect guards stale promise and hydrates new mount
  {
    const env = createIslandEnv({ readyState: 'complete' });
    const resolvers = [];
    const log = [];
    let gen = 0;
    env.sandbox.$cordisRegisterIsland('AsyncRecon', (_el, _props, meta) => {
      const id = ++gen;
      log.push('start:' + id);
      meta.onUnmount(() => log.push('pre:' + id));
      return new Promise((r) => resolvers.push(r));
    });
    const el = env.mount({ 'data-cordis-island': 'AsyncRecon', 'data-cordis-props': '' });
    env.unmount(el);
    el.isConnected = true;
    el.connectedCallback();
    assert.equal(resolvers.length, 2);
    // Stale generation 1 resolves after reconnect: must run its cleanup immediately and not hydrate
    resolvers[0](() => log.push('ret:1'));
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(log, ['start:1', 'pre:1', 'start:2', 'ret:1']);
    assert.equal(el._k, 0, 'stale async mount must not mark reconnected island hydrated');
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'AsyncRecon').length, 0);
    // Active generation 2 resolves: must hydrate cleanly
    resolvers[1](() => log.push('ret:2'));
    await new Promise((r) => setImmediate(r));
    assert.equal(el._k, 1);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'AsyncRecon').length, 1);
    env.unmount(el);
    assert.deepEqual(log, ['start:1', 'pre:1', 'start:2', 'ret:1', 'pre:2', 'ret:2']);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:unmount' && e.detail.name === 'AsyncRecon').length, 1);
  }

  // 3. Dynamic module load stale generation guard: disconnect during pending import(u) -> reconnect ignores stale reject/resolve
  {
    const deferred = new Map();
    const env = createIslandEnv({
      readyState: 'complete',
      moduleLoader: (u) => new Promise((res, rej) => deferred.set(u, { res, rej })),
    });
    let hydrated = 0;
    const el = env.mount({
      'data-cordis-island': 'DynRecon',
      'data-cordis-url': '/static/dyn-stale-fail.js',
      'data-cordis-props': '',
    });
    assert.ok(deferred.has('/static/dyn-stale-fail.js'));
    env.unmount(el);
    el._attrs['data-cordis-url'] = '/static/dyn-fresh-ok.js';
    el.isConnected = true;
    el.connectedCallback();
    assert.ok(deferred.has('/static/dyn-fresh-ok.js'));

    // Stale import from before disconnect rejects: must NOT error or clear active _l
    deferred.get('/static/dyn-stale-fail.js').rej(new Error('stale network failure'));
    await new Promise((r) => setImmediate(r));
    assert.equal(el._l, '/static/dyn-fresh-ok.js', 'stale import rejection must not clobber active module load');
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate-error').length, 0);

    // Fresh import resolves: reconnected island hydrates cleanly
    deferred.get('/static/dyn-fresh-ok.js').res({ default: () => { hydrated++; } });
    await new Promise((r) => setImmediate(r));
    assert.equal(hydrated, 1);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'DynRecon').length, 1);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate-error').length, 0);
  }

  // 4. Observer re-registration on reconnect (client="visible" / IntersectionObserver)
  {
    const env = createIslandEnv({ readyState: 'complete' });
    let mounts = 0;
    let cleanups = 0;
    env.sandbox.$cordisRegisterIsland('VisRecon', () => {
      mounts++;
      return () => { cleanups++; };
    });
    const el = env.mount({
      'data-cordis-island': 'VisRecon',
      'data-cordis-client': 'visible',
      'data-cordis-props': '',
    });
    assert.equal(env.ioCalls.length, 1);
    assert.equal(env.ioCalls[0].disconnected, false);
    assert.equal(mounts, 0);
    env.ioCalls[0].trigger(true);
    assert.equal(mounts, 1);
    assert.equal(env.ioCalls[0].disconnected, true);

    env.unmount(el);
    assert.equal(cleanups, 1);

    el.isConnected = true;
    el.connectedCallback();
    assert.equal(env.ioCalls.length, 2, 'reconnecting visible island must register a fresh IntersectionObserver');
    assert.equal(env.ioCalls[1].disconnected, false);
    assert.equal(mounts, 1, 'reconnected visible island must wait for intersection before hydrating');
    env.ioCalls[1].trigger(true);
    assert.equal(mounts, 2);
    assert.equal(env.ioCalls[1].disconnected, true);
    assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate' && e.detail.name === 'VisRecon').length, 2);
  }
})().catch((e) => { console.error(e); process.exit(1); });
"#,
    &[("CORDIS_RUNTIME_JS", extract_script(&html))],
  );
}

#[tokio::test]
async fn suspense_list_forwards_backwards_together_and_unrelated_sections() {
  use cordis_ssr::{RevealOrder, SuspenseListTail, suspense_list};
  use futures_util::StreamExt;

  // 1. Forwards: unrelated section streams immediately; list items held until earlier items resolve, then revealed in document order.
  let (tx_u, rx_u) = tokio::sync::oneshot::channel::<()>();
  let (tx0, rx0) = tokio::sync::oneshot::channel::<()>();
  let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
  let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
  let tree = doc(
    [h("title").text("List")],
    [
      suspense("fb-u", async move {
        let _ = rx_u.await;
        h("p").text("UNRELATED")
      }),
      suspense_list(
        RevealOrder::Forwards,
        None,
        [
          suspense("fb-0", async move {
            let _ = rx0.await;
            h("p").text("ITEM-0")
          }),
          suspense("fb-1", async move {
            let _ = rx1.await;
            h("p").text("ITEM-1")
          }),
          suspense("fb-2", async move {
            let _ = rx2.await;
            h("p").text("ITEM-2")
          }),
        ],
      ),
    ],
  );
  let mut stream = render_stream_with_options(tree, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let shell = stream.next().await.expect("shell").expect("shell ok");
  assert!(shell.contains("fb-u") && shell.contains("fb-0") && shell.contains("fb-1") && shell.contains("fb-2"));

  // Unrelated section resolves while all list items are still pending -> streams immediately.
  let _ = tx_u.send(());
  let c_u = stream.next().await.expect("unrelated chunk").expect("ok");
  assert!(c_u.contains("UNRELATED") && !c_u.contains("ITEM-"));

  // Resolve item 2 and item 1 out of order -> neither is emitted yet; resolve item 0 -> all 3 emit in order 0, 1, 2.
  let _ = tx2.send(());
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(futures_util::FutureExt::now_or_never(stream.next()).is_none(), "forwards list must hold items 1 and 2 until item 0 resolves");

  let _ = tx0.send(());
  let mut rest = String::new();
  while let Some(c) = stream.next().await {
    rest.push_str(&c.expect("chunk ok"));
  }
  let p0 = rest.find("ITEM-0").expect("ITEM-0");
  let p1 = rest.find("ITEM-1").expect("ITEM-1");
  let p2 = rest.find("ITEM-2").expect("ITEM-2");
  assert!(p0 < p1 && p1 < p2, "Forwards must reveal 0 < 1 < 2, got: {rest}");

  // 2. Backwards: items 0 and 1 held until item 2 resolves, then revealed in reverse order 2, 1, 0.
  let (tx0, rx0) = tokio::sync::oneshot::channel::<()>();
  let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
  let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
  let bw_tree = suspense_list(
    RevealOrder::Backwards,
    Some(SuspenseListTail::Collapsed),
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("BW-0")
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("BW-1")
      }),
      suspense("fb-2", async move {
        let _ = rx2.await;
        h("p").text("BW-2")
      }),
    ],
  );
  let mut bw_stream = render_stream_with_options(bw_tree, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let bw_shell = bw_stream.next().await.expect("bw shell").expect("ok");
  assert!(!bw_shell.contains("fb-0") && !bw_shell.contains("fb-1") && bw_shell.contains("fb-2"), "Backwards+Collapsed must show only last fallback: {bw_shell}");

  let _ = tx0.send(());
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(futures_util::FutureExt::now_or_never(bw_stream.next()).is_none(), "Backwards must hold 0 and 1 until 2 resolves");

  let _ = tx2.send(());
  let mut bw_rest = String::new();
  while let Some(c) = bw_stream.next().await {
    bw_rest.push_str(&c.expect("ok"));
  }
  let b2 = bw_rest.find("BW-2").expect("BW-2");
  let b1 = bw_rest.find("BW-1").expect("BW-1");
  let b0 = bw_rest.find("BW-0").expect("BW-0");
  assert!(b2 < b1 && b1 < b0, "Backwards must reveal 2 < 1 < 0, got: {bw_rest}");

  // 3. Together + Hidden tail: no fallbacks shown; all items held until all resolve.
  let (tx0, rx0) = tokio::sync::oneshot::channel::<()>();
  let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
  let tg_tree = suspense_list(
    RevealOrder::Together,
    Some(SuspenseListTail::Hidden),
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("TG-0")
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("TG-1")
      }),
    ],
  );
  let mut tg_stream = render_stream_with_options(tg_tree, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let tg_shell = tg_stream.next().await.expect("tg shell").expect("ok");
  assert!(!tg_shell.contains("fb-0") && !tg_shell.contains("fb-1"), "Hidden tail must suppress all fallbacks: {tg_shell}");

  let _ = tx0.send(());
  tokio::task::yield_now().await;
  assert!(futures_util::FutureExt::now_or_never(tg_stream.next()).is_none(), "Together must hold item 0 until item 1 resolves");

  let _ = tx1.send(());
  let tg_chunk = tg_stream.next().await.expect("together chunk").expect("ok");
  assert!(tg_chunk.contains("TG-0") && tg_chunk.contains("TG-1"), "Together must reveal both items together: {tg_chunk}");
  assert!(tg_stream.next().await.is_none());

  // 4. Forwards + Collapsed tail + render_to_string compatibility.
  let collapsed_tree = suspense_list(RevealOrder::Forwards, Some(SuspenseListTail::Collapsed), [suspense("fb-first", async { h("p").text("A") }), suspense("fb-second", async { h("p").text("B") })]);
  let mut col_stream = render_stream_with_options(collapsed_tree, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let col_shell = col_stream.next().await.expect("shell").expect("ok");
  assert!(col_shell.contains("fb-first") && !col_shell.contains("fb-second"), "Forwards+Collapsed must show only first fallback: {col_shell}");

  let sync_out =
    render_to_string(suspense_list(RevealOrder::Together, Some(SuspenseListTail::Hidden), [suspense("fb", async { h("span").text("X") }), suspense("fb", async { h("span").text("Y") })])).await;
  assert_eq!(sync_out, "<span>X</span><span>Y</span>");
}

#[tokio::test]
async fn deeply_nested_suspense_list_streams_without_stack_overflow() {
  use cordis_ssr::{RevealOrder, SuspenseListTail, suspense_list};

  // 1. 2,000-level deep SuspenseList tree (far beyond REC_WALK_DEPTH = 64) with Hidden tail.
  let mut deep = suspense("fb-deep-leaf", async { h("p").text("DEEP-OK") });
  for _ in 0..2_000 {
    deep = suspense_list(RevealOrder::Forwards, Some(SuspenseListTail::Hidden), [deep]);
  }
  let mut stream = render_stream_with_options(deep, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let shell = stream.next().await.expect("deep shell").expect("ok");
  assert!(!shell.contains("fb-deep-leaf"), "Hidden tail must suppress leaf fallback on heap stack: {shell}");
  let mut rest = String::new();
  while let Some(chunk) = stream.next().await {
    rest.push_str(&chunk.expect("ok"));
  }
  assert!(rest.contains("DEEP-OK"), "deeply nested SuspenseList must resolve leaf content: {rest}");

  // 2. Deeply nested SuspenseList with Collapsed tail past REC_WALK_DEPTH verifies per-item fallback visibility and restoration.
  let inner_collapsed =
    suspense_list(RevealOrder::Forwards, Some(SuspenseListTail::Collapsed), [suspense("fb-vis", async { h("span").text("COL-0") }), suspense("fb-hid", async { h("span").text("COL-1") })]);
  let mut wrapped = h("div").children([inner_collapsed, suspense("fb-after", async { h("span").text("AFTER") })]);
  for _ in 0..128 {
    wrapped = suspense_list(RevealOrder::Forwards, None, [wrapped]);
  }
  let mut col_stream = render_stream_with_options(wrapped, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let col_shell = col_stream.next().await.expect("collapsed shell").expect("ok");
  assert!(col_shell.contains("fb-vis"), "first Collapsed item must remain visible past REC_WALK_DEPTH: {col_shell}");
  assert!(!col_shell.contains("fb-hid"), "second Collapsed item must be hidden past REC_WALK_DEPTH: {col_shell}");
  assert!(col_shell.contains("fb-after"), "sibling after Collapsed list must restore fallback visibility: {col_shell}");
  let mut col_rest = String::new();
  while let Some(chunk) = col_stream.next().await {
    col_rest.push_str(&chunk.expect("ok"));
  }
  assert!(col_rest.contains("COL-0") && col_rest.contains("COL-1") && col_rest.contains("AFTER"), "all deep items must resolve: {col_rest}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn error_boundary_isolates_subtree_failures_across_all_modes() {
  use cordis_ssr::{AbortController, error_boundary, try_blocking, try_suspense};

  // 1. Healthy subtree renders transparently without emitting fallback.
  let healthy =
    || h("main").children([h("p").text("before"), error_boundary(h("div").attr("class", "err").text("BOUNDARY_FB"), suspense("wait", async { h("span").text("OK_CONTENT") })), h("p").text("after")]);
  let s_buf = render_to_string(healthy()).await;
  assert!(s_buf.contains("<p>before</p><span>OK_CONTENT</span><p>after</p>") && !s_buf.contains("BOUNDARY_FB"), "buf: {s_buf}");
  let s_io = collect_stream_str(healthy(), Some(in_order_opts(ErrorMode::Strict))).await;
  assert!(s_io.contains("<p>before</p><span>OK_CONTENT</span><p>after</p>") && !s_io.contains("BOUNDARY_FB"), "in_order: {s_io}");
  let s_ooo = collect_stream_str(healthy(), Some(no_nonce_opts().with_error_mode(ErrorMode::Strict))).await;
  assert!(s_ooo.contains("OK_CONTENT") && !s_ooo.contains("BOUNDARY_FB"), "ooo: {s_ooo}");

  // 2. Multiple failing leaves inside ONE ErrorBoundary render ONE scoped fallback (not repeated per leaf)
  //    even under ErrorMode::Strict, while preserving surrounding siblings.
  let multi_fail = || {
    h("main").children([
      h("header").text("TOP"),
      error_boundary(
        h("section").attr("class", "eb-fb").text("SCOPED_FALLBACK"),
        h("div")
          .children([try_suspense("leaf-1", async { Err::<Html, _>(SsrError::Deferred("boom-1".into())) }), try_suspense("leaf-2", async { Err::<Html, _>(SsrError::Deferred("boom-2".into())) })]),
      ),
      h("footer").text("BOTTOM"),
    ])
  };
  for mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let buf_out = render_to_string_with_options(multi_fail(), &no_nonce_opts().with_error_mode(mode)).await.expect("buffered boundary catches");
    assert!(buf_out.contains("<header>TOP</header>") && buf_out.contains("<footer>BOTTOM</footer>"), "buf {mode:?}: {buf_out}");
    assert_eq!(buf_out.matches("SCOPED_FALLBACK").count(), 1, "buf {mode:?} must emit fallback once: {buf_out}");
    assert!(!buf_out.contains("boom-1") && !buf_out.contains("boom-2"));

    let io_out = collect_stream_str(multi_fail(), Some(in_order_opts(mode))).await;
    assert!(io_out.contains("<header>TOP</header>") && io_out.contains("<footer>BOTTOM</footer>"), "in_order {mode:?}: {io_out}");
    assert_eq!(io_out.matches("SCOPED_FALLBACK").count(), 1, "in_order {mode:?} must emit fallback once: {io_out}");

    let ooo_out = collect_stream_str(multi_fail(), Some(no_nonce_opts().with_error_mode(mode))).await;
    assert!(ooo_out.contains("<header>TOP</header>") && ooo_out.contains("<footer>BOTTOM</footer>"), "ooo {mode:?}: {ooo_out}");
    assert_eq!(ooo_out.matches("SCOPED_FALLBACK").count(), 1, "ooo {mode:?} must emit fallback once: {ooo_out}");
  }

  // 3. Nested ErrorBoundary: inner failure triggers only inner fallback; outer content survives.
  let nested = || {
    error_boundary(
      h("div").text("OUTER_FB"),
      h("article").children([h("h1").text("OUTER_OK"), error_boundary(h("p").text("INNER_FB"), try_suspense("inner", async { Err::<Html, _>(SsrError::Deferred("inner-boom".into())) }))]),
    )
  };
  for out in [
    render_to_string_with_options(nested(), &no_nonce_opts().with_error_mode(ErrorMode::Strict)).await.unwrap(),
    collect_stream_str(nested(), Some(in_order_opts(ErrorMode::Strict))).await,
    collect_stream_str(nested(), Some(no_nonce_opts().with_error_mode(ErrorMode::Strict))).await,
  ] {
    assert!(out.contains("OUTER_OK"), "nested: {out}");
    assert_eq!(out.matches("INNER_FB").count(), 1, "nested: {out}");
    assert!(!out.contains("OUTER_FB"), "outer boundary must not trip on inner-caught error: {out}");
  }

  // 4. Blocking failure inside ErrorBoundary is caught during blocking pre-pass.
  let blocking_fail =
    || h("main").children([error_boundary(h("p").text("BLOCKING_CAUGHT"), try_blocking(async { Err::<Html, _>(SsrError::Deferred("blocking-boom".into())) })), h("p").text("SIBLING_OK")]);
  for out in [
    render_to_string_with_options(blocking_fail(), &no_nonce_opts().with_error_mode(ErrorMode::Strict)).await.unwrap(),
    collect_stream_str(blocking_fail(), Some(in_order_opts(ErrorMode::Strict))).await,
    collect_stream_str(blocking_fail(), Some(no_nonce_opts().with_error_mode(ErrorMode::Strict))).await,
  ] {
    assert_eq!(out.matches("BLOCKING_CAUGHT").count(), 1, "blocking: {out}");
    assert!(out.contains("SIBLING_OK"), "blocking: {out}");
  }

  // 5. AbortSignal (SsrError::Aborted) and SsrError::Limit still propagate out of ErrorBoundary.
  let ac = AbortController::new();
  ac.abort();
  let aborted_res =
    render_to_string_with_options(error_boundary(h("p").text("FB"), try_suspense("ab", async { Ok::<Html, SsrError>(h("p").text("ok")) })), &no_nonce_opts().with_abort_signal(ac.signal())).await;
  assert!(matches!(aborted_res, Err(SsrError::Aborted)));

  let limit_res = render_to_string_with_options(error_boundary(h("p").text("FB"), h("p").text("x".repeat(256))), &no_nonce_opts().with_max_output_bytes(Some(32))).await;
  assert!(matches!(limit_res, Err(SsrError::Limit(_))));

  // 6. Iterative Drop handles deeply nested ErrorBoundary without stack overflow.
  let mut deep = Html::from("leaf");
  for _ in 0..20_000 {
    deep = error_boundary(Html::Empty, deep);
  }
  drop(deep);
}
