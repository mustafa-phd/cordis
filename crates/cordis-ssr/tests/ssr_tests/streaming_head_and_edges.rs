use futures_util::StreamExt;

use super::{Gate, render_sync};
use cordis_ssr::*;

#[tokio::test]
async fn deferred_chunk_escapes_template_breakout_and_preserves_head() {
  let frag =
    FragmentResponse { slot_id: 0, head: vec![HeadElement::Style("h1{color:red}</style>".to_owned())], body: FragmentBody::Markup("<p>safe</p></TEMPLATE><script>alert(1)</script>".to_owned()) };
  let page = document("en", h("head"), h("body").child(suspense("loading", async move { frag.into_html().expect("frag ok") })));

  let mut chunks = Vec::new();
  let mut stream = render_stream(page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  assert_eq!(chunks.len(), 2);
  let deferred = &chunks[1];
  assert!(deferred.contains(r#"<template id="cordis-head-0"><style>h1{color:red}<\/style></style></template>"#));
  assert!(deferred.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>safe</p></template>"));
  assert!(!deferred.contains("alert(1)"));

  let raw_page = h("div").child(suspense("wait", async { raw("x</template><script>xss()</script>") }));
  let mut raw_chunks = Vec::new();
  let mut raw_stream = render_stream(raw_page);
  while let Some(item) = raw_stream.next().await {
    raw_chunks.push(item.expect("raw chunk"));
  }
  assert!(raw_chunks[1].contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">x&lt;/template><script>xss()</script></template>"));
}

#[tokio::test]
async fn template_markers_preserve_html5_table_list_paragraph_grid_and_indexed_slots() {
  let page = h("main")
    .child(h("table").child(h("tbody").child(suspense(h("tr").child(h("td").text("loading row")), async { h("tr").child(h("td").text("ready row")) }))))
    .child(h("ul").child(suspense(h("li").text("loading item"), async { h("li").text("ready item") })))
    .child(h("p").child(suspense(h("span").text("..."), async { h("strong").text("inline") })))
    .child(h("div").attr("class", "grid").child(suspense(h("article").text("card skeleton"), async { h("article").text("card ready") })));

  let mut chunks = Vec::new();
  let mut stream = render_stream(page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  let shell = &chunks[0];
  assert!(shell.contains("<tbody><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><tr><td>loading row</td></tr><!--/cordis-s-0--></tbody>"));
  assert!(shell.contains("<ul><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><li>loading item</li><!--/cordis-s-1--></ul>"));
  assert!(shell.contains("<p><template id=\"cordis-s-2\" data-cordis-s=\"2\"></template><span>...</span><!--/cordis-s-2--></p>"));
  assert!(shell.contains("<div class=\"grid\"><template id=\"cordis-s-3\" data-cordis-s=\"3\"></template><article>card skeleton</article><!--/cordis-s-3--></div>"));
  assert!(!shell.contains("<div id=\"cordis-s-"));

  // High-concurrency out-of-order resolution with 64 boundaries across 7 deterministic waves.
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
  let mut many_chunks = Vec::new();
  let mut many_stream = render_stream(container);
  many_chunks.push(many_stream.next().await.expect("many shell chunk").expect("many chunk"));
  for (wave, &count) in wave_counts.iter().enumerate() {
    wave_gates[wave].open();
    for _ in 0..count {
      many_chunks.push(many_stream.next().await.expect("wave chunk").expect("many chunk"));
    }
  }
  assert!(many_stream.next().await.is_none());
  let joined = many_chunks.concat();
  for idx in 0..64u64 {
    if idx % 11 == 0 {
      assert!(joined.contains(FALLBACK));
    } else {
      assert!(joined.contains(&format!("<span>ok-{idx}</span>")));
    }
  }
}

#[tokio::test]
async fn deferred_streaming_head_dedupes_stylesheets_and_emits_keyed_overrides() {
  let page = document(
    "en",
    h("head").child(h("title").text("Shell Title")).child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
    h("body").child(suspense("loading", async {
      fragment([
        Html::Head(vec![
          h("title").text("Deferred Title"),
          h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/widget.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/widget.css"),
        ]),
        h("p").text("done"),
      ])
    })),
  );

  let mut chunks = Vec::new();
  let mut stream = render_stream(page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  assert_eq!(chunks.len(), 2);
  assert!(chunks[0].starts_with("<!doctype html><html lang=\"en\"><head><title>Shell Title</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body>"));
  assert!(chunks[0].contains("<script>window.$cordisRC="));
  assert!(chunks[1].contains("<template id=\"cordis-head-0\"><title>Deferred Title</title><link rel=\"stylesheet\" href=\"/widget.css\"></template>"));
  assert!(!chunks[1].contains("/app.css"));
}

#[tokio::test]
async fn raw_html_head_close_fallback_injection_in_sync_async_and_stream() {
  let sync_tree = fragment([
    raw("<!doctype html><html><head><title>Raw</title></head><body>"),
    Html::Head(vec![h("meta").attr("name", "description").attr("content", "raw-sync")]),
    h("p").text("body"),
    raw("</body></html>"),
  ]);
  let sync_html = render_sync(sync_tree);
  assert_eq!(sync_html, "<!doctype html><html><head><title>Raw</title><meta name=\"description\" content=\"raw-sync\"></head><body><p>body</p></body></html>");

  let async_tree = fragment([
    raw("<!doctype html><html><head><title>Raw</title></head><body>"),
    suspense("wait", async { fragment([Html::Head(vec![h("meta").attr("name", "robots").attr("content", "noindex")]), h("p").text("async-body")]) }),
    raw("</body></html>"),
  ]);
  let async_html = render_to_string(async_tree).await;
  assert_eq!(async_html, "<!doctype html><html><head><title>Raw</title><meta name=\"robots\" content=\"noindex\"></head><body><p>async-body</p></body></html>");

  let stream_tree = fragment([
    raw("<!doctype html><html><head><title>Raw</title></head><body>"),
    Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/raw.css")]),
    h("p").text("stream-body"),
    raw("</body></html>"),
  ]);
  let mut chunks = Vec::new();
  let mut stream = render_stream(stream_tree);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  assert_eq!(chunks.concat(), "<!doctype html><html><head><title>Raw</title><link rel=\"stylesheet\" href=\"/raw.css\"></head><body><p>stream-body</p></body></html>");

  let head_after_suspense =
    fragment([suspense("wait", async { fragment([Html::Head(vec![h("meta").attr("name", "slot").attr("content", "ok")]), h("span").text("before")]) }), h("head").child(h("title").text("Late"))]);
  let late_html = render_to_string(head_after_suspense).await;
  assert_eq!(late_html, "<span>before</span><head><meta name=\"slot\" content=\"ok\"><title>Late</title></head>");
}

#[tokio::test]
async fn deeply_nested_suspense_wave_order_depth_40() {
  const DEPTH: usize = 40;
  fn build_nested(depth: usize) -> Html {
    if depth == 0 {
      return fragment([Html::Head(vec![h("meta").attr("name", "depth").attr("content", "40")]), h("em").text("leaf")]);
    }
    fragment([Html::Text(format!("[open-{depth}]").into()), suspense(format!("fb-{depth}"), async move { build_nested(depth - 1) }), Html::Text(format!("[close-{depth}]").into())])
  }

  let doc = document("en", h("head").child(h("title").text("Deep")), h("body").child(build_nested(DEPTH)));
  let rendered = render_to_string(doc).await;

  let mut expected = String::from("<!doctype html><html lang=\"en\"><head><title>Deep</title><meta name=\"depth\" content=\"40\"></head><body>");
  for d in (1..=DEPTH).rev() {
    expected.push_str(&format!("[open-{d}]"));
  }
  expected.push_str("<em>leaf</em>");
  for d in 1..=DEPTH {
    expected.push_str(&format!("[close-{d}]"));
  }
  expected.push_str("</body></html>");
  assert_eq!(rendered, expected);
}

#[tokio::test]
async fn deferred_head_template_swapping_in_single_buffer_chunks() {
  let page = document(
    "en",
    h("head").child(h("title").text("Shell")),
    h("body")
      .child(suspense("loading", async { fragment([Html::Head(vec![h("title").text("Swapped"), h("meta").attr("name", "description").attr("content", "deferred")]), h("article").text("content")]) })),
  );
  let mut chunks = Vec::new();
  let mut stream = render_stream(page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  assert_eq!(chunks.len(), 2);
  assert!(chunks[0].starts_with("<!doctype html><html lang=\"en\"><head><title>Shell</title></head><body>"));
  assert!(!chunks[0].ends_with("</body></html>"));
  assert!(chunks[0].contains("<script>window.$cordisRC="));
  let deferred = &chunks[1];
  let pos_body = deferred.find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>content</article></template>").expect("body template missing");
  let pos_head = deferred.find("<template id=\"cordis-head-0\"><title>Swapped</title><meta name=\"description\" content=\"deferred\"></template>").expect("head template missing");
  let pos_script = deferred.find("<script>$cordisRC(0)</script>").expect("swap script missing");
  let pos_tail = deferred.find("</body></html>").expect("closing tail missing");
  assert!(pos_body < pos_head && pos_head < pos_script && pos_script < pos_tail);
}

#[tokio::test]
async fn template_breakout_neutralization_for_into_html() {
  let make_attack_response = || FragmentResponse {
    slot_id: 0,
    head: vec![
      HeadElement::Meta { name: "description".to_owned(), content: "first".to_owned() },
      HeadElement::Meta { name: "DESCRIPTION".to_owned(), content: "second".to_owned() },
      HeadElement::Style("div{}</style></TEMPLATE>".to_owned()),
    ],
    body: FragmentBody::Markup("<p>ok</p></template><script>a()</script></TEMPLATE></TeMpLaTe>".to_owned()),
  };

  let sync_rendered = render_sync(make_attack_response().into_html().expect("into_html"));
  assert!(!sync_rendered.to_ascii_lowercase().contains("</template"));
  assert!(!sync_rendered.to_ascii_lowercase().contains("<script"));
  assert!(!sync_rendered.contains("a()"));
  assert!(sync_rendered.contains("<p>ok</p>"));
  assert_eq!(sync_rendered.matches("DESCRIPTION").count(), 1);
  assert!(!sync_rendered.contains("content=\"first\""));

  let deferred_page = document("en", h("head"), h("body").child(suspense("loading", async move { make_attack_response().into_html().expect("into_html") })));
  let mut chunks = Vec::new();
  let mut stream = render_stream(deferred_page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  assert_eq!(chunks.len(), 2);
  let deferred = &chunks[1];
  assert!(deferred.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template>"));
  assert!(!deferred.contains("a()"));
  assert!(deferred.contains(r#"<template id="cordis-head-0"><meta name="DESCRIPTION" content="second"><style>div{}<\/style><\/TEMPLATE></style></template>"#));
  assert!(!deferred.contains("content=\"first\""));
}

#[tokio::test]
async fn head_hoisting_and_buffered_streaming_equivalence() {
  let make_doc = || {
    document(
      "en",
      h("head").child(h("title").text("Initial")).child(h("meta").attr("name", "description").attr("content", "v1")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
      h("body").child(fragment([
        Html::Head(vec![
          h("title").text("Hoisted"),
          h("meta").attr("name", "DESCRIPTION").attr("content", "v2"),
          h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/page.css"),
        ]),
        h("main").child(h("h1").text("Hello")),
      ])),
    )
  };

  let expected = "<!doctype html><html lang=\"en\"><head><title>Hoisted</title><meta name=\"DESCRIPTION\" content=\"v2\"><link rel=\"stylesheet\" href=\"/base.css\"><link rel=\"stylesheet\" href=\"/page.css\"></head><body><main><h1>Hello</h1></main></body></html>";

  assert_eq!(render_sync(make_doc()), expected);

  let mut str_chunks = Vec::new();
  let mut str_stream = render_stream(make_doc());
  while let Some(item) = str_stream.next().await {
    let chunk = item.expect("str chunk");
    assert!(!chunk.is_empty(), "stream must not yield empty chunks");
    str_chunks.push(chunk);
  }
  assert_eq!(str_chunks.concat(), expected);

  let mut byte_chunks = Vec::new();
  let mut byte_stream = into_box_byte_stream(make_doc(), RenderOptions::default(), |e| e);
  while let Some(item) = byte_stream.next().await {
    let chunk = item.expect("byte chunk");
    assert!(!chunk.is_empty(), "byte stream must not yield empty chunks");
    byte_chunks.push(chunk);
  }
  let byte_joined = String::from_utf8(byte_chunks.iter().flat_map(|b| b.iter().copied()).collect()).expect("valid utf8");
  assert_eq!(byte_joined, expected);

  // Html::Empty yields zero chunks.
  let mut empty_stream = into_box_byte_stream(Html::Empty, RenderOptions::default(), |e| e);
  assert!(empty_stream.next().await.is_none());
}

#[tokio::test]
async fn missing_head_close_emits_head_before_shell() {
  let make_tree = || fragment([h("div").text("body-only"), Html::Head(vec![h("meta").attr("name", "robots").attr("content", "noindex")])]);
  let expected = "<meta name=\"robots\" content=\"noindex\"><div>body-only</div>";

  assert_eq!(render_sync(make_tree()), expected);

  let mut chunks = Vec::new();
  let mut stream = render_stream(make_tree());
  while let Some(item) = stream.next().await {
    let chunk = item.expect("chunk");
    assert!(!chunk.is_empty());
    chunks.push(chunk);
  }
  assert_eq!(chunks.concat(), expected);
}

#[tokio::test]
async fn render_stream_sanitizes_dangerous_attrs_in_shell_and_deferred_chunks() {
  let page = document(
    "en",
    h("head").child(HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() }.into_html()),
    h("body")
      .child(h("a").attr("href", "javascript:alert(1)").attr("onclick", "evil()").attr("ONERROR", "evil2()").attr("srcdoc", "<script>x</script>").attr("class", "shell-link").text("shell"))
      .child(h("img").attr("src", "vbscript:msgbox(1)").attr("srcset", "javascript:evil() 1x, https://example.com/safe.png 2x"))
      .child(suspense("loading", async {
        fragment([
          h("form").attr("action", "data:text/html,<script>1</script>").child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
          h("video").attr("poster", "vbscript:evil"),
          h("blockquote").attr("cite", "data:text/plain,evil"),
          h("object").attr("data", "javascript:evil"),
          h("use").attr("xlink:href", "DATA:image/svg+xml,evil"),
          h("iframe").attr("src", "https://example.com/ok").attr("SRCDOC", "<b>blocked</b>").attr("onclick", "blocked()"),
          h("a").attr("href", "/safe-deferred").text("ok"),
        ])
      })),
  );

  let mut chunks = Vec::new();
  let mut stream = render_stream(page);
  while let Some(item) = stream.next().await {
    chunks.push(item.expect("chunk"));
  }
  let full = chunks.concat();

  assert!(!full.contains("onclick"));
  assert!(!full.contains("ONERROR"));
  assert!(!full.contains("srcdoc"));
  assert!(!full.contains("SRCDOC"));
  assert!(!full.contains("javascript:"));
  assert!(!full.contains("JAVASCRIPT:"));
  assert!(!full.contains("vbscript:"));
  assert!(!full.contains("data:text/html"));
  assert!(!full.contains("data:text/plain"));
  assert!(!full.contains("DATA:image/svg+xml"));

  assert!(full.contains(r#"<link rel="stylesheet" href="about:blank">"#));
  assert!(full.contains(r#"<a href="about:blank" class="shell-link">shell</a>"#));
  assert!(full.contains(r#"<img src="about:blank" srcset="about:blank 1x, https://example.com/safe.png 2x">"#));
  assert!(full.contains(r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#));
  assert!(full.contains(r#"<video poster="about:blank"></video>"#));
  assert!(full.contains(r#"<blockquote cite="about:blank"></blockquote>"#));
  assert!(full.contains(r#"<object data="about:blank"></object>"#));
  assert!(full.contains(r#"<use xlink:href="about:blank"></use>"#));
  assert!(full.contains(r#"<iframe src="https://example.com/ok"></iframe>"#));
  assert!(full.contains(r#"<a href="/safe-deferred">ok</a>"#));
}

#[tokio::test]
async fn out_of_order_slots_preserve_nested_templates_custom_elements_and_balance_unclosed_templates() {
  let collect_slot = |node: Html| async move {
    let page = document("en", h("head"), h("body").child(suspense("loading", async move { node })));
    let mut stream = render_stream(page);
    let _shell = stream.next().await.unwrap().unwrap();
    let chunk = stream.next().await.unwrap().unwrap();
    assert!(stream.next().await.is_none());
    chunk
  };

  // 1. Balanced nested <template> inside Html::Raw stays intact and does not swallow $cordisRC(0).
  let balanced = collect_slot(raw("<template id=\"card\"><div>hi</div></template>")).await;
  assert_eq!(balanced, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template id=\"card\"><div>hi</div></template></template><script>$cordisRC(0)</script></body></html>");

  // 2. Deeply nested <template> stays intact.
  let deep = collect_slot(raw("<template><a><template><b><template>c</template></b></template></a></template>")).await;
  assert_eq!(
    deep,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template><a><template><b><template>c</template></b></template></a></template></template><script>$cordisRC(0)</script></body></html>"
  );

  // 3. Custom element <template-box> is neither escaped nor counted.
  let custom = collect_slot(raw("<template-box>ok</template-box>")).await;
  assert_eq!(custom, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template-box>ok</template-box></template><script>$cordisRC(0)</script></body></html>");

  // 4. Unmatched </template> at depth 0 is escaped.
  let unmatched = collect_slot(raw("<p>hi</p></template><script>xss()</script>")).await;
  assert_eq!(unmatched, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>hi</p>&lt;/template><script>xss()</script></template><script>$cordisRC(0)</script></body></html>");

  // 5. Unclosed inner <template> in Html::Raw is auto-closed before closing cordis-c-0.
  let unclosed = collect_slot(raw("<template id=\"open\"><div>unclosed")).await;
  assert_eq!(unclosed, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template id=\"open\"><div>unclosed</template></template><script>$cordisRC(0)</script></body></html>");

  // 6. Html::Element("template", ...) cooperates with raw depth tracking (including early raw </template>).
  let elem_balanced = collect_slot(h("template").attr("id", "el").child(h("span").text("inside"))).await;
  assert_eq!(elem_balanced, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template id=\"el\"><span>inside</span></template></template><script>$cordisRC(0)</script></body></html>");

  let elem_early_close = collect_slot(h("template").child(raw("a</template>b"))).await;
  assert_eq!(elem_early_close, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template>a</template>b&lt;/template></template><script>$cordisRC(0)</script></body></html>");

  // 7. </template> inside HTML comments, <script>, and <style> does not corrupt depth tracking.
  let ignored = collect_slot(raw("<template><!-- </template> --><script>const s = \"</template>\";</script><style>/* </template> */</style>ok</template>")).await;
  assert_eq!(
    ignored,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template><!-- </template> --><script>const s = \"</template>\";</script><style>/* </template> */</style>ok</template></template><script>$cordisRC(0)</script></body></html>"
  );
}

#[tokio::test]
async fn in_order_stream_and_render_to_string_resolve_head_suspense_and_errors() {
  use std::time::Duration;

  let make_head_suspense_doc = || {
    document(
      "en",
      h("head").child(h("meta").attr("charset", "utf-8")).child(suspense(h("title").text("Loading..."), async { h("title").text("Resolved Head Title") })),
      h("body")
        .child(Html::Head(vec![suspense(h("meta").attr("name", "description").attr("content", "loading-desc"), async { h("meta").attr("name", "description").attr("content", "resolved-desc") })]))
        .child(h("main").text("Body")),
    )
  };

  let expected = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Resolved Head Title</title><meta name=\"description\" content=\"resolved-desc\"></head><body><main>Body</main></body></html>";

  // 1. render_to_string_with_options resolves <head> and Html::Head suspense.
  let buffered = render_to_string_with_options(make_head_suspense_doc(), &RenderOptions::default()).await.expect("buffered head suspense ok");
  assert_eq!(buffered, expected);
  assert!(!buffered.contains("Loading..."));
  assert!(!buffered.contains("loading-desc"));

  // 2. InOrder streaming resolves <head> and Html::Head suspense without JS swap scripts.
  let mut io_opts = RenderOptions::new();
  io_opts.streaming_mode = StreamingMode::InOrder;
  let mut io_stream = render_stream_with_options(make_head_suspense_doc(), io_opts);
  let mut io_chunks = Vec::new();
  while let Some(item) = io_stream.next().await {
    io_chunks.push(item.expect("in-order head chunk ok"));
  }
  assert_eq!(io_chunks.concat(), expected);

  // 3. ErrorMode::Fallback (default + per-boundary) and ErrorMode::Strict for head suspense.
  let make_failing_head = || {
    document(
      "en",
      h("head").child(try_suspense_with_fallback(h("title").text("wait"), Some(h("title").text("Fallback Title")), async { Err::<Html, _>("head-boom") })),
      h("body").child(h("p").text("ok")),
    )
  };

  let fb_buffered = render_to_string_with_options(make_failing_head(), &RenderOptions::new().with_error_mode(ErrorMode::Fallback)).await.expect("head fallback buffered ok");
  assert_eq!(fb_buffered, "<!doctype html><html lang=\"en\"><head><title>Fallback Title</title></head><body><p>ok</p></body></html>");

  let mut strict_opts = RenderOptions::new().with_error_mode(ErrorMode::Strict);
  strict_opts.streaming_mode = StreamingMode::InOrder;
  let strict_buffered_err = render_to_string_with_options(make_failing_head(), &strict_opts).await.unwrap_err();
  assert_eq!(strict_buffered_err, SsrError::Deferred("head-boom".to_owned()));

  let mut strict_stream = render_stream_with_options(make_failing_head(), strict_opts);
  assert_eq!(strict_stream.next().await.unwrap().unwrap_err(), SsrError::Deferred("head-boom".to_owned()));
  assert!(strict_stream.next().await.is_none());

  // 4. Timeout enforcement on head suspense in both InOrder streaming and render_to_string_with_options.
  let make_stalled_head = || document("en", h("head").child(suspense(h("title").text("wait"), async { std::future::pending::<Html>().await })), h("body").child(h("p").text("body")));
  let mut to_opts = RenderOptions::new().with_error_mode(ErrorMode::Strict);
  to_opts.streaming_mode = StreamingMode::InOrder;
  to_opts.boundary_timeout = Some(Duration::from_millis(20));

  let to_buf_err = render_to_string_with_options(make_stalled_head(), &to_opts).await.unwrap_err();
  assert!(matches!(to_buf_err, SsrError::Timeout(_)));

  let mut to_stream = render_stream_with_options(make_stalled_head(), to_opts);
  assert!(matches!(to_stream.next().await.unwrap().unwrap_err(), SsrError::Timeout(_)));
  assert!(to_stream.next().await.is_none());
}

#[tokio::test]
async fn out_of_order_slots_block_foreign_content_template_breakouts_including_split_nodes() {
  let collect_slot = |node: Html| async move {
    let page = document("en", h("head"), h("body").child(suspense("loading", async move { node })));
    let mut stream = render_stream(page);
    let _shell = stream.next().await.unwrap().unwrap();
    let chunk = stream.next().await.unwrap().unwrap();
    assert!(stream.next().await.is_none());
    chunk
  };

  // 1. Single-node foreign-content breakout payloads in body slots.
  for (payload, expected_inner) in [
    ("<svg><style></template><script>alert(1)</script></style></svg>", "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    ("<svg><title></template><script>alert(1)</script></title></svg>", "<svg><title>&lt;/template><script>alert(1)</script></title></svg>"),
    ("<math><style></template><script>alert(1)</script></style></math>", "<math><style>&lt;/template><script>alert(1)</script></style></math>"),
    ("<svg><template/></svg></template><script>alert(1)</script>", "<svg><template/></svg>&lt;/template><script>alert(1)</script>"),
    ("<svg><g><template></g></svg></template><script>alert(1)</script>", "<svg><g><template></g></svg>&lt;/template><script>alert(1)</script>"),
    (
      "<svg><foreignObject><template></template></foreignObject></svg></template><script>alert(1)</script>",
      "<svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script>",
    ),
  ] {
    let chunk = collect_slot(raw(payload)).await;
    assert_eq!(chunk, format!("<template id=\"cordis-c-0\" data-cordis-c=\"0\">{expected_inner}</template><script>$cordisRC(0)</script></body></html>"));
  }

  // 2. Split foreign-content payloads across consecutive Html::Raw nodes in body slots.
  let split_body_svg_style = collect_slot(fragment([raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")])).await;
  assert_eq!(
    split_body_svg_style,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><style>&lt;/template><script>alert(1)</script></style></svg></template><script>$cordisRC(0)</script></body></html>"
  );

  let split_body_svg_template = collect_slot(fragment([raw("<svg><g><template>"), raw("</g></svg></template><script>alert(1)</script>")])).await;
  assert_eq!(
    split_body_svg_template,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><g><template></g></svg>&lt;/template><script>alert(1)</script></template><script>$cordisRC(0)</script></body></html>"
  );

  let split_body_foreign_object = collect_slot(fragment([raw("<svg><foreignObject><template>"), raw("</template></foreignObject></svg></template><script>alert(1)</script>")])).await;
  assert_eq!(
    split_body_foreign_object,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script></template><script>$cordisRC(0)</script></body></html>"
  );

  // 3. Mixed Html::Element + Html::Raw foreign-content payloads in body slots.
  let elem_svg_style = collect_slot(h("svg").child(h("style").child(raw("</template><script>alert(1)</script>")))).await;
  assert_eq!(elem_svg_style, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><style>&lt;/template><script>alert(1)</script></style></svg></template><script>$cordisRC(0)</script></body></html>");

  let elem_svg_template = collect_slot(fragment([h("svg").child(h("template")), raw("</template><script>alert(1)</script>")])).await;
  assert_eq!(
    elem_svg_template,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><svg><template>&lt;/template></svg>&lt;/template><script>alert(1)</script></template><script>$cordisRC(0)</script></body></html>"
  );

  // 4. Split foreign-content payloads in deferred head slots (cordis-head-0).
  let split_head = collect_slot(fragment([Html::Head(vec![raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")]), h("p").text("ok")])).await;
  assert_eq!(
    split_head,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\"><svg><style>&lt;/template><script>alert(1)</script></style></svg></template><script>$cordisRC(0)</script></body></html>"
  );

  let split_head_foreign_template = collect_slot(fragment([Html::Head(vec![raw("<svg><g><template>"), raw("</g></svg></template><script>alert(1)</script>")]), h("p").text("ok")])).await;
  assert_eq!(
    split_head_foreign_template,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\"><svg><g><template></g></svg>&lt;/template><script>alert(1)</script></template><script>$cordisRC(0)</script></body></html>"
  );

  // 5. Valid nested HTML <template> split across Html::Raw nodes remains intact.
  let valid_nested = collect_slot(fragment([raw("<template id=\"nested\"><div>"), raw("hello</div></template>")])).await;
  assert_eq!(valid_nested, "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><template id=\"nested\"><div>hello</div></template></template><script>$cordisRC(0)</script></body></html>");
}

#[tokio::test]
async fn deferred_suspense_slot_streams_large_unclosed_raw_html_in_linear_time() {
  let payload = format!("{}</template", "<div ".repeat(20_000));
  assert!(payload.len() >= 96 * 1024);
  let expected_inner = format!("{}&lt;/template", "<div ".repeat(20_000));

  let start = std::time::Instant::now();
  let page = document("en", h("head"), h("body").child(suspense("loading", async move { raw(payload) })));
  let mut stream = render_stream(page);
  let _shell = stream.next().await.unwrap().unwrap();
  let chunk = stream.next().await.unwrap().unwrap();
  assert!(stream.next().await.is_none());

  assert!(start.elapsed() < std::time::Duration::from_secs(2), "deferred suspense slot took {:?} on 96KB+ unclosed tag openers", start.elapsed());
  assert_eq!(chunk, format!("<template id=\"cordis-c-0\" data-cordis-c=\"0\">{expected_inner}</template><script>$cordisRC(0)</script></body></html>"));
}

#[tokio::test]
async fn head_injection_buffered_and_streaming_equivalence_across_cases_and_large_body() {
  async fn collect_all(make_tree: impl Fn() -> Html, expected: &str) {
    let buffered = render_to_string_with_options(make_tree(), &RenderOptions::default()).await.expect("buffered ok");
    assert_eq!(buffered, expected);

    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let mut o = RenderOptions::new();
      o.streaming_mode = mode;
      let mut s = render_stream_with_options(make_tree(), o.clone());
      let mut chunks = Vec::new();
      while let Some(item) = s.next().await {
        let c = item.expect("stream chunk ok");
        assert!(!c.is_empty());
        chunks.push(c);
      }
      assert_eq!(chunks.concat(), expected);

      let mut bs = into_box_byte_stream(make_tree(), o, |e| e);
      let mut bytes = Vec::new();
      while let Some(item) = bs.next().await {
        let b = item.expect("byte chunk ok");
        assert!(!b.is_empty());
        bytes.extend_from_slice(&b);
      }
      assert_eq!(String::from_utf8(bytes).expect("utf8"), expected);
    }
  }

  // Case-insensitive raw </HEAD>
  collect_all(
    || fragment([raw("<!doctype html><html><HEAD><title>Raw</title></HEAD><body>"), Html::Head(vec![h("meta").attr("name", "k").attr("content", "v")]), h("p").text("hi"), raw("</body></html>")]),
    "<!doctype html><html><HEAD><title>Raw</title><meta name=\"k\" content=\"v\"></HEAD><body><p>hi</p></body></html>",
  )
  .await;

  // Missing </head>
  collect_all(
    || fragment([h("section").text("no-head"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/a.css")])]),
    "<link rel=\"stylesheet\" href=\"/a.css\"><section>no-head</section>",
  )
  .await;

  // Empty head
  collect_all(
    || document("en", h("head"), h("body").child(Html::Head(vec![])).child(h("p").text("empty-head"))),
    "<!doctype html><html lang=\"en\"><head></head><body><p>empty-head</p></body></html>",
  )
  .await;

  // Large 256KB body with hoisted head
  let payload = "a".repeat(256 * 1024);
  let expected_large = format!("<!doctype html><html lang=\"en\"><head><title>L</title><meta name=\"m\" content=\"1\"></head><body><main>{payload}</main></body></html>");
  collect_all(
    || document("en", h("head").child(h("title").text("L")), h("body").child(h("main").text(payload.clone())).child(Html::Head(vec![h("meta").attr("name", "m").attr("content", "1")]))),
    &expected_large,
  )
  .await;
}

#[tokio::test]
async fn sync_and_async_suspense_rendering_equivalence_across_all_apis() {
  let make_sync = || {
    document(
      "en",
      h("head").child(h("title").text("Init")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
      h("body")
        .child(Html::Head(vec![
          h("title").text("Final & <Escaped>"),
          h("meta").attr("name", "description").attr("content", "a\"b"),
          h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/extra.css"),
        ]))
        .child(h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z"))
        .child(Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))))
        .child(raw("<!-- raw -->")),
    )
  };

  let make_async = || {
    document(
      "en",
      h("head").child(h("title").text("Init")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
      h("body")
        .child(suspense("loading...", async {
          fragment([
            Html::Head(vec![
              h("title").text("Final & <Escaped>"),
              h("meta").attr("name", "description").attr("content", "a\"b"),
              h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
              h("link").attr("rel", "stylesheet").attr("href", "/extra.css"),
            ]),
            h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z"),
          ])
        }))
        .child(suspense("loading island...", async { Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))) }))
        .child(raw("<!-- raw -->")),
    )
  };

  let strict_opts = RenderOptions::new().with_error_mode(ErrorMode::Strict);
  let sync_str = render_to_string_with_options(make_sync(), &strict_opts).await.expect("sync buffered ok");
  let async_str = render_to_string_with_options(make_async(), &strict_opts).await.expect("async buffered ok");
  assert_eq!(sync_str, async_str);

  // Sync InOrder stream, Sync OutOfOrder stream, and Sync ByteStream all match sync_str.
  for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
    let mut o = strict_opts.clone();
    o.streaming_mode = mode;

    let mut s = render_stream_with_options(make_sync(), o.clone());
    let mut parts = Vec::new();
    while let Some(item) = s.next().await {
      parts.push(item.expect("sync stream chunk ok"));
    }
    assert_eq!(parts.concat(), sync_str);

    let mut bs = into_box_byte_stream(make_sync(), o, |e| e);
    let mut bytes = Vec::new();
    while let Some(item) = bs.next().await {
      bytes.extend_from_slice(&item.expect("sync byte chunk ok"));
    }
    assert_eq!(String::from_utf8(bytes).expect("utf8"), sync_str);
  }

  // Async InOrder stream and Async InOrder ByteStream match async_str (and sync_str) when head is hoisted before flush.
  let make_async_in_order = || {
    document(
      "en",
      h("head")
        .child(h("title").text("Final & <Escaped>"))
        .child(h("link").attr("rel", "stylesheet").attr("href", "/base.css"))
        .child(h("meta").attr("name", "description").attr("content", "a\"b"))
        .child(h("link").attr("rel", "stylesheet").attr("href", "/extra.css")),
      h("body")
        .child(suspense("loading...", async { h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z") }))
        .child(suspense("loading island...", async { Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))) }))
        .child(raw("<!-- raw -->")),
    )
  };
  let mut io_opts = strict_opts.clone();
  io_opts.streaming_mode = StreamingMode::InOrder;

  let mut io_stream = render_stream_with_options(make_async_in_order(), io_opts.clone());
  let mut io_parts = Vec::new();
  while let Some(item) = io_stream.next().await {
    io_parts.push(item.expect("async in-order chunk ok"));
  }
  assert_eq!(io_parts.concat(), sync_str);

  let mut io_bytes = into_box_byte_stream(make_async_in_order(), io_opts, |e| e);
  let mut buf = Vec::new();
  while let Some(item) = io_bytes.next().await {
    buf.extend_from_slice(&item.expect("async in-order byte chunk ok"));
  }
  assert_eq!(String::from_utf8(buf).expect("utf8"), sync_str);
}

#[tokio::test]
async fn deferred_slots_filter_emit_once_preserves_order_and_dedupes_across_waves() {
  let second_gate = Gate::new();
  let wait_second = second_gate.wait();

  let page = document(
    "en",
    h("head").child(h("title").text("Shell")).child(h("link").attr("rel", "stylesheet").attr("href", "/shell.css")).child(h("link").attr("rel", "modulepreload").attr("href", "/shell.js")),
    h("body")
      .child(suspense("fb-0", async {
        fragment([
          Html::Head(vec![
            h("title").text("Slot 0 Title"),
            h("link").attr("rel", "stylesheet").attr("href", "/shell.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/shared.css"),
            h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
            style("p{color:green}"),
            h("script").attr("src", "/slot0.js"),
            raw("<!-- slot0-raw -->"),
          ]),
          h("p").text("slot-0"),
        ])
      }))
      .child(suspense("fb-1", async move {
        wait_second.await;
        fragment([
          Html::Head(vec![
            h("title").text("Slot 1 Title"),
            h("link").attr("rel", "stylesheet").attr("href", "/shared.css"),
            h("link").attr("rel", "modulepreload").attr("href", "/shell.js"),
            h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
            h("link").attr("rel", "stylesheet").attr("href", "/slot1.css"),
            style("p{color:blue}"),
          ]),
          h("p").text("slot-1"),
        ])
      })),
  );

  let mut stream = render_stream(page);
  let shell = stream.next().await.expect("shell").expect("shell ok");
  assert!(shell.contains("/shell.css"));
  assert!(shell.contains("/shell.js"));

  let chunk0 = stream.next().await.expect("slot 0").expect("slot 0 ok");
  assert!(chunk0.contains(
    "<template id=\"cordis-head-0\"><title>Slot 0 Title</title><link rel=\"stylesheet\" href=\"/shared.css\"><link rel=\"preload\" as=\"font\" href=\"/f.woff2\"><style>p{color:green}</style><script src=\"/slot0.js\"></script><!-- slot0-raw --></template>"
  ));
  assert!(!chunk0.contains("/shell.css"));

  second_gate.open();
  let chunk1 = stream.next().await.expect("slot 1").expect("slot 1 ok");
  assert!(chunk1.contains("<template id=\"cordis-head-1\"><title>Slot 1 Title</title><link rel=\"stylesheet\" href=\"/slot1.css\"><style>p{color:blue}</style></template>"));
  assert!(!chunk1.contains("/shared.css"));
  assert!(!chunk1.contains("/shell.js"));
  assert!(!chunk1.contains("/f.woff2"));
  assert!(stream.next().await.is_none());
}
