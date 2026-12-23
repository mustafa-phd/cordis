use super::render_sync;
use cordis_ssr::{ClientDirective, Html, document, fragment, h, raw, write_island_open_with_encoded_props};

#[test]
fn write_static_fallback_sanitizes_attrs_and_preserves_safe_urls() {
  let tree = fragment([
    h("a").attr("href", "javascript:alert(1)").attr("onclick", "evil()").attr("ONERROR", "evil2()").attr("srcdoc", "").attr("class", "btn").text("bad link"),
    h("iframe").attr("src", "vbscript:msgbox(1)").attr("srcdoc", "<script>alert(1)</script>").attr("SRCDOC", "<b>x</b>"),
    h("form").attr("action", "data:text/html,<script>alert(1)</script>").child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
    h("video").attr("poster", "data:image/svg+xml,<svg/>").child(h("blockquote").attr("cite", "vbscript:foo")),
    h("object").attr("data", "javascript:alert(2)").child(h("use").attr("xlink:href", "DATA:text/html,hi")),
    h("img").attr("srcset", "javascript:alert(1) 1x, https://example.com/ok.png 2x, data:text/html,x 3x"),
    h("a").attr("href", "https://example.com/safe?a=1&b=2").attr("data-href", "javascript:kept-custom-attr").text("ok"),
  ]);

  let out = render_sync(tree);

  assert!(!out.contains("onclick"));
  assert!(!out.contains("ONERROR"));
  assert!(!out.contains("srcdoc"));
  assert!(!out.contains("SRCDOC"));
  assert!(!out.contains("javascript:alert"));
  assert!(!out.contains("JAVASCRIPT:"));
  assert!(!out.contains("vbscript:"));
  assert!(!out.contains("data:text/html"));
  assert!(!out.contains("DATA:text/html"));
  assert!(!out.contains("data:image/svg+xml"));

  assert!(out.contains(r#"<a href="about:blank" class="btn">bad link</a>"#));
  assert!(out.contains(r#"<iframe src="about:blank"></iframe>"#));
  assert!(out.contains(r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#));
  assert!(out.contains(r#"<video poster="about:blank"><blockquote cite="about:blank"></blockquote></video>"#));
  assert!(out.contains(r#"<object data="about:blank"><use xlink:href="about:blank"></use></object>"#));
  assert!(out.contains(r#"<img srcset="about:blank 1x, https://example.com/ok.png 2x, about:blank 3x">"#));
  assert!(out.contains(r#"<a href="https://example.com/safe?a=1&amp;b=2" data-href="javascript:kept-custom-attr">ok</a>"#));
}

#[test]
fn splice_head_handles_present_raw_and_missing_closing_head_tags() {
  // 1. With h("head") offset tracked directly.
  let with_head =
    document("en", h("head").child(h("title").text("Base")), h("body").child(fragment([Html::Head(vec![h("meta").attr("name", "description").attr("content", "A&B")]), h("p").text("body")])));
  assert_eq!(render_sync(with_head), r#"<!doctype html><html lang="en"><head><title>Base</title><meta name="description" content="A&amp;B"></head><body><p>body</p></body></html>"#);

  // 2. With raw "</head>" tag (fallback find("</head>") path).
  let with_raw_head = fragment([raw("<html><head><title>Raw</title></head><body>"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/a.css")]), raw("</body></html>")]);
  assert_eq!(render_sync(with_raw_head), r#"<html><head><title>Raw</title><link rel="stylesheet" href="/a.css"></head><body></body></html>"#);

  // 3. Without any "</head>" tag (prepends head at index 0).
  let without_head = fragment([h("main").text("content"), Html::Head(vec![h("title").text("Prepended")])]);
  assert_eq!(render_sync(without_head), "<title>Prepended</title><main>content</main>");

  // 4. Empty head content leaves HTML untouched.
  let empty_head = fragment([Html::Head(vec![]), h("p").text("plain")]);
  assert_eq!(render_sync(empty_head), "<p>plain</p>");

  // 5. Case-insensitive raw </HEAD> and </HeAd > closing tags (and not </header>).
  let raw_upper_head = fragment([
    raw("<!doctype html><html><HEAD><title>Upper</title></HEAD><body><header>H</header>"),
    Html::Head(vec![h("meta").attr("name", "theme-color").attr("content", "#fff")]),
    raw("</body></html>"),
  ]);
  assert_eq!(render_sync(raw_upper_head), "<!doctype html><html><HEAD><title>Upper</title><meta name=\"theme-color\" content=\"#fff\"></HEAD><body><header>H</header></body></html>");

  let raw_mixed_head = fragment([raw("<html><header>not-head</header><head></HeAd ><body>ok</body></html>"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/m.css")])]);
  assert_eq!(render_sync(raw_mixed_head), "<html><header>not-head</header><head><link rel=\"stylesheet\" href=\"/m.css\"></HeAd ><body>ok</body></html>");

  // 6. Uppercase h("HEAD") element tracks offset directly.
  let elem_upper_head = document("en", h("HEAD").child(h("title").text("ElemUpper")), h("body").child(Html::Head(vec![h("meta").attr("name", "x").attr("content", "1")])));
  assert_eq!(render_sync(elem_upper_head), "<!doctype html><html lang=\"en\"><HEAD><title>ElemUpper</title><meta name=\"x\" content=\"1\"></HEAD><body></body></html>");

  // 7. Large body with hoisted head tags injects before </head> without corruption.
  let large_text = "x".repeat(256 * 1024);
  let large_doc =
    document("en", h("head").child(h("title").text("Large")), h("body").child(h("div").text(large_text.clone())).child(Html::Head(vec![h("meta").attr("name", "size").attr("content", "256k")])));
  let rendered_large = render_sync(large_doc);
  let expected_prefix = "<!doctype html><html lang=\"en\"><head><title>Large</title><meta name=\"size\" content=\"256k\"></head><body><div>";
  assert!(rendered_large.starts_with(expected_prefix));
  assert!(rendered_large.ends_with("</div></body></html>"));
  assert_eq!(rendered_large.len(), expected_prefix.len() + large_text.len() + "</div></body></html>".len());
}

#[test]
fn write_island_open_streams_escaped_name_directives_and_props() {
  let mut media_out = String::new();
  write_island_open_with_encoded_props("Nav<\"&'>", "props<\"&'>", Some(&ClientDirective::Media("(min-width: 1px) & 'a'<\"b\">".into())), &mut media_out);
  assert_eq!(
    media_out,
    "<cordis-island data-cordis-island=\"Nav&lt;&quot;&amp;&#39;&gt;\" data-cordis-client=\"media\" data-cordis-media=\"(min-width: 1px) &amp; &#39;a&#39;&lt;&quot;b&quot;&gt;\" data-cordis-props=\"props&lt;&quot;&amp;&#39;&gt;\">"
  );

  let mut only_out = String::new();
  write_island_open_with_encoded_props("Chart", "AQID", Some(&ClientDirective::Only(Some("wasm'&\"<>".into()))), &mut only_out);
  assert_eq!(only_out, "<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&#39;&amp;&quot;&lt;&gt;\" data-cordis-props=\"AQID\">");
}
