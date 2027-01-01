use cordis_ssr::{
  __internal::{CleanHtmlValidator, ForeignNsTracker, decode_entities, decode_entities_strict, find_raw_tag_close, scan_markup_decl_in},
  FragmentBody, FragmentResponse, HtmlNode, IntoHtml, NoncePolicy, RenderOptions, StreamingMode, classify_attr, fragment, h, is_blocked_fragment_id, is_safe_css, raw, render_stream_with_options,
  render_to_string_with_options, sanitize_style_attr, sanitize_url_slice, suspense, visit_sanitized_srcset_attr,
};
use futures_util::{FutureExt, StreamExt};

fn render_sync(html: cordis_ssr::Html, opts: &RenderOptions) -> String {
  render_to_string_with_options(html, opts).now_or_never().expect("sync render must not yield").unwrap()
}

fn validate_chunked(s: &str, chunk_size: usize) -> bool {
  let mut v = CleanHtmlValidator::default();
  let bytes = s.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    let mut end = (i + chunk_size).min(bytes.len());
    while end < bytes.len() && !s.is_char_boundary(end) {
      end += 1;
    }
    v.feed_chunk(&s[i..end]);
    i = end;
  }
  v.finish().is_clean()
}

#[test]
fn whatwg_html5_comments_cdata_rcdata_and_script_escaped_corpus() {
  // 1. Held-out WHATWG html5lib-tests comment edge cases (abrupt close, --!>, EOF, bogus comments).
  let comment_cases: &[(&str, bool, Option<usize>)] = &[
    ("<!-->after", false, Some(5)),
    ("<!--->after", false, Some(6)),
    ("<!---->after", false, Some(7)),
    ("<!-- hello --!>after", false, Some(15)),
    ("<!-- <script>alert(1)</script> -->after", false, Some(34)),
    ("<!-- nested <!-- still comment -->after", false, Some(34)),
    ("<!--", false, None),
    ("<!-- -", false, None),
    ("<!-- --", false, None),
    ("<!-- --!", false, None),
    ("<!doctype html>after", false, Some(15)),
    ("<?xml version=\"1.0\"?>after", false, Some(21)),
    ("<!bogus>after", false, Some(8)),
    ("</ >after", false, None),
  ];
  for &(input, in_foreign, expected_end) in comment_cases {
    assert_eq!(scan_markup_decl_in(input, in_foreign), expected_end, "markup decl mismatch for `{input}` (in_foreign={in_foreign})");
  }

  // 2. CDATA in foreign namespace vs HTML namespace (WHATWG 13.2.5.42).
  assert_eq!(scan_markup_decl_in("<![CDATA[<script>alert(1)</script>]]>after", true), Some(37));
  assert_eq!(scan_markup_decl_in("<![CDATA[a]b]]c]]>after", true), Some(18));
  assert_eq!(scan_markup_decl_in("<![CDATA[unclosed", true), None);
  // In HTML namespace, <![CDATA[...]]> is a bogus comment terminated by the first `>`.
  assert_eq!(scan_markup_decl_in("<![CDATA[<script>alert(1)</script>]]>after", false), Some(17));

  // 3. RCDATA / RAWTEXT / script-escaped close tag scanning.
  let raw_cases: &[(&str, &str, Option<usize>)] = &[
    ("hello</title>after", "title", Some(5)),
    ("hello</TITLE\t>after", "title", Some(5)),
    ("hello</title/>after", "title", Some(5)),
    ("hello</titlex></title>after", "title", Some(14)),
    ("<div></textarea>after", "textarea", Some(5)),
    ("a{content:'</stylex>'} </style >after", "style", Some(23)),
    // Script escaped & double-escaped states (WHATWG 13.2.5.20-29):
    // First `</script>` inside `<!-- <script> ...` exits double-escaped to escaped; second closes the element.
    ("<!-- <script> var s = '</script>'; --> </script>after", "script", Some(39)),
    ("<!-- <script> var s = '</script>'; </script> --> </script>after", "script", Some(35)),
    ("<!-- </script> -->after", "script", Some(5)),
    ("var a = 1; </script\n>after", "script", Some(11)),
  ];
  for &(body, tag, expected_pos) in raw_cases {
    assert_eq!(find_raw_tag_close(body, tag).map(|(start, _)| start), expected_pos, "raw close mismatch for tag `<{tag}>` in `{body}`");
  }

  // 4. CleanHtmlValidator fail-closed security contract:
  // Plain HTML without special tags is clean; comments, RCDATA/RAWTEXT, foreign namespaces,
  // <plaintext>, <noscript>, and split tag-openers MUST fail closed (return false) so Html5Scanner runs.
  let clean_cases = ["<div><p>hello</p></div>", "<!doctype html><main class=\"ok\"><span>hi</span></main>"];
  for html in clean_cases {
    assert!(validate_chunked(html, html.len().max(1)), "expected plain HTML `{html}` to validate clean");
    // Splitting mid-tag (`<` at chunk end) must fail closed.
    assert!(!validate_chunked(html, 1), "1-byte split of `{html}` must fail closed");
  }
  let dirty_cases = [
    "<!--><div>ok</div>", "<!---><div>ok</div>", "<!-- <script> --><div>ok</div>", "<!-- unclosed comment", "<title>hello</title>", "<title>unclosed", "<textarea><b>not a tag</b></textarea>",
    "<style>body{color:red}</style>", "<script>var x = 1;</script>", "<script><!-- <script> </script> --> </script>", "<script><!-- <script> </script>", "<plaintext><div>never closes</div>",
    "<svg><![CDATA[</template><script>]]></svg>", "<svg><![CDATA[unclosed", "<noscript><img src=x></noscript>",
  ];
  for html in dirty_cases {
    assert!(!validate_chunked(html, html.len().max(1)), "whole-chunk CleanHtmlValidator must fail closed for `{html}`");
    assert!(!validate_chunked(html, 1), "1-byte chunked CleanHtmlValidator must fail closed for `{html}`");
    assert!(!validate_chunked(html, 3), "3-byte chunked CleanHtmlValidator must fail closed for `{html}`");
  }

  // 5. RenderOptions with CSP nonce must NOT inject nonces inside comments, CDATA, RCDATA, or RAWTEXT.
  let nonce_opts = RenderOptions::default().with_nonce("testNonce12345678").with_nonce_policy(NoncePolicy::PerRequest);
  let non_injectable = [
    "<!-- <script>alert(1)</script> -->", "<title><script>alert(1)</script></title>", "<textarea><script>alert(1)</script></textarea>", "<svg><![CDATA[<script>alert(1)</script>]]></svg>",
    "<xmp><script>alert(1)</script></xmp>",
  ];
  for snippet in non_injectable {
    let out = render_sync(raw(snippet), &nonce_opts);
    assert!(!out.contains("nonce=\"testNonce12345678\""), "unexpected nonce injection inside inert context `{snippet}` -> `{out}`");
  }
}

#[test]
fn whatwg_html5_entity_decoding_corpus() {
  // Held-out WHATWG html5lib-tests named & numeric character reference vectors.
  let general_cases: &[(&str, &str)] = &[
    ("&amp;&lt;&gt;&quot;&apos;", "&<>\"'"),
    ("&AMP;&LT;&GT;&QUOT;", "&<>\""),
    ("&Tab;&sol;&plus;&bsol;&dash;&colon;&hyphen;&dollar;&lowbar;&NewLine;", "\t/+\\-:-$_\n"),
    ("&tab;&newline;&APOS;&COLON;&SOL;&BSOL;&Lt;&Gt;", "&tab;&newline;&APOS;&COLON;&SOL;&BSOL;&Lt;&Gt;"),
    ("&#128;&#x82;&#x91;&#x92;&#x93;&#x94;&#x96;&#x97;&#x99;&#x9F;", "€‚‘’“”–—™Ÿ"),
    ("&#x81;&#x8D;&#x8F;&#x90;&#x9D;", "\u{0081}\u{008D}\u{008F}\u{0090}\u{009D}"),
    ("&#0;&#x0;", "\u{FFFD}\u{FFFD}"),
    ("&#xD800;&#xDFFF;", "\u{FFFD}\u{FFFD}"),
    ("&#x110000;&#999999999;", "\u{FFFD}\u{FFFD}"),
    // Obfuscated URL scheme decoding (leading zeros, hex case, tabs/newlines, semicolon-less numeric refs).
    ("&#0000106;avascript&#58;alert(1)", "javascript:alert(1)"),
    ("&#x6A;&#x61;&#x76;&#x61;&#x09;script&#x3a;alert(1)", "java\tscript:alert(1)"),
    ("&#106&#97&#118&#97&#115&#99&#114&#105&#112&#116&#58alert(1)", "javascript:alert(1)"),
    // Unknown entities and unescaped ampersands remain literal in non-strict mode.
    ("&definitelyNotAnEntity;", "&definitelyNotAnEntity;"),
    ("100% & 200%", "100% & 200%"),
    ("foo&amp=1", "foo&amp=1"),
  ];
  for &(encoded, expected) in general_cases {
    assert_eq!(decode_entities(encoded), expected, "decode_entities mismatch for `{encoded}`");
  }

  // Strict mode: decodes known entities and numeric refs, preserves bare `&`, and rejects unknown `&name;` with `None`.
  assert_eq!(decode_entities_strict("foo&amp;bar").as_deref(), Some("foo&bar"));
  assert_eq!(decode_entities_strict("foo&amp=1").as_deref(), Some("foo&amp=1"));
  assert_eq!(decode_entities_strict("&#x6A;avascript&colon;1").as_deref(), Some("javascript:1"));
  assert_eq!(decode_entities_strict("foo&copy;"), None);
  assert_eq!(decode_entities_strict("foo&definitelyNotAnEntity;"), None);
}

#[test]
fn whatwg_foreign_ns_and_owasp_mxss_breakout_corpus() {
  // 1. Direct ForeignNsTracker state transitions (SVG/MathML integration points, breakouts, annotation-xml).
  let mut ns = ForeignNsTracker::default();
  assert!(!ns.in_foreign());

  // Enter SVG -> foreign; enter <foreignObject> -> HTML integration point (no longer in_foreign).
  ns.on_open("svg", "", false);
  assert!(ns.in_foreign());
  ns.on_open("foreignObject", "", false);
  assert!(!ns.in_foreign(), "<svg><foreignObject> must be an HTML integration point");
  ns.on_close("foreignObject");
  assert!(ns.in_foreign());

  // <svg><desc> and <svg><title> are HTML integration points.
  ns.on_open("desc", "", false);
  assert!(!ns.in_foreign(), "<svg><desc> must be an HTML integration point");
  ns.on_close("desc");
  assert!(ns.in_foreign());

  // Plain <font> stays foreign; <font color="red"> breaks out of SVG to HTML!
  ns.on_open("font", "", false);
  assert!(ns.in_foreign(), "plain <font> without color/face/size stays foreign");
  assert!(ns.would_breakout("font", " color=\"red\""));
  ns.on_open("font", " color=\"red\"", false);
  assert!(!ns.in_foreign(), "<font color=...> must break out of foreign namespace");

  // MathML text integration points (<mtext>) + <mglyph>/<malignmark> stay foreign.
  let mut mns = ForeignNsTracker::default();
  mns.on_open("math", "", false);
  assert!(mns.in_foreign());
  mns.on_open("mtext", "", false);
  assert!(!mns.in_foreign(), "<math><mtext> is a MathML text integration point");
  mns.on_open("mglyph", "", false);
  assert!(mns.in_foreign(), "<mglyph> inside <math><mtext> must re-enter foreign namespace");
  mns.on_close("mglyph");
  assert!(!mns.in_foreign());
  mns.on_close("mtext");
  assert!(mns.in_foreign());

  // MathML <annotation-xml>: text/html and application/xhtml+xml are HTML integration points; others stay foreign.
  mns.on_open("annotation-xml", " encoding=\"application/mathml+xml\"", false);
  assert!(mns.in_foreign(), "non-HTML annotation-xml must remain foreign");
  mns.on_close("annotation-xml");
  assert!(mns.in_foreign());
  mns.on_open("annotation-xml", " encoding=\"TeXt/HtMl\"", false);
  assert!(!mns.in_foreign(), "text/html annotation-xml must be an HTML integration point");
  mns.on_close("annotation-xml");
  assert!(mns.in_foreign());
  mns.on_open("annotation-xml", " encoding=\"  text/html \"", false);
  assert!(mns.in_foreign(), "padded annotation-xml encoding must remain foreign per WHATWG 13.2.6.5");
  mns.on_close("annotation-xml");
  assert!(mns.in_foreign());
  mns.on_open("annotation-xml", " encoding=\"application/xhtml+xml\"", false);
  assert!(!mns.in_foreign(), "application/xhtml+xml annotation-xml must be an HTML integration point");
  mns.on_close("annotation-xml");
  mns.on_close("math");
  assert!(!mns.in_foreign());

  // Foreign breakout tag (<div>, <p>, <table>, <br>) inside <svg> breaks out to HTML.
  for breakout_tag in ["div", "p", "table", "br", "img", "meta", "ruby"] {
    let mut t = ForeignNsTracker::default();
    t.on_open("svg", "", false);
    assert!(t.in_foreign());
    assert!(t.would_breakout(breakout_tag, ""));
    t.on_open(breakout_tag, "", false);
    assert!(!t.in_foreign(), "<svg><{breakout_tag}> must break out to HTML namespace");
  }

  // 2. Held-out OWASP mXSS payloads: verify fail-closed validation, chunk-split invariance,
  // and safe SSR rendering across raw(), FragmentResponse, NoncePolicy::PerRequest, and both streaming modes.
  // Each tuple carries `(payload, has_active_script_outside_inert_context)`.
  let mxss_payloads: &[(&str, bool)] = &[
    (r#"<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;"></style></mglyph></table></mtext></math>"#, false),
    (r#"<svg><style><img src=x onerror=alert(1)></style></svg>"#, false),
    (r#"<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>"#, false),
    (r#"<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>"#, false),
    (r#"<svg><desc><![CDATA[</desc><script>alert(1)</script>]]></desc></svg>"#, true),
    (r#"<math><annotation-xml encoding="text/html"><style><script>alert(1)</script></style></annotation-xml></math>"#, false),
    (r#"<svg><font color="red"><script>alert(1)</script></font></svg>"#, true),
    (r#"<template><img src=x onerror=alert(1)></template>"#, false),
    (r#"<noembed><img src=x onerror=alert(1)></noembed>"#, false),
    (r#"<noframes><img src=x onerror=alert(1)></noframes>"#, false),
    (r#"<iframe><img src=x onerror=alert(1)></iframe>"#, false),
  ];
  let nonce = "mxssNonce12345678";
  let nonce_attr = format!("nonce=\"{nonce}\"");
  let modes = [StreamingMode::InOrder, StreamingMode::OutOfOrder];
  for &(payload, has_active_script) in mxss_payloads {
    let whole = validate_chunked(payload, payload.len().max(1));
    assert!(!whole, "CleanHtmlValidator must fail closed (!whole) for mXSS payload `{payload}`");
    assert_eq!(validate_chunked(payload, 1), whole, "1-byte chunk invariance failed for mXSS payload `{payload}`");
    assert_eq!(validate_chunked(payload, 5), whole, "5-byte chunk invariance failed for mXSS payload `{payload}`");

    let mut raw_outputs = Vec::with_capacity(modes.len());
    for mode in modes {
      let opts = RenderOptions::default().with_streaming_mode(mode).with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest);

      // Rendering through raw() with NoncePolicy::PerRequest must never inject a nonce into an inert <script> context.
      let raw_out = render_sync(raw(payload), &opts);
      if !has_active_script {
        assert!(!raw_out.contains(&format!("<script {nonce_attr}")), "inert <script> received CSP nonce in raw() ({mode:?}) for `{payload}` -> `{raw_out}`");
      }
      raw_outputs.push(raw_out);

      // Rendering through FragmentResponse (both Text and Nodes) must never leak raw executable tags or nonces.
      let frag_text = FragmentResponse { slot_id: 0, head: Vec::new(), body: FragmentBody::Text(payload.to_owned()) };
      let frag_text_out = render_sync(frag_text.into_html().expect("fragment text into_html"), &opts);
      assert!(
        !frag_text_out.contains("<script") && !frag_text_out.contains("<img") && !frag_text_out.contains(&nonce_attr),
        "FragmentResponse::Text leaked executable tag or nonce ({mode:?}) for `{payload}` -> `{frag_text_out}`"
      );

      let frag_nodes = FragmentResponse { slot_id: 1, head: Vec::new(), body: FragmentBody::Nodes(vec![HtmlNode::element("div").child(payload), HtmlNode::element("script").child(payload)]) };
      let frag_nodes_out = render_sync(frag_nodes.into_html().expect("fragment nodes into_html"), &opts);
      assert!(
        !frag_nodes_out.contains("<script") && !frag_nodes_out.contains("<img") && !frag_nodes_out.contains(&nonce_attr),
        "FragmentResponse::Nodes leaked executable tag or nonce ({mode:?}) for `{payload}` -> `{frag_nodes_out}`"
      );

      // Rendering as escaped text must never contain raw unescaped `<script`, `<img`, or injected nonces.
      let safe_text = render_sync(h("div").text(payload), &opts);
      assert!(!safe_text.contains("<script") && !safe_text.contains("<img") && !safe_text.contains(&nonce_attr), "text escaping leaked tag or nonce ({mode:?}) for `{payload}` -> `{safe_text}`");
    }
    assert_eq!(raw_outputs[0], raw_outputs[1], "InOrder vs OutOfOrder raw() mismatch for `{payload}`");
  }
}

#[test]
fn owasp_dom_clobbering_and_sanitization_corpus() {
  // 1. DOM-clobbering IDs and names (blocked vs allowed).
  let blocked_ids = [
    "constructor", "__proto__", "prototype", "location", "document", "window", "top", "parent", "self", "frames", "eval", "Function", "cookie", "domain", "cordis", "CORDIS", "cordis-slot-1",
    "$cordis_defer", "  constructor  ", "LOCATION",
  ];
  for id in blocked_ids {
    assert!(is_blocked_fragment_id(id), "expected DOM-clobbering id `{id}` to be blocked");
  }
  for ok_id in ["main-content", "hero-section", "article_42", "nav-header", "user-profile"] {
    assert!(!is_blocked_fragment_id(ok_id), "expected safe id `{ok_id}` to be allowed");
  }

  // 2. OWASP URL scheme & protocol-relative bypass corpus.
  let unsafe_urls = [
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", "  \t\n javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "java\rscript:alert(1)", "vbscript:msgbox(1)",
    "data:text/html,<script>alert(1)</script>", "data:image/svg+xml,<svg onload=alert(1)>", "file:///etc/passwd", "blob:https://example.com/uuid", "//evil.example/xss.js", "/\\evil.example/xss.js",
    "\\/evil.example/xss.js", "\t//evil.example/xss.js",
  ];
  for u in unsafe_urls {
    assert_eq!(sanitize_url_slice(u), "about:blank", "expected unsafe URL `{u:?}` to be neutralized");
  }
  for safe in ["https://example.com/a?b=1#c", "http://localhost:3000/x", "mailto:hi@example.com", "/relative/path", "#section", "?page=2"] {
    assert_eq!(sanitize_url_slice(safe), safe, "expected safe URL `{safe}` to be preserved");
  }

  // 3. OWASP CSS injection corpus.
  let unsafe_css = [
    "background:url(javascript:alert(1))", "background:url('https://evil.example/exfil.png')", "width:expression(alert(1))", "behavior:url(xss.htc)", "-moz-binding:url(xss.xml#xss)",
    "@import 'https://evil.example/a.css'", "background:\\75\\72\\6c(https://evil.example/a.png)", "background:u\\0072l(https://evil.example/a.png)", "background:/*comment*/url(x)",
  ];
  for css in unsafe_css {
    assert!(!is_safe_css(css), "expected unsafe CSS `{css}` to be rejected");
    assert_eq!(sanitize_style_attr(css), None, "expected unsafe CSS `{css}` to sanitize to None");
  }
  assert_eq!(sanitize_style_attr("color:red;</style><script>alert(1)</script>"), None, "style attr with `<` must sanitize to None");
  assert!(is_safe_css("color: red; font-weight: 600; margin: 0 auto"));

  // 4. Srcset candidate sanitization.
  let mut srcset_out = String::new();
  visit_sanitized_srcset_attr("https://cdn.example/a.png 1x, javascript:alert(1) 2x, //evil.example/b.png 3x, /local/c.png 4x", &mut |seg: &str| {
    srcset_out.push_str(seg);
    Ok::<(), ()>(())
  })
  .unwrap();
  assert_eq!(srcset_out, "https://cdn.example/a.png 1x, about:blank 2x, about:blank 3x, /local/c.png 4x");

  // 5. FragmentResponse DOM-clobbering & attribute stripping end-to-end.
  let frag = FragmentResponse {
    slot_id: 0,
    head: Vec::new(),
    body: FragmentBody::Nodes(vec![
      HtmlNode::element("a")
        .attr("id", "constructor")
        .attr("name", "location")
        .attr("onclick", "alert(1)")
        .attr("data-cordis-s", "spoof")
        .attr("href", "javascript:alert(1)")
        .attr("style", "background:url(https://evil.example/x)")
        .attr("class", "btn")
        .child("click"),
      HtmlNode::element("script").child("alert(1)"),
      HtmlNode::element("iframe").attr("srcdoc", "<script>alert(1)</script>"),
    ]),
  };
  let rendered = render_sync(frag.into_html().unwrap(), &RenderOptions::default());
  assert!(rendered.contains("class=\"btn\""), "{rendered}");
  assert!(rendered.contains("href=\"about:blank\""), "{rendered}");
  assert!(!rendered.contains("constructor") && !rendered.contains("location") && !rendered.contains("onclick") && !rendered.contains("data-cordis-s"), "{rendered}");
  assert!(!rendered.contains("<script") && !rendered.contains("<iframe") && !rendered.contains("srcdoc") && !rendered.contains("evil.example"), "{rendered}");

  // 6. classify_attr sanity check on dangerous & special attrs.
  assert_eq!(classify_attr("ONCLICK"), cordis_ssr::AttrKind::Blocked);
  assert_eq!(classify_attr("srcdoc"), cordis_ssr::AttrKind::Blocked);
  assert_eq!(classify_attr("data-cordis-id"), cordis_ssr::AttrKind::Blocked);
  assert_eq!(classify_attr("imagesrcset"), cordis_ssr::AttrKind::Srcset);
  assert_eq!(classify_attr("xlink:href"), cordis_ssr::AttrKind::Url);
  assert_eq!(classify_attr("STYLE"), cordis_ssr::AttrKind::Style);
}

#[tokio::test]
async fn ns_stack_deep_nesting_preserves_integration_points_textarea_and_suspense_f0e15253() {
  // 1. ForeignNsTracker preserves SVG HTML integration points (<foreignObject>, <desc>, <title>) past depth 64.
  let depth = 68;
  let mut ns = ForeignNsTracker::default();
  for _ in 0..depth {
    ns.on_open("svg", "", false);
  }
  assert!(ns.in_foreign());
  for ip in ["foreignObject", "desc", "title"] {
    ns.on_open(ip, "", false);
    assert!(!ns.in_foreign(), "<{ip}> at SVG depth {depth} must enter HTML integration point");
    ns.on_close(ip);
    assert!(ns.in_foreign(), "</{ip}> at SVG depth {depth} must return to SVG foreign namespace");
  }
  for _ in 0..depth {
    ns.on_close("svg");
  }
  assert!(!ns.in_foreign() && ns.is_root(), "closing all {depth} </svg> tags must return to root");

  // 2. ForeignNsTracker preserves MathML integration points (<annotation-xml>, <mtext>) and <mglyph> past depth 64.
  let mut mns = ForeignNsTracker::default();
  for _ in 0..depth {
    mns.on_open("math", "", false);
  }
  assert!(mns.in_foreign());
  mns.on_open("annotation-xml", " encoding=\"text/html\"", false);
  assert!(!mns.in_foreign(), "<annotation-xml encoding=text/html> at MathML depth {depth} must enter HTML integration point");
  mns.on_close("annotation-xml");
  assert!(mns.in_foreign());

  mns.on_open("mtext", "", false);
  assert!(!mns.in_foreign(), "<mtext> at MathML depth {depth} must enter MathML text integration point");
  mns.on_open("mglyph", "", false);
  assert!(mns.in_foreign(), "<mglyph> inside <mtext> at depth {depth} must re-enter foreign namespace");
  mns.on_close("mtext");
  assert!(mns.in_foreign(), "closing </mtext> past <mglyph> at depth {depth} must return to <math>");
  for _ in 0..depth {
    mns.on_close("math");
  }
  assert!(!mns.in_foreign() && mns.is_root(), "closing all {depth} </math> tags must return to root");

  // 3. OOO Suspense streaming with >= 65 nested <svg>/<math> + integration points:
  //    - unclosed <textarea> must be closed before </template><script nonce=...>
  //    - stray </template> breakout tag must be escaped as &lt;/template>
  let nonce = "DeepNsNonce1234567890A";
  let nonce_attr = format!("nonce=\"{nonce}\"");
  let deep_svg = "<svg>".repeat(66);
  let deep_math = "<math>".repeat(66);

  for (label, prefix) in [
    ("svg-foreignObject", format!("{deep_svg}<foreignObject>")),
    ("svg-desc", format!("{deep_svg}<desc>")),
    ("svg-title", format!("{deep_svg}<title>")),
    ("math-annotation-xml", format!("{deep_math}<annotation-xml encoding=\"text/html\">")),
  ] {
    let payload_textarea = format!("{prefix}<textarea>user-text");
    let mut stream =
      render_stream_with_options(h("div").child(suspense("fb", async move { raw(payload_textarea) })), RenderOptions::new().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest));
    let mut out = String::new();
    while let Some(chunk) = stream.next().await {
      out.push_str(&chunk.expect("stream chunk"));
    }
    let ta_open = out.find("<textarea>user-text").expect("textarea open");
    let ta_close = out[ta_open..].find("</textarea>").map(|i| ta_open + i).unwrap_or_else(|| panic!("{label}: unclosed <textarea> must emit </textarea> before slot close:\n{out}"));
    let slot_script = out[ta_open..].find(&format!("<script {nonce_attr}")).map(|i| ta_open + i).expect("swap script");
    assert!(ta_close < slot_script, "{label}: </textarea> must appear before swap <script {nonce_attr}> so nonce cannot leak into textarea:\n{out}");

    let payload_breakout = format!("{prefix}</template><script>evil()</script>");
    let mut stream =
      render_stream_with_options(h("div").child(suspense("fb", async move { raw(payload_breakout) })), RenderOptions::new().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest));
    let mut breakout_out = String::new();
    while let Some(chunk) = stream.next().await {
      breakout_out.push_str(&chunk.expect("breakout chunk"));
    }
    assert!(breakout_out.contains("&lt;/template>"), "{label}: stray </template> at depth 66+ must be escaped:\n{breakout_out}");
  }

  // 4. Blocking SSR: unclosed <textarea> inside 66x <svg><foreignObject> must suppress nonce on following <script>,
  //    while closing </textarea> restores normal nonce injection inside <foreignObject>.
  let opts = RenderOptions::new().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest);
  let suppressed = render_to_string_with_options(fragment([raw(format!("{deep_svg}<foreignObject><textarea>")), h("script").text("inert()")]), &opts).await.expect("render suppressed");
  assert!(!suppressed.contains(&nonce_attr), "script inside <textarea> at SVG depth 66+ must NOT receive CSP nonce:\n{suppressed}");

  let restored = render_to_string_with_options(fragment([raw(format!("{deep_svg}<foreignObject><textarea>ok</textarea>")), h("script").text("active()")]), &opts).await.expect("render restored");
  assert!(restored.contains(&format!("<script {nonce_attr}>active()</script>")), "script after </textarea> inside <foreignObject> at depth 66+ must receive CSP nonce:\n{restored}");
}

#[tokio::test]
async fn fixed_stack_deep_template_nesting_restores_ns_and_protects_nonce_cd92e958() {
  // 1. ForeignNsTracker with 20 nested <template> tags (>= 18) + unclosed <svg> inside deepest <template>.
  let depth = 20;
  let mut tr = ForeignNsTracker::default();
  for _ in 0..depth {
    tr.on_open("template", "", false);
  }
  let saved_at_20 = tr.clone();
  tr.on_open("svg", "", false);
  assert!(tr.in_foreign());
  tr.on_close("template");
  assert!(!tr.in_foreign(), "closing 20th </template> after unclosed <svg> must restore HTML namespace");

  // Verify Clone snapshot taken past spill capacity (16) remains intact after subsequent mutations.
  tr.on_open("template", "", false);
  tr.on_open("svg", "", false);
  assert!(tr.in_foreign());
  tr = saved_at_20;
  assert!(!tr.in_foreign(), "restoring Clone snapshot at 20 templates must restore non-foreign state");
  for _ in 0..depth {
    tr.on_close("template");
  }
  assert!(!tr.in_foreign() && tr.is_root(), "closing all {depth} </template> tags must return to root");

  // 2. Foreign <script> and foreign <template> nesting past inline capacity 16 inside <svg>.
  let mut ftr = ForeignNsTracker::default();
  ftr.on_open("svg", "", false);
  for _ in 0..20 {
    ftr.on_open("script", "", false);
  }
  assert!(ftr.suppresses_nonce());
  for _ in 0..19 {
    ftr.on_close("script");
    assert!(ftr.suppresses_nonce(), "19 closes out of 20 nested foreign <script> must still suppress nonce");
  }
  ftr.on_close("script");
  assert!(!ftr.suppresses_nonce() && ftr.in_foreign(), "20th </script> must end foreign raw suppression while staying in <svg>");
  ftr.on_close("svg");
  assert!(ftr.is_root());

  // 3. End-to-end SSR (blocking + OOO Suspense): 20 nested <template> tags with unclosed <svg> inside the 20th,
  //    followed by </template> and <textarea> with CSP nonce.
  let nonce = "TmplDeepNonce123456789";
  let nonce_attr = format!("nonce=\"{nonce}\"");
  let open_20 = "<template>".repeat(depth);
  let opts = RenderOptions::new().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest);

  let blocking_out = render_to_string_with_options(fragment([raw(format!("{open_20}<svg></template><textarea>")), h("script").text("leaked()")]), &opts).await.expect("blocking deep template");
  assert!(!blocking_out.contains(&nonce_attr), "<textarea> after closing 20th </template> must enter HTML RCDATA and suppress CSP nonce:\n{blocking_out}");

  let ooo_foreign_close = format!("{open_20}<svg></template><textarea>inside-ta");
  let mut stream = render_stream_with_options(h("div").child(suspense("fb", async move { raw(ooo_foreign_close) })), opts.clone());
  let mut ooo_foreign_out = String::new();
  while let Some(chunk) = stream.next().await {
    ooo_foreign_out.push_str(&chunk.expect("ooo deep template foreign chunk"));
  }
  assert!(ooo_foreign_out.contains("<svg>&lt;/template>"), "OOO slot must conservatively escape </template> inside foreign <svg>:\n{ooo_foreign_out}");

  let ooo_payload = format!("{open_20}<svg></svg></template><textarea>inside-ta");
  let mut stream = render_stream_with_options(h("div").child(suspense("fb", async move { raw(ooo_payload) })), opts);
  let mut ooo_out = String::new();
  while let Some(chunk) = stream.next().await {
    ooo_out.push_str(&chunk.expect("ooo deep template chunk"));
  }
  let ta_open = ooo_out.find("<textarea>inside-ta").expect("textarea open");
  let ta_close = ooo_out[ta_open..].find("</textarea>").map(|i| ta_open + i).unwrap_or_else(|| panic!("OOO slot must close <textarea> after 20th </template>:\n{ooo_out}"));
  let swap_script = ooo_out[ta_open..].find(&format!("<script {nonce_attr}")).map(|i| ta_open + i).expect("swap script");
  assert!(ta_close < swap_script, "</textarea> must precede swap <script {nonce_attr}> in OOO slot:\n{ooo_out}");
}

#[tokio::test]
async fn foreign_template_close_unwinds_ns_and_raw_stacks_f29ef397() {
  let nonce = "ForeignTmplNonce123456";
  let nonce_attr = format!("nonce=\"{nonce}\"");
  let opts = RenderOptions::new().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest);

  // 1. `<svg><template><style></template>` + SVG `<script>`: closing foreign `</template>` must unwind `<style>`.
  let mut tr = ForeignNsTracker::default();
  tr.on_open("svg", "", false);
  tr.on_open("template", "", false);
  tr.on_open("style", "", false);
  assert!(tr.suppresses_nonce());
  tr.on_close("template");
  assert!(tr.in_foreign() && !tr.suppresses_nonce(), "closing foreign </template> must unwind inner <style>");
  tr.on_close("svg");
  assert!(tr.is_root());

  let svg_script_out = render_to_string_with_options(fragment([raw("<svg><template><style></template>"), h("script").text("ok()"), raw("</svg>")]), &opts).await.expect("render svg script");
  assert!(svg_script_out.contains(&format!("<script {nonce_attr}>ok()</script>")), "SVG <script> after <svg><template><style></template> must keep CSP3 nonce:\n{svg_script_out}");

  // 2. `<svg><template><svg></template></svg>` + `<textarea><script>`: closing foreign `</template>` must unwind inner `<svg>`.
  let mut tr2 = ForeignNsTracker::default();
  tr2.on_open("svg", "", false);
  tr2.on_open("template", "", false);
  tr2.on_open("svg", "", false);
  tr2.on_close("template");
  assert!(tr2.in_foreign());
  tr2.on_close("svg");
  assert!(!tr2.in_foreign() && tr2.is_root(), "</svg> after <svg><template><svg></template> must exit foreign namespace");

  let textarea_out =
    render_to_string_with_options(fragment([raw("<svg><template><svg></template></svg><textarea>"), h("script").text("inert()"), raw("</textarea>")]), &opts).await.expect("render textarea");
  assert!(!textarea_out.contains(&nonce_attr), "<script> inside HTML <textarea> after <svg><template><svg></template></svg> must NOT receive CSP3 nonce:\n{textarea_out}");

  // 3. Enclosing `foreign_raw` opened before `<template>` stays active after `</template>` until closed.
  let mut tr3 = ForeignNsTracker::default();
  tr3.on_open("svg", "", false);
  tr3.on_open("style", "", false);
  tr3.on_open("template", "", false);
  tr3.on_open("script", "", false);
  assert!(tr3.suppresses_nonce());
  tr3.on_close("template");
  assert!(tr3.suppresses_nonce(), "enclosing <style> opened before <template> must remain active after </template>");
  tr3.on_close("style");
  assert!(!tr3.suppresses_nonce() && tr3.in_foreign(), "closing enclosing </style> must end suppression");
  tr3.on_close("svg");
  assert!(tr3.is_root());

  // 4. Nested foreign `<template>` elements unwind independently at each level.
  let mut tr4 = ForeignNsTracker::default();
  tr4.on_open("svg", "", false);
  tr4.on_open("template", "", false);
  tr4.on_open("svg", "", false);
  tr4.on_open("template", "", false);
  tr4.on_open("style", "", false);
  assert!(tr4.suppresses_nonce());
  tr4.on_close("template");
  assert!(tr4.in_foreign() && !tr4.suppresses_nonce(), "inner </template> must unwind inner <style>");
  tr4.on_close("template");
  assert!(tr4.in_foreign(), "outer </template> must unwind inner <svg> while staying in outer <svg>");
  tr4.on_close("svg");
  assert!(!tr4.in_foreign() && tr4.is_root(), "outer </svg> must return to root HTML");

  let nested_out = render_to_string_with_options(
    fragment([raw("<svg><template><svg><template><style></template>"), h("script").text("inner()"), raw("</template></svg><textarea>"), h("script").text("inert()"), raw("</textarea>")]),
    &opts,
  )
  .await
  .expect("render nested foreign templates");
  assert!(nested_out.contains(&format!("<script {nonce_attr}>inner()</script>")), "script after inner </template> must receive CSP3 nonce:\n{nested_out}");
  assert_eq!(nested_out.matches(&nonce_attr).count(), 1, "only the SVG script must receive CSP3 nonce, not textarea script:\n{nested_out}");

  // 5. Standard HTML `<template>` handling remains preserved.
  let html_tmpl_out =
    render_to_string_with_options(fragment([raw("<template><svg></template><textarea>"), h("script").text("inert()"), raw("</textarea>")]), &opts).await.expect("render html template");
  assert!(!html_tmpl_out.contains(&nonce_attr), "HTML </template> must still unwind unclosed <svg>:\n{html_tmpl_out}");
}

#[test]
fn foreign_ns_tracker_deep_nesting_clone_and_reclaim_52cfd99a() {
  // Repeated passes with >16 <template> tags at varying <svg> depths (including >64 inline NS cap)
  // verify deterministic per-instance VecNsScope cleanup and exact namespace parity across clones.
  for pass in 0..200usize {
    let svg_depth = 1 + (pass % 70);
    let tmpl_depth = 18 + (pass % 10);
    let mut tr = ForeignNsTracker::default();
    for _ in 0..svg_depth {
      tr.on_open("svg", "", false);
    }
    for i in 0..tmpl_depth {
      tr.on_open("template", "", false);
      if i % 3 == 0 {
        tr.on_open("svg", "", false);
      }
      if i % 5 == 0 {
        tr.on_open("style", "", false);
      }
    }
    assert!(tr.in_foreign());
    assert!(tr.suppresses_nonce());

    // Clone snapshot, mutate original to root, and verify clone retained exact state.
    let mut snap = tr.clone();
    tr.reset();
    assert!(tr.is_root() && !tr.in_foreign() && !tr.suppresses_nonce());
    assert!(snap.in_foreign() && snap.suppresses_nonce());

    for _ in 0..tmpl_depth {
      snap.on_close("template");
    }
    assert!(snap.in_foreign() && !snap.suppresses_nonce(), "closing all {tmpl_depth} foreign templates must unwind inner <style>/<svg>");
    for _ in 0..svg_depth {
      snap.on_close("svg");
    }
    assert!(snap.is_root() && !snap.in_foreign(), "closing all {svg_depth} outer <svg> tags must return to root");
  }
}
