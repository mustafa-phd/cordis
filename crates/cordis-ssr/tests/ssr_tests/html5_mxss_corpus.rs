use cordis_ssr::{
  __internal::{CleanHtmlValidator, ForeignNsTracker, decode_entities, decode_entities_strict, find_raw_tag_close, scan_markup_decl_in},
  FragmentBody, FragmentResponse, HtmlNode, IntoHtml, NoncePolicy, RenderOptions, StreamingMode, classify_attr, h, is_blocked_fragment_id, is_safe_css, raw, render_to_string_with_options,
  sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr,
};
use futures_util::FutureExt;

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
