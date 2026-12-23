use std::borrow::Cow;

use cordis_ssr::{
  escape_attr, escape_script_json, escape_style, escape_template, escape_text, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, sanitize_srcset_attr, sanitize_url_attr,
  write_escaped_attr, write_escaped_script_json, write_escaped_style, write_escaped_template, write_escaped_text,
};

#[test]
fn attr_classifiers_match_case_insensitively() {
  for url_attr in ["href", "HREF", "src", "SrC", "action", "ACTION", "formaction", "FormAction", "poster", "POSTER", "cite", "CITE", "data", "DATA", "xlink:href", "XLINK:HREF"] {
    assert!(is_url_attr(url_attr), "{url_attr} must be a URL attr");
  }
  for non_url in ["class", "id", "srcset", "srcdoc", "data-href", "onclick", ""] {
    assert!(!is_url_attr(non_url), "{non_url} must not be a URL attr");
  }

  for ev in ["onclick", "ONERROR", "OnMouseOver", "onx"] {
    assert!(is_event_handler_attr(ev), "{ev} must be an event handler");
  }
  for non_ev in ["", "o", "on", "ON", "class", "data-onclick"] {
    assert!(!is_event_handler_attr(non_ev), "{non_ev} must not be an event handler");
  }

  for sd in ["srcdoc", "SRCDOC", "SrCdOc"] {
    assert!(is_srcdoc_attr(sd), "{sd} must be srcdoc");
  }
  assert!(!is_srcdoc_attr("src"));
  assert!(!is_srcdoc_attr("srcset"));

  for ss in ["srcset", "SRCSET", "SrCsEt"] {
    assert!(is_srcset_attr(ss), "{ss} must be srcset");
  }
  assert!(!is_srcset_attr("src"));
  assert!(!is_srcset_attr("srcdoc"));
}

#[test]
fn sanitize_url_attr_allows_relative_and_safe_schemes_zero_alloc() {
  for safe in [
    "", "/relative/path", "/path/with:colon", "./this:that", "?query=http://example.com", "#section:1", "page.html", "http://example.com", "HTTP://example.com/a?b=1", "https://example.com/path",
    "HtTpS://example.com", "mailto:user@example.com", "MAILTO:USER@EXAMPLE.COM", "tel:+15551234567", "TeL:911",
  ] {
    let res = sanitize_url_attr(safe);
    assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for {safe}");
    assert_eq!(res.as_ref(), safe);
  }

  // Strips leading ASCII whitespace and control characters <= 0x20
  let padded = " \t\n\r\x00\x1fhttps://example.com/ok";
  let res = sanitize_url_attr(padded);
  assert!(matches!(res, Cow::Borrowed(_)));
  assert_eq!(res.as_ref(), "https://example.com/ok");

  let padded_rel = "  \x01/dashboard";
  let res_rel = sanitize_url_attr(padded_rel);
  assert!(matches!(res_rel, Cow::Borrowed(_)));
  assert_eq!(res_rel.as_ref(), "/dashboard");
}

#[test]
fn sanitize_url_attr_blocks_disallowed_and_obfuscated_schemes() {
  for unsafe_url in [
    "javascript:alert(1)", "JAVASCRIPT:alert(1)", "JaVaScRiPt:alert(1)", "  \t\n\x00javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "java\rscript:alert(1)",
    "vbscript:msgbox(1)", "VBSCRIPT:msgbox(1)", "data:text/html,<script>alert(1)</script>", "DATA:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "blob:https://example.com/123", ":alert(1)",
  ] {
    let res = sanitize_url_attr(unsafe_url);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert_eq!(res.as_ref(), "about:blank", "expected about:blank for {unsafe_url:?}");
  }
}

#[test]
fn sanitize_url_attr_and_srcset_block_protocol_relative_urls() {
  for protocol_relative in ["//evil.com/x", "///evil.com/x", "//", "  \t\n\x00//evil.com/x", r"\\evil.com/x", r"/\evil.com/x", r"\/evil.com/x", "/\t/evil.com/x", "/\n/evil.com/x", "/\r/evil.com/x"] {
    let res = sanitize_url_attr(protocol_relative);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert_eq!(res.as_ref(), "about:blank", "expected about:blank for protocol-relative URL {protocol_relative:?}");
  }

  // Single-slash root-relative paths and query/fragment values containing `//` remain allowed.
  for safe in ["/", "/path/to/page", "?next=//evil.com", "#//section"] {
    let res = sanitize_url_attr(safe);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert_eq!(res.as_ref(), safe);
  }

  assert_eq!(sanitize_srcset_attr("//evil.com/a.png 1x, /ok.png 2x, /\\evil.com/b.png 3x").as_ref(), "about:blank 1x, /ok.png 2x, about:blank 3x");
}

#[test]
fn sanitize_srcset_attr_allows_safe_candidates_zero_alloc_and_preserves_descriptors() {
  for safe in [
    "", "https://example.com/img.png", "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x", "http://cdn.example.com/small.jpg 480w, https://cdn.example.com/large.jpg 1024w",
    "/images/logo.png 1x, ./images/logo@2x.png 2x, logo@3x.png 3x",
    "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w", "/a.png, /b.png",
  ] {
    let res = sanitize_srcset_attr(safe);
    assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for safe srcset {safe:?}");
    assert_eq!(res.as_ref(), safe);
  }
}

#[test]
fn sanitize_srcset_attr_neutralizes_disallowed_schemes_across_candidates() {
  let cases = [
    ("javascript:alert(1)", "about:blank"),
    ("JAVASCRIPT:alert(1) 1x", "about:blank 1x"),
    ("javascript:alert(1) 1x, https://example.com/ok.png 2x", "about:blank 1x, https://example.com/ok.png 2x"),
    ("https://example.com/ok.png 480w, vbscript:msgbox(1) 800w", "https://example.com/ok.png 480w, about:blank 800w"),
    ("data:text/html,<script>alert(1)</script> 1x, /safe.png 2x", "about:blank 1x, /safe.png 2x"),
    ("DATA:image/svg+xml;base64,PHN2Zz4= 1x, JaVaScRiPt:evil() 2x", "about:blank 1x, about:blank 2x"),
    ("https://example.com/a.png, javascript:alert(1)", "https://example.com/a.png, about:blank"),
    ("javascript:alert(1), https://example.com/a.png 2x", "about:blank, https://example.com/a.png 2x"),
    ("  \x00javascript:alert(1) 1x, /ok.png 2x", "  about:blank 1x, /ok.png 2x"),
  ];

  for (input, expected) in cases {
    let res = sanitize_srcset_attr(input);
    assert_eq!(res.as_ref(), expected, "unexpected sanitization for srcset {input:?}");
  }
}

#[test]
fn sanitize_srcset_attr_tracks_whatwg_in_parens_descriptors_and_trailing_commas() {
  // Parenthesized comma-slash smuggling for data:, javascript:, and protocol-relative // URLs.
  let smuggled = [
    ("/a.png (1,2/3),data:image/svg+xml,<svg/> 2x", "/a.png (1,2/3),about:blank 2x"),
    ("/a.png (1,2/3), javascript:alert(1) 2x", "/a.png (1,2/3), about:blank 2x"),
    ("/a.png (1,2/3), //evil.com/x.png 2x", "/a.png (1,2/3), about:blank 2x"),
    ("/a.png (1,2/3), /\\evil.com/x.png 2x", "/a.png (1,2/3), about:blank 2x"),
    // Nested ((...) exits `in parens` on the very first `)` per WHATWG 4.8.4.2.1.
    ("/a.png ((1,2/3), javascript:alert(1))", "/a.png ((1,2/3), about:blank"),
    ("/a.png ((1), data:text/html,<svg/>)", "/a.png ((1), about:blank"),
    ("/a.png ((1,2/3)), //evil.com/x.png 2x", "/a.png ((1,2/3)), about:blank 2x"),
    // Multiple parenthesized groups before candidate separator.
    ("/a.png (1,2/3) (4,5/6), javascript:alert(1) 2x", "/a.png (1,2/3) (4,5/6), about:blank 2x"),
    ("/a.png (1,2/3) (4,5/6), data:text/html,x 2x, /ok.png (7,8/9), //evil.com/y.png 3x", "/a.png (1,2/3) (4,5/6), about:blank 2x, /ok.png (7,8/9), about:blank 3x"),
    // Unclosed `(` consumes to EOF; unsafe first candidate is still neutralized.
    ("javascript:alert(1) (1,2, /ok.png", "about:blank (1,2, /ok.png"),
    // Repeated trailing commas on candidate URLs preserve exact comma slices.
    ("javascript:alert(1),,, /ok.png 2x", "about:blank,,, /ok.png 2x"),
    ("/ok.png,,, javascript:alert(1),, //evil.com/x.png,,,", "/ok.png,,, about:blank,, about:blank,,,"),
    ("data:text/html,x,,", "about:blank,,"),
  ];

  for (input, expected) in smuggled {
    let res = sanitize_srcset_attr(input);
    assert_eq!(res.as_ref(), expected, "unexpected sanitization for srcset {input:?}");
  }

  // Safe inputs with parenthesized descriptors, unclosed `(`, and repeated trailing commas remain Cow::Borrowed.
  for safe in ["/a.png (1,2/3), /b.png 2x", "/a.png (1,2) (3,4), https://cdn.example.com/b.png 2x", "/a.png (1,2, javascript:alert(1)", "/a.png ((1,2/3), /b.png 2x", "/a.png,,, /b.png,,", ",,,"] {
    let res = sanitize_srcset_attr(safe);
    assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for safe srcset {safe:?}");
    assert_eq!(res.as_ref(), safe);
  }
}

#[test]
fn write_escaped_helpers_match_cow_escapers_across_all_contexts() {
  let samples = [
    "", "plain text 12345", "café 🚀 日本語", "a & b < c > d \"e\" 'f'", "<script>alert('xss')</script>", "body { color: red; } </style></STYLE><script>",
    "<div></template><span></TeMpLaTe ></span></template", "{\"html\":\"</script>&<>\",\"sep\":\"\u{2028}\u{2029}\",\"utf8\":\"é<\u{2028}>\"}",
  ];

  for s in samples {
    let mut buf = String::from("prefix:");
    write_escaped_text(s, &mut buf);
    assert_eq!(buf, format!("prefix:{}", escape_text(s)));

    buf.clear();
    buf.push_str("prefix:");
    write_escaped_attr(s, &mut buf);
    assert_eq!(buf, format!("prefix:{}", escape_attr(s)));

    buf.clear();
    buf.push_str("prefix:");
    write_escaped_style(s, &mut buf);
    assert_eq!(buf, format!("prefix:{}", escape_style(s)));

    buf.clear();
    buf.push_str("prefix:");
    write_escaped_template(s, &mut buf);
    assert_eq!(buf, format!("prefix:{}", escape_template(s)));

    buf.clear();
    buf.push_str("prefix:");
    write_escaped_script_json(s, &mut buf);
    assert_eq!(buf, format!("prefix:{}", escape_script_json(s)));
  }
}

#[test]
fn simd_escape_text_and_attr_edge_cases_and_lane_boundaries() {
  // Empty and long clean strings across 16/32/64-byte SIMD lanes stay Cow::Borrowed.
  for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 256, 1024] {
    let clean = "a".repeat(len);
    let t = escape_text(&clean);
    assert!(matches!(t, Cow::Borrowed(_)), "text allocated for len={len}");
    assert_eq!(t.as_ref(), clean);

    let a = escape_attr(&clean);
    assert!(matches!(a, Cow::Borrowed(_)), "attr allocated for len={len}");
    assert_eq!(a.as_ref(), clean);
  }

  // Quotes in text must NOT trigger allocation (only &, <, > are escaped in text).
  let quotes_only = format!("{}\"'{}", "x".repeat(40), "y".repeat(40));
  assert!(matches!(escape_text(&quotes_only), Cow::Borrowed(_)));
  assert_eq!(escape_attr(&quotes_only).as_ref(), format!("{}&quot;&#39;{}", "x".repeat(40), "y".repeat(40)));

  // Special bytes at every SIMD lane boundary offset.
  let total = 96;
  for pos in [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, total - 1] {
    for &(ch, expected) in &[('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;")] {
      let mut input = "z".repeat(total);
      input.replace_range(pos..pos + 1, &ch.to_string());
      let want = format!("{}{}{}", "z".repeat(pos), expected, "z".repeat(total - pos - 1));
      assert_eq!(escape_text(&input).as_ref(), want);
      let mut buf = String::new();
      write_escaped_text(&input, &mut buf);
      assert_eq!(buf, want);
    }
    for &(ch, expected) in &[('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;"), ('"', "&quot;"), ('\'', "&#39;")] {
      let mut input = "z".repeat(total);
      input.replace_range(pos..pos + 1, &ch.to_string());
      let want = format!("{}{}{}", "z".repeat(pos), expected, "z".repeat(total - pos - 1));
      assert_eq!(escape_attr(&input).as_ref(), want);
      let mut buf = String::new();
      write_escaped_attr(&input, &mut buf);
      assert_eq!(buf, want);
    }
  }

  // Adjacent specials and ordering between quotes (", ') and angle/amp (&, <, >) across lanes.
  assert_eq!(escape_text("&&<<>>").as_ref(), "&amp;&amp;&lt;&lt;&gt;&gt;");
  assert_eq!(escape_attr("\"'&<>'\"&").as_ref(), "&quot;&#39;&amp;&lt;&gt;&#39;&quot;&amp;");
  let quote_before_lt = format!("{}\"{}<{}", "a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_eq!(escape_attr(&quote_before_lt).as_ref(), format!("{}&quot;{}&lt;{}", "a".repeat(35), "b".repeat(35), "c".repeat(35)));
  let lt_before_quote = format!("{}<{}'{}", "a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_eq!(escape_attr(&lt_before_quote).as_ref(), format!("{}&lt;{}&#39;{}", "a".repeat(35), "b".repeat(35), "c".repeat(35)));

  // Multi-byte UTF-8 interleaved with specials across >64B buffers.
  let utf8 = format!("{}日本語<&>🚀\"'é{}", "α".repeat(30), "Ω".repeat(30));
  let want_text = format!("{}日本語&lt;&amp;&gt;🚀\"'é{}", "α".repeat(30), "Ω".repeat(30));
  let want_attr = format!("{}日本語&lt;&amp;&gt;🚀&quot;&#39;é{}", "α".repeat(30), "Ω".repeat(30));
  assert_eq!(escape_text(&utf8).as_ref(), want_text);
  assert_eq!(escape_attr(&utf8).as_ref(), want_attr);
  let mut out = String::new();
  write_escaped_text(&utf8, &mut out);
  assert_eq!(out, want_text);
  out.clear();
  write_escaped_attr(&utf8, &mut out);
  assert_eq!(out, want_attr);
}

#[test]
fn shared_html_scanning_helpers_handle_tags_attrs_comments_and_raw_close() {
  use cordis_ssr::{find_raw_tag_close, scan_close_tag, scan_html_attr, scan_html_comment, scan_markup_decl, scan_tag_open};

  // scan_tag_open skips '>' inside single and double quoted attribute values
  assert_eq!(scan_tag_open("div data-x=\"a>b\" title='c/>d'>rest"), Some(("div data-x=\"a>b\" title='c/>d'", "rest", false)));
  assert_eq!(scan_tag_open("img src=\"x\" />tail"), Some(("img src=\"x\" ", "tail", true)));
  assert_eq!(scan_tag_open("div unclosed=\"x"), None);

  // scan_html_comment & scan_markup_decl
  assert_eq!(scan_html_comment("<!-- hello -->after"), Some(14));
  assert_eq!(scan_html_comment("<!-- unclosed"), None);
  assert_eq!(scan_markup_decl("<!DOCTYPE html>rest"), Some(15));
  assert_eq!(scan_markup_decl("<![CDATA[a>b]]>rest"), Some(15));
  assert_eq!(scan_markup_decl("<!unclosed"), None);

  // scan_close_tag & find_raw_tag_close
  assert_eq!(scan_close_tag("</STYLE \t>rest", "style"), Some(10));
  assert_eq!(scan_close_tag("</stylex>", "style"), None);
  assert_eq!(find_raw_tag_close("body { color: red; } </style >after", "style"), Some((21, 30)));
  assert_eq!(find_raw_tag_close("body { content: '</div'; }", "style"), None);

  // scan_html_attr
  let mut attrs = Vec::new();
  let mut s = " class=\"a b\" disabled data-id='42' is:global";
  while let Some((k, v, rest)) = scan_html_attr(s) {
    attrs.push((k, v));
    s = rest;
  }
  assert_eq!(attrs, vec![("class", Some("a b")), ("disabled", None), ("data-id", Some("42")), ("is:global", None)]);
}

#[test]
fn escape_template_tracks_nesting_boundaries_comments_and_raw_text_elements() {
  // Balanced nested <template>, deeply nested <template>, custom <template-box>, and
  // </template> inside comments, <script>, <style>, <textarea>, <title>, and quoted attrs
  // must stay unescaped and zero-allocation (Cow::Borrowed).
  for preserved in [
    "<template id=\"card\"><div>hi</div></template>", "<template><a><template><b><template>c</template></b></template></a></template>", "<template-box>ok</template-box>",
    "<TEMPLATE-ITEM data-x=\"1\">ok</TEMPLATE-ITEM>", "<!-- </template> --><p>after</p>", "<script>const s = \"</template>\";</script>", "<style>/* </template> */ .a { color: red; }</style>",
    "<textarea></template></textarea>", "<title></template></title>", "<div data-x=\"</template>\" title='</template>'>ok</div>",
    "<template><!-- </template> --><script>var x='</template>';</script><style>/*</template>*/</style>ok</template>",
  ] {
    let res = escape_template(preserved);
    assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for {preserved:?}");
    assert_eq!(res.as_ref(), preserved);
    let mut buf = String::new();
    write_escaped_template(preserved, &mut buf);
    assert_eq!(buf, preserved);
  }

  // Unmatched closing </template> at depth 0 is escaped, while balanced inner pair stays intact.
  assert_eq!(escape_template("<template>ok</template></template>").as_ref(), "<template>ok</template>&lt;/template>");
  assert_eq!(escape_template("<template-box>ok</template-box></template>").as_ref(), "<template-box>ok</template-box>&lt;/template>");
  assert_eq!(escape_template("<!--></template>").as_ref(), "<!-->&lt;/template>");
}

#[test]
fn escape_template_blocks_html5_parser_differential_breakouts() {
  use cordis_ssr::{find_raw_tag_close, scan_close_tag, scan_html_comment};

  // 1. Bang-terminated comments (`--!>`) and abruptly-closed comments (`<!-->`, `<!--->`)
  assert_eq!(scan_html_comment("<!-- x --!>after"), Some(11));
  assert_eq!(scan_html_comment("<!-->after"), Some(5));
  assert_eq!(scan_html_comment("<!--->after"), Some(6));
  for payload in [
    "<!-- x --!></template><script>alert(1)</script><!-- -->", "<!-- --!></template><img src=x onerror=alert(1)>", "<!--></template><script>alert(1)</script>",
    "<!---></template><script>alert(1)</script>",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }

  // 2. Bogus comments & CDATA declarations outside foreign content terminate at first `>`
  for payload in
    ["<![CDATA[></template><script>alert(1)</script>]]>", "<![cdata[a></template>]]>", "<!foo></template><script>alert(1)</script>", "<?xml version=\"1.0\"?></template><script>alert(1)</script>"]
  {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }

  // 3. Raw-text end tags with attributes, slashes, whitespace, or unquoted quotes before `>`
  assert_eq!(scan_close_tag("</script foo=\"bar\">rest", "script"), Some(19));
  assert_eq!(scan_close_tag("</script/>rest", "script"), Some(10));
  assert_eq!(scan_close_tag("</style/x>rest", "style"), Some(10));
  assert_eq!(find_raw_tag_close("x</textarea a=b>tail", "textarea"), Some((1, 16)));
  for payload in [
    "<script></script foo=\"bar\"></template><script>alert(1)</script></script>", "<script></script/></template><script>alert(1)</script></script>",
    "<script></script/x></template><script>alert(1)</script></script>", "<script></script a=x\"y></template><script>alert(1)</script>\"",
    "<style></style foo=1></template><img src=x onerror=alert(1)></style>", "<textarea></textarea/x></template><script>alert(1)</script></textarea>",
    "<title></title attr=\"1\"></template><script>alert(1)</script></title>", "<div a=x\"y></template><script>alert(1)</script>\"",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }

  // 4. Omitted raw-text tags and unclosed comments/declarations/raw-text early-exit fallback
  for payload in [
    "<xmp><template></xmp></template><script>alert(1)</script>", "<iframe><template></iframe></template><script>alert(1)</script>",
    "<noembed><template></noembed></template><script>alert(1)</script>", "<noframes><template></noframes></template><script>alert(1)</script>",
    "<noscript><template></noscript></template><script>alert(1)</script>", "<noscript></template></noscript>", "<plaintext><template></template><script>alert(1)</script>",
    "<!-- unclosed </template><script>alert(1)</script>", "<!-- unclosed <template></template><script>alert(1)</script>", "<!unclosed </template", "<?unclosed </template",
    "<!unclosed ></template><script>alert(1)</script>", "<?unclosed ></template><script>alert(1)</script>", "<script>unclosed </template><img src=x onerror=alert(1)>",
    "<style>unclosed <template></template><img src=x onerror=alert(1)>",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
}

#[test]
fn escape_template_blocks_foreign_content_svg_and_math_breakouts() {
  // Foreign <style>, <title>, self-closing <template/>, unclosed foreign <template>,
  // foreign CDATA smuggling, and integration-point edge cases must never leave an
  // unescaped </template> that can close the outer streaming slot envelope.
  for payload in [
    "<svg><style></template><script>alert(1)</script></style></svg>", "<svg><title></template><script>alert(1)</script></title></svg>",
    "<math><style></template><script>alert(1)</script></style></math>", "<svg><template/></svg></template><script>alert(1)</script>",
    "<svg><g><template></g></svg></template><script>alert(1)</script>", "<svg><g><foreignObject></g><template></svg></template><script>alert(1)</script>",
    "<svg><![CDATA[</svg><template>]]></svg></template><script>alert(1)</script>", "<svg><foreignObject><div><![CDATA[></template><script>alert(1)</script>]]></foreignObject></svg>",
    "<math><annotation-xml><template></annotation-xml></math></template><script>alert(1)</script>", "<math><mtext><mglyph><template></mglyph></mtext></math></template><script>alert(1)</script>",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }

  // HTML integration points and foreign breakout tags preserve balanced inner HTML <template>
  // while still escaping any trailing unmatched </template>.
  assert_eq!(
    escape_template("<svg><foreignObject><template></template></foreignObject></svg></template><script>alert(1)</script>").as_ref(),
    "<svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script>"
  );
  assert_eq!(
    escape_template("<math><mtext><template></template></mtext></math></template><script>alert(1)</script>").as_ref(),
    "<math><mtext><template></template></mtext></math>&lt;/template><script>alert(1)</script>"
  );
  assert_eq!(
    escape_template("<math><annotation-xml encoding=\"text/html\"><template></template></annotation-xml></math></template>").as_ref(),
    "<math><annotation-xml encoding=\"text/html\"><template></template></annotation-xml></math>&lt;/template>"
  );
  assert_eq!(escape_template("<svg><p><template></template></svg></template>").as_ref(), "<svg><p><template></template></svg>&lt;/template>");
  assert_eq!(escape_template("<svg><font color=\"red\"><template></template></svg></template>").as_ref(), "<svg><font color=\"red\"><template></template></svg>&lt;/template>");
  assert_eq!(escape_template("<template><svg><style></template></style></svg></template>").as_ref(), "<template><svg><style>&lt;/template></style></svg></template>");

  // Balanced HTML <template> inside SVG <foreignObject> stays zero-allocation (Cow::Borrowed).
  let balanced = "<svg><foreignObject><template><p>ok</p></template></foreignObject></svg>";
  let res = escape_template(balanced);
  assert!(matches!(res, Cow::Borrowed(_)));
  assert_eq!(res.as_ref(), balanced);
}

#[test]
fn escape_template_stays_linear_on_adversarial_unclosed_constructs() {
  // 96 KB+ adversarial inputs that previously triggered O(N^2) suffix rescanning.
  let unclosed_divs = "<div ".repeat(20_000);
  let unclosed_svgs = "<svg ".repeat(20_000);
  let unclosed_quotes = "<div a=\"".repeat(13_000);
  let unclosed_comments = "<!-- ".repeat(20_000);
  let bang_comments = "<!-- --!>".repeat(12_000);
  let unclosed_bogus = "<! ".repeat(35_000);
  let unclosed_cdata = format!("<svg>{}", "<![CDATA[".repeat(12_000));
  let unclosed_script = format!("<script>{}", "</script ".repeat(12_000));
  let unclosed_noscript = format!("<noscript>{}", "</noscript ".repeat(10_000));

  let unclosed_divs_with_close = format!("{unclosed_divs}</template");
  let unclosed_svgs_with_close = format!("{unclosed_svgs}</template");
  let unclosed_quote_with_gt_close = format!("{unclosed_divs}a=\"></template>");
  let unclosed_comments_with_close = format!("{unclosed_comments}</template>");
  let bang_comments_with_close = format!("{bang_comments}</template>");
  let unclosed_script_with_close = format!("{unclosed_script}</template");
  let unclosed_script_gt_with_close = format!("{unclosed_script}></template>");
  let unclosed_noscript_with_close = format!("{unclosed_noscript}</template");
  let unclosed_noscript_gt_with_close = format!("{unclosed_noscript}></template>");
  let unclosed_template_prefixes = "</template ".repeat(10_000);

  #[cfg(not(target_arch = "wasm32"))]
  let start = std::time::Instant::now();

  // Inputs without </template stay zero-allocation Cow::Borrowed.
  for clean in [&unclosed_divs, &unclosed_svgs, &unclosed_quotes, &unclosed_comments, &bang_comments, &unclosed_bogus, &unclosed_cdata, &unclosed_script, &unclosed_noscript] {
    assert!(clean.len() >= 96 * 1024);
    let esc = escape_template(clean);
    assert!(matches!(esc, Cow::Borrowed(_)));
    assert_eq!(esc.as_ref(), clean.as_str());
    let mut buf = String::new();
    write_escaped_template(clean, &mut buf);
    assert_eq!(buf, *clean);
  }

  // Inputs with trailing or repeated </template breakouts escape every occurrence accurately.
  for (payload, expected) in [
    (&unclosed_divs_with_close, format!("{unclosed_divs}&lt;/template")),
    (&unclosed_svgs_with_close, format!("{unclosed_svgs}&lt;/template")),
    (&unclosed_quote_with_gt_close, format!("{unclosed_divs}a=\">&lt;/template>")),
    (&unclosed_comments_with_close, format!("{unclosed_comments}&lt;/template>")),
    (&bang_comments_with_close, format!("{bang_comments}&lt;/template>")),
    (&unclosed_script_with_close, format!("{unclosed_script}&lt;/template")),
    (&unclosed_script_gt_with_close, format!("{unclosed_script}>&lt;/template>")),
    (&unclosed_noscript_with_close, format!("{unclosed_noscript}&lt;/template")),
    (&unclosed_noscript_gt_with_close, format!("{unclosed_noscript}>&lt;/template>")),
  ] {
    assert!(payload.len() >= 96 * 1024);
    let esc = escape_template(payload);
    assert!(matches!(esc, Cow::Owned(_)));
    assert_eq!(esc.as_ref(), expected);
    assert!(!esc.to_ascii_lowercase().contains("</template"));
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, expected);
  }

  let escaped_prefixes = escape_template(&unclosed_template_prefixes);
  assert_eq!(escaped_prefixes.as_ref(), "&lt;/template ".repeat(10_000));
  assert!(!escaped_prefixes.to_ascii_lowercase().contains("</template"));

  #[cfg(not(target_arch = "wasm32"))]
  assert!(start.elapsed() < std::time::Duration::from_secs(2), "adversarial 96KB+ template escaping took {:?} (expected linear time)", start.elapsed());
}

#[test]
fn escape_template_blocks_five_html5_parser_differentials() {
  use cordis_ssr::{find_raw_tag_close, sanitize_html_fragment, scan_close_tag, scan_markup_decl, scan_tag_open};

  // 1. Whitespace after `</` is an HTML5 bogus comment, NOT a closing tag.
  assert_eq!(scan_close_tag("</ style>", "style"), None);
  assert_eq!(scan_close_tag("</\tstyle>", "style"), None);
  assert_eq!(scan_close_tag("</\nscript>", "script"), None);
  assert_eq!(scan_close_tag("</style >", "style"), Some(9));
  assert_eq!(find_raw_tag_close("a </ style> b </style>after", "style"), Some((14, 22)));
  assert_eq!(find_raw_tag_close("a </ style> b", "style"), None);
  for payload in [
    "<style></ style><template></style></template><script>alert(1)</script>", "<script></ script><template></script></template><script>alert(1)</script>",
    "<textarea></ textarea><template></textarea></template>", "<title></\ttitle><template></title></template>",
  ] {
    let esc = escape_template(payload);
    assert!(esc.ends_with("&lt;/template><script>alert(1)</script>") || esc.ends_with("&lt;/template>"), "failed for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
  let valid_style = "<style>body { color: red; } /* </ style> */</style>";
  assert!(matches!(escape_template(valid_style), Cow::Borrowed(_)));

  // 2. Leading or repeated `=` must NOT enter quoted attribute scanning.
  assert_eq!(scan_tag_open("div =\"></template>\">"), Some(("div =\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div a==\"></template>\">"), Some(("div a==\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div = \"></template>\">"), Some(("div = \"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div=\"></template>\">"), Some(("div=\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div a = \"x>y\" b = 'p>q'>rest"), Some(("div a = \"x>y\" b = 'p>q'", "rest", false)));
  for payload in [
    "<div =\"></template>\">", "<div =\"></template><script>alert(1)</script>\">", "<div a==\"></template>\">", "<div a==\"></template><script>alert(1)</script>\">", "<div = \"></template>\">",
    "<div=\"></template>\">", "<div a='1' =\"></template>\">", "<div a=\"1\"= \"></template>\">",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
  let valid_spaced_attr = "<div a = \"></template>\" b = '></template>'>ok</div>";
  assert!(matches!(escape_template(valid_spaced_attr), Cow::Borrowed(_)));

  // 3. HTML5 `<script>` escaped (`<!--`) and double-escaped (`<!--<script`) comment states.
  for payload in [
    "<script><!--<script></script><template>--></script></template>", "<script><!--<SCRIPT></SCRIPT><template>--></script></template>",
    "<script><!--<script ></script ><template>--></script></template>", "<script><!--<script/></script/><template>--></script></template>", "<script><!--<script></script></template>",
    "<script><!--<script></template>", "<script><!--<script></script>--></template>", "<script><!--><script></script></template>", "<script><!---><script></script></template>",
    "<script><!--<script>--></script></template>",
  ] {
    let esc = escape_template(payload);
    assert!(esc.ends_with("&lt;/template>"), "expected trailing </template> to be escaped for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
  for preserved_script in ["<script><!--<script></script></template>--></script>", "<script><!-- </template> --></script>"] {
    let esc = escape_template(preserved_script);
    assert!(matches!(esc, Cow::Borrowed(_)), "must preserve {preserved_script:?}");
    assert_eq!(esc.as_ref(), preserved_script);
  }
  assert_eq!(sanitize_html_fragment("<p>a</p><script><!--<script></script><img src=x onerror=alert(1)>--></script><p>b</p>"), "<p>a</p><p>b</p>");

  // 4. Unmatched end tags inside foreign integration points must NOT re-enable CDATA.
  for payload in [
    "<svg><foreignObject><p></div></div><![CDATA[></template><script>alert(1)</script>]]></p></foreignObject></svg>",
    "<svg><foreignObject><div></span></span><![CDATA[></template>]]></div></foreignObject></svg>", "<svg><foreignObject><div></foreignObject><![CDATA[></template>]]></svg>",
    "<math><mtext><div></span><![CDATA[></template>]]></div></mtext></math>", "<math><annotation-xml encoding=\"text/html\"><p></div><![CDATA[></template>]]></p></annotation-xml></math>",
  ] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
  // Properly closed HTML element inside foreignObject returns to SVG namespace where CDATA is valid,
  // while trailing unmatched </template> is still escaped.
  assert_eq!(
    escape_template("<svg><foreignObject><div>ok</div><![CDATA[</svg><template>]]></foreignObject></svg></template>").as_ref(),
    "<svg><foreignObject><div>ok</div><![CDATA[</svg><template>]]></foreignObject></svg>&lt;/template>"
  );
  // Bounded stack growth & linear time on deeply nested foreign integration elements + unmatched end tags.
  let deep_foreign = format!("<svg><foreignObject>{}{}<![CDATA[></template>]]></foreignObject></svg>", "<div>".repeat(5_000), "</span>".repeat(5_000));
  let deep_esc = escape_template(&deep_foreign);
  assert!(!deep_esc.to_ascii_lowercase().contains("</template"));

  // 5. Lowercase/mixed-case `<![cdata[` is NOT a CDATA section even inside foreign content.
  assert_eq!(scan_markup_decl("<![CDATA[a>b]]>rest"), Some(15));
  assert_eq!(scan_markup_decl("<![cdata[a>b]]>rest"), Some(11));
  assert_eq!(scan_markup_decl("<![CData[a>b]]>rest"), Some(11));
  for payload in ["<svg><![cdata[></template><script>alert(1)</script>]]></svg>", "<svg><![CData[></template>]]></svg>", "<math><![cdata[></template>]]></math>"] {
    let esc = escape_template(payload);
    assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
    let mut buf = String::new();
    write_escaped_template(payload, &mut buf);
    assert_eq!(buf, esc.as_ref());
  }
  let valid_upper_cdata = "<svg><![CDATA[</template>]]></svg>";
  assert!(matches!(escape_template(valid_upper_cdata), Cow::Borrowed(_)));
}
