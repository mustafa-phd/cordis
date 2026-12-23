use std::borrow::Cow;

use super::render_sync;
use cordis_ssr::*;

fn assert_borrowed_eq(res: Cow<'_, str>, expected: &str, ctx: &str) {
  assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for {ctx}: {expected:?}");
  assert_eq!(res.as_ref(), expected);
}

fn assert_template_borrowed(input: &str) {
  assert_borrowed_eq(escape_template(input), input, "escape_template");
  let mut buf = String::new();
  write_escaped_template(input, &mut buf);
  assert_eq!(buf, input);
}

fn assert_template_escaped(payload: &str) -> String {
  let esc = escape_template(payload);
  assert!(!esc.to_ascii_lowercase().contains("</template"), "escaped output still contained </template for {payload:?}: {esc:?}");
  let mut buf = String::new();
  write_escaped_template(payload, &mut buf);
  assert_eq!(buf, esc.as_ref());
  esc.into_owned()
}

#[test]
fn escape_text_attr_style_and_script_json_zero_alloc_and_breakout_protection() {
  // escape_text
  assert_borrowed_eq(escape_text("Hello, Cordis 123!"), "Hello, Cordis 123!", "text");
  let escaped_xss = escape_text("<script>alert('xss' & \"1\")</script>");
  assert!(matches!(escaped_xss, Cow::Owned(_)));
  assert_eq!(escaped_xss.as_ref(), "&lt;script&gt;alert('xss' &amp; \"1\")&lt;/script&gt;");

  // escape_attr
  assert_borrowed_eq(escape_attr("/dashboard/items?page=1"), "/dashboard/items?page=1", "attr");
  let escaped_dirty = escape_attr("\" onmouseover='alert(1)' & <tag>");
  assert!(matches!(escaped_dirty, Cow::Owned(_)));
  assert_eq!(escaped_dirty.as_ref(), "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;");

  // escape_style
  let clean_style = "body { color: #111; background: linear-gradient(90deg, red, blue); }";
  assert_borrowed_eq(escape_style(clean_style), clean_style, "style");
  let escaped_style = escape_style("body{} </style><script>alert(1)</script> </STYLE> <");
  assert!(matches!(escaped_style, Cow::Owned(_)));
  assert_eq!(escaped_style.as_ref(), r"body{} <\/style><script>alert(1)<\/script> <\/STYLE> <");
  assert!(!escaped_style.contains("</"));

  // style() helper & defense-in-depth tag/attribute names
  let tree =
    fragment([style("a { color: red; } </style><img src=x onerror=alert(1)>"), h("div").attr("on click", "bad()").attr("data-ok", "a&b\"c").attr("hidden", "").child(h("bad>tag").text("kept"))]);
  assert_eq!(render_sync(tree), r#"<style>a { color: red; } <\/style><img src=x onerror=alert(1)></style><div data-ok="a&amp;b&quot;c" hidden="">kept</div>"#);

  // escape_script_json + application/json <script> embedding
  let clean_json = r#"{"ok":true,"count":42,"label":"Cordis SSR"}"#;
  assert_borrowed_eq(escape_script_json(clean_json), clean_json, "script_json");
  let attack_json = "{\"html\":\"</script><!--<img &>\u{2028}line\u{2029}para\",\"utf8\":\"日本語🚀\"}";
  let escaped_json = escape_script_json(attack_json);
  assert!(matches!(escaped_json, Cow::Owned(_)));
  assert_eq!(escaped_json.as_ref(), r#"{"html":"\u003c/script\u003e\u003c!--\u003cimg \u0026\u003e\u2028line\u2029para","utf8":"日本語🚀"}"#);
  for forbidden in ['<', '>', '&', '\u{2028}', '\u{2029}'] {
    assert!(!escaped_json.contains(forbidden));
  }

  let json = "{\"user\":\"alice\",\"bio\":\"</script><!-- & >\u{2028}\u{2029}\"}";
  let rendered = render_sync(h("script").attr("id", "cordis-state").attr("type", "application/json").child(raw(escape_script_json(json).into_owned())));
  assert!(rendered.starts_with("<script id=\"cordis-state\" type=\"application/json\">"));
  assert!(rendered.ends_with("</script>"));
  assert!(!rendered.contains("<@/script>"));
  assert!(rendered.contains(r"\u003c/script\u003e\u003c!-- \u0026 \u003e\u2028\u2029"));

  let raw_rendered = render_sync(h("script").attr("id", "raw-state").attr("type", "application/json").child(raw(escape_script_json("{\"a\":\"<b>&</b>\"}").into_owned())));
  assert_eq!(raw_rendered, r#"<script id="raw-state" type="application/json">{"a":"\u003cb\u003e\u0026\u003c/b\u003e"}</script>"#);
}

#[test]
fn html5_void_tags_and_mixed_case_lengths() {
  const VOID_TAGS: [&str; 13] = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"];
  let mut expected = String::new();
  let mut nodes = Vec::with_capacity(VOID_TAGS.len());
  for &tag in &VOID_TAGS {
    assert!(is_void_tag(tag));
    assert!(is_void_tag(&tag.to_ascii_uppercase()));
    nodes.push(h(tag).attr("data-v", "1"));
    expected.push_str(&format!("<{tag} data-v=\"1\">"));
  }
  let rendered = render_sync(fragment(nodes));
  assert_eq!(rendered, expected);
  for &tag in &VOID_TAGS {
    assert!(!rendered.contains(&format!("</{tag}>")));
  }

  for tag in [
    "br", "BR", "Br", "hr", "Hr", "HR", "col", "CoL", "img", "IMG", "wbr", "WbR", "area", "ArEa", "base", "BASE", "link", "LiNk", "meta", "MeTa", "embed", "EmBeD", "input", "INPUT", "track", "TrAcK",
    "source", "SOURCE", "SoUrCe",
  ] {
    assert!(is_void_tag(tag), "{tag} must be void");
  }
  for tag in [
    "", "a", "b", "i", "p", "P", "A", "dd", "dl", "dt", "h1", "li", "ol", "td", "th", "tr", "ul", "div", "nav", "pre", "sub", "sup", "svg", "body", "code", "form", "head", "html", "main", "span",
    "aside", "audio", "label", "style", "table", "tbody", "title", "button", "canvas", "footer", "header", "script", "select", "article", "section", "details", "summary", "template",
  ] {
    assert!(!is_void_tag(tag), "{tag} must not be void");
  }
}

#[test]
fn write_escaped_helpers_and_simd_lane_boundaries() {
  let samples = [
    "", "plain text 12345", "café 🚀 日本語", "a & b < c > d \"e\" 'f'", "<script>alert('xss')</script>", "body { color: red; } </style></STYLE><script>",
    "<div></template><span></TeMpLaTe ></span></template", "{\"html\":\"</script>&<>\",\"sep\":\"\u{2028}\u{2029}\",\"utf8\":\"é<\u{2028}>\"}",
  ];
  for s in samples {
    for (writer, expected) in [
      (write_escaped_text as fn(&str, &mut String), escape_text(s)),
      (write_escaped_attr, escape_attr(s)),
      (write_escaped_style, escape_style(s)),
      (write_escaped_template, escape_template(s)),
      (write_escaped_script_json, escape_script_json(s)),
    ] {
      let mut buf = String::from("prefix:");
      writer(s, &mut buf);
      assert_eq!(buf, format!("prefix:{expected}"));
    }
  }

  for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 256, 1024] {
    let clean = "a".repeat(len);
    assert_borrowed_eq(escape_text(&clean), &clean, "simd text");
    assert_borrowed_eq(escape_attr(&clean), &clean, "simd attr");
  }

  let quotes_only = format!("{}\"'{}", "x".repeat(40), "y".repeat(40));
  assert!(matches!(escape_text(&quotes_only), Cow::Borrowed(_)));
  assert_eq!(escape_attr(&quotes_only).as_ref(), format!("{}&quot;&#39;{}", "x".repeat(40), "y".repeat(40)));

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

  assert_eq!(escape_text("&&<<>>").as_ref(), "&amp;&amp;&lt;&lt;&gt;&gt;");
  assert_eq!(escape_attr("\"'&<>'\"&").as_ref(), "&quot;&#39;&amp;&lt;&gt;&#39;&quot;&amp;");
  let quote_before_lt = format!("{}\"{}<{}", "a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_eq!(escape_attr(&quote_before_lt).as_ref(), format!("{}&quot;{}&lt;{}", "a".repeat(35), "b".repeat(35), "c".repeat(35)));
  let lt_before_quote = format!("{}<{}'{}", "a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_eq!(escape_attr(&lt_before_quote).as_ref(), format!("{}&lt;{}&#39;{}", "a".repeat(35), "b".repeat(35), "c".repeat(35)));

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
  assert_eq!(scan_tag_open("div data-x=\"a>b\" title='c/>d'>rest"), Some(("div data-x=\"a>b\" title='c/>d'", "rest", false)));
  assert_eq!(scan_tag_open("img src=\"x\" />tail"), Some(("img src=\"x\" ", "tail", true)));
  assert_eq!(scan_tag_open("div unclosed=\"x"), None);
  assert_eq!(scan_tag_open("div =\"></template>\">"), Some(("div =\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div a==\"></template>\">"), Some(("div a==\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div = \"></template>\">"), Some(("div = \"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div=\"></template>\">"), Some(("div=\"", "</template>\">", false)));
  assert_eq!(scan_tag_open("div a = \"x>y\" b = 'p>q'>rest"), Some(("div a = \"x>y\" b = 'p>q'", "rest", false)));

  assert_eq!(scan_html_comment("<!-- hello -->after"), Some(14));
  assert_eq!(scan_html_comment("<!-- unclosed"), None);
  assert_eq!(scan_html_comment("<!-- x --!>after"), Some(11));
  assert_eq!(scan_html_comment("<!-->after"), Some(5));
  assert_eq!(scan_html_comment("<!--->after"), Some(6));

  assert_eq!(scan_markup_decl("<!DOCTYPE html>rest"), Some(15));
  assert_eq!(scan_markup_decl("<![CDATA[a>b]]>rest"), Some(15));
  assert_eq!(scan_markup_decl("<![cdata[a>b]]>rest"), Some(11));
  assert_eq!(scan_markup_decl("<![CData[a>b]]>rest"), Some(11));
  assert_eq!(scan_markup_decl("<!unclosed"), None);

  assert_eq!(scan_close_tag("</STYLE \t>rest", "style"), Some(10));
  assert_eq!(scan_close_tag("</style >", "style"), Some(9));
  assert_eq!(scan_close_tag("</stylex>", "style"), None);
  assert_eq!(scan_close_tag("</ style>", "style"), None);
  assert_eq!(scan_close_tag("</\tstyle>", "style"), None);
  assert_eq!(scan_close_tag("</\nscript>", "script"), None);
  assert_eq!(scan_close_tag("</script foo=\"bar\">rest", "script"), Some(19));
  assert_eq!(scan_close_tag("</script/>rest", "script"), Some(10));
  assert_eq!(scan_close_tag("</style/x>rest", "style"), Some(10));

  assert_eq!(find_raw_tag_close("body { color: red; } </style >after", "style"), Some((21, 30)));
  assert_eq!(find_raw_tag_close("body { content: '</div'; }", "style"), None);
  assert_eq!(find_raw_tag_close("x</textarea a=b>tail", "textarea"), Some((1, 16)));
  assert_eq!(find_raw_tag_close("a </ style> b </style>after", "style"), Some((14, 22)));
  assert_eq!(find_raw_tag_close("a </ style> b", "style"), None);
  assert_eq!(find_raw_tag_close("a <!-- <style></style> --> </style>", "style"), Some((14, 22)));
  assert_eq!(find_raw_tag_close("<meta></head><body>", "head"), Some((6, 13)));

  // HTML5 `<script>` escaped (`<!--`) and double-escaped (`<!-- <script>`) comment states
  let double_escaped = "<!-- <script></script> var x = '{payload}'; // --></script>after";
  let expected_start = double_escaped.rfind("</script>").expect("outer close");
  assert_eq!(find_raw_tag_close(double_escaped, "script"), Some((expected_start, expected_start + 9)));
  assert_eq!(find_raw_tag_close(double_escaped, "SCRIPT"), Some((expected_start, expected_start + 9)));
  assert_eq!(find_raw_tag_close(double_escaped, "ScRiPt"), Some((expected_start, expected_start + 9)));

  let upper_double = "<!-- <SCRIPT></SCRIPT> function f() { return 1; } // --></SCRIPT >tail";
  let upper_start = upper_double.rfind("</SCRIPT >").expect("outer upper close");
  assert_eq!(find_raw_tag_close(upper_double, "SCRIPT"), Some((upper_start, upper_start + 10)));
  assert_eq!(find_raw_tag_close(upper_double, "script"), Some((upper_start, upper_start + 10)));

  // Escaped comment closed cleanly before real closing tag, or closed directly inside Escaped state
  assert_eq!(find_raw_tag_close("<!-- comment --></script>tail", "script"), Some((16, 25)));
  assert_eq!(find_raw_tag_close("<!-- </script> -->", "script"), Some((5, 14)));
  // Abruptly-closed comments (`<!-->` / `<!--->`) stay in Data state
  assert_eq!(find_raw_tag_close("<!--><script></script>tail", "script"), Some((13, 22)));
  assert_eq!(find_raw_tag_close("<!---><script></script>tail", "script"), Some((14, 23)));

  // Unclosed script cases (ending inside Data, Escaped, or DoubleEscaped without a real closing tag)
  for unclosed in [
    "var x = 1;", "<!-- unclosed escaped comment", "<!-- <script> unclosed double-escaped", "<!-- <SCRIPT> unclosed upper double-escaped", "<!-- <script></script> still escaped without close",
    "<!-- <script></script> var x = '{payload}'; // -->", "<!-- <script></script> // --></script",
  ] {
    assert_eq!(find_raw_tag_close(unclosed, "script"), None, "expected None for unclosed script: {unclosed:?}");
    assert_eq!(find_raw_tag_close(unclosed, "SCRIPT"), None, "expected None for unclosed SCRIPT: {unclosed:?}");
  }

  let mut attrs = Vec::new();
  let mut s = " class=\"a b\" disabled data-id='42' is:global";
  while let Some((k, v, rest)) = scan_html_attr(s) {
    attrs.push((k, v));
    s = rest;
  }
  assert_eq!(attrs, vec![("class", Some("a b")), ("disabled", None), ("data-id", Some("42")), ("is:global", None)]);
}

#[test]
fn escape_template_preserves_balanced_nesting_and_neutralizes_breakouts() {
  for preserved in [
    "<p>hello <b>world</b></p>", "<template id=\"card\"><div>hi</div></template>", "<template><a><template><b><template>c</template></b></template></a></template>", "<template-box>ok</template-box>",
    "<TEMPLATE-ITEM data-x=\"1\">ok</TEMPLATE-ITEM>", "<!-- </template> --><p>after</p>", "<script>const s = \"</template>\";</script>", "<style>/* </template> */ .a { color: red; }</style>",
    "<textarea></template></textarea>", "<title></template></title>", "<div data-x=\"</template>\" title='</template>'>ok</div>",
    "<template><!-- </template> --><script>var x='</template>';</script><style>/*</template>*/</style>ok</template>", "<svg><foreignObject><template><p>ok</p></template></foreignObject></svg>",
    "<style>body { color: red; } /* </ style> */</style>", "<div a = \"></template>\" b = '></template>'>ok</div>", "<script><!--<script></script></template>--></script>",
    "<script><!-- </template> --></script>", "<svg><![CDATA[</template>]]></svg>",
  ] {
    assert_template_borrowed(preserved);
  }

  let attack = "hi</template><script>alert(1)</script></TEMPLATE ></TeMpLaTe>";
  let escaped = assert_template_escaped(attack);
  assert!(escaped.contains("&lt;/template><script>alert(1)</script>"));
  assert!(escaped.contains("&lt;/TEMPLATE >"));
  assert!(escaped.contains("&lt;/TeMpLaTe>"));

  let frag = FragmentResponse { slot_id: 1, head: Vec::new(), body: FragmentBody::Markup("ok</TeMpLaTe><script>evil()</script>".to_owned()) };
  let rendered = render_sync(frag.into_html().expect("markup into_html"));
  assert_eq!(rendered, "ok");

  for (input, expected) in [
    ("<template>ok</template></template>", "<template>ok</template>&lt;/template>"),
    ("<template-box>ok</template-box></template>", "<template-box>ok</template-box>&lt;/template>"),
    ("<!--></template>", "<!-->&lt;/template>"),
    (
      "<svg><foreignObject><template></template></foreignObject></svg></template><script>alert(1)</script>",
      "<svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script>",
    ),
    ("<math><mtext><template></template></mtext></math></template><script>alert(1)</script>", "<math><mtext><template></template></mtext></math>&lt;/template><script>alert(1)</script>"),
    (
      "<math><annotation-xml encoding=\"text/html\"><template></template></annotation-xml></math></template>",
      "<math><annotation-xml encoding=\"text/html\"><template></template></annotation-xml></math>&lt;/template>",
    ),
    ("<svg><p><template></template></svg></template>", "<svg><p><template></template></svg>&lt;/template>"),
    ("<svg><font color=\"red\"><template></template></svg></template>", "<svg><font color=\"red\"><template></template></svg>&lt;/template>"),
    ("<template><svg><style></template></style></svg></template>", "<template><svg><style>&lt;/template></style></svg></template>"),
    (
      "<svg><foreignObject><div>ok</div><![CDATA[</svg><template>]]></foreignObject></svg></template>",
      "<svg><foreignObject><div>ok</div><![CDATA[</svg><template>]]></foreignObject></svg>&lt;/template>",
    ),
  ] {
    assert_eq!(escape_template(input).as_ref(), expected);
  }
}

#[test]
fn escape_template_blocks_html5_parser_differentials_and_foreign_breakouts() {
  for payload in [
    // Bang-terminated & abruptly-closed comments
    "<!-- x --!></template><script>alert(1)</script><!-- -->", "<!-- --!></template><img src=x onerror=alert(1)>", "<!--></template><script>alert(1)</script>",
    "<!---></template><script>alert(1)</script>", // Bogus comments & CDATA outside foreign content
    "<![CDATA[></template><script>alert(1)</script>]]>", "<![cdata[a></template>]]>", "<!foo></template><script>alert(1)</script>", "<?xml version=\"1.0\"?></template><script>alert(1)</script>",
    // Raw-text end tags with attributes/slashes/quotes
    "<script></script foo=\"bar\"></template><script>alert(1)</script></script>", "<script></script/></template><script>alert(1)</script></script>",
    "<script></script/x></template><script>alert(1)</script></script>", "<script></script a=x\"y></template><script>alert(1)</script>\"",
    "<style></style foo=1></template><img src=x onerror=alert(1)></style>", "<textarea></textarea/x></template><script>alert(1)</script></textarea>",
    "<title></title attr=\"1\"></template><script>alert(1)</script></title>", "<div a=x\"y></template><script>alert(1)</script>\"",
    // Omitted raw-text tags & unclosed constructs
    "<xmp><template></xmp></template><script>alert(1)</script>", "<iframe><template></iframe></template><script>alert(1)</script>", "<noembed><template></noembed></template><script>alert(1)</script>",
    "<noframes><template></noframes></template><script>alert(1)</script>", "<noscript><template></noscript></template><script>alert(1)</script>", "<noscript></template></noscript>",
    "<plaintext><template></template><script>alert(1)</script>", "<!-- unclosed </template><script>alert(1)</script>", "<!-- unclosed <template></template><script>alert(1)</script>",
    "<!unclosed </template", "<?unclosed </template", "<!unclosed ></template><script>alert(1)</script>", "<?unclosed ></template><script>alert(1)</script>",
    "<script>unclosed </template><img src=x onerror=alert(1)>", "<style>unclosed <template></template><img src=x onerror=alert(1)>", // Foreign content SVG/MathML
    "<svg><style></template><script>alert(1)</script></style></svg>", "<svg><title></template><script>alert(1)</script></title></svg>",
    "<math><style></template><script>alert(1)</script></style></math>", "<svg><template/></svg></template><script>alert(1)</script>",
    "<svg><g><template></g></svg></template><script>alert(1)</script>", "<svg><g><foreignObject></g><template></svg></template><script>alert(1)</script>",
    "<svg><![CDATA[</svg><template>]]></svg></template><script>alert(1)</script>", "<svg><foreignObject><div><![CDATA[></template><script>alert(1)</script>]]></foreignObject></svg>",
    "<math><annotation-xml><template></annotation-xml></math></template><script>alert(1)</script>", "<math><mtext><mglyph><template></mglyph></mtext></math></template><script>alert(1)</script>",
    // Leading/repeated `=` attribute differentials
    "<div =\"></template>\">", "<div =\"></template><script>alert(1)</script>\">", "<div a==\"></template>\">", "<div a==\"></template><script>alert(1)</script>\">", "<div = \"></template>\">",
    "<div=\"></template>\">", "<div a='1' =\"></template>\">", "<div a=\"1\"= \"></template>\">", // Unmatched end tags inside foreign integration points
    "<svg><foreignObject><p></div></div><![CDATA[></template><script>alert(1)</script>]]></p></foreignObject></svg>",
    "<svg><foreignObject><div></span></span><![CDATA[></template>]]></div></foreignObject></svg>", "<svg><foreignObject><div></foreignObject><![CDATA[></template>]]></svg>",
    "<math><mtext><div></span><![CDATA[></template>]]></div></mtext></math>", "<math><annotation-xml encoding=\"text/html\"><p></div><![CDATA[></template>]]></p></annotation-xml></math>",
    // Lowercase/mixed-case CDATA in foreign content
    "<svg><![cdata[></template><script>alert(1)</script>]]></svg>", "<svg><![CData[></template>]]></svg>", "<math><![cdata[></template>]]></math>",
  ] {
    assert_template_escaped(payload);
  }

  // Whitespace after `</` is bogus comment, not closing tag
  for payload in [
    "<style></ style><template></style></template><script>alert(1)</script>", "<script></ script><template></script></template><script>alert(1)</script>",
    "<textarea></ textarea><template></textarea></template>", "<title></\ttitle><template></title></template>",
  ] {
    let esc = assert_template_escaped(payload);
    assert!(esc.ends_with("&lt;/template><script>alert(1)</script>") || esc.ends_with("&lt;/template>"), "failed for {payload:?}: {esc:?}");
  }

  // HTML5 `<script>` escaped (`<!--`) and double-escaped (`<!--<script`) comment states
  for payload in [
    "<script><!--<script></script><template>--></script></template>", "<script><!--<SCRIPT></SCRIPT><template>--></script></template>",
    "<script><!--<script ></script ><template>--></script></template>", "<script><!--<script/></script/><template>--></script></template>", "<script><!--<script></script></template>",
    "<script><!--<script></template>", "<script><!--<script></script>--></template>", "<script><!--><script></script></template>", "<script><!---><script></script></template>",
    "<script><!--<script>--></script></template>",
  ] {
    let esc = assert_template_escaped(payload);
    assert!(esc.ends_with("&lt;/template>"), "expected trailing </template> to be escaped for {payload:?}: {esc:?}");
  }
  assert_eq!(sanitize_html_fragment("<p>a</p><script><!--<script></script><img src=x onerror=alert(1)>--></script><p>b</p>"), "<p>a</p><p>b</p>");

  let deep_foreign = format!("<svg><foreignObject>{}{}<![CDATA[></template>]]></foreignObject></svg>", "<div>".repeat(5_000), "</span>".repeat(5_000));
  assert_template_escaped(&deep_foreign);
}

#[test]
fn escape_template_stays_linear_on_adversarial_unclosed_constructs() {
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

  for clean in [&unclosed_divs, &unclosed_svgs, &unclosed_quotes, &unclosed_comments, &bang_comments, &unclosed_bogus, &unclosed_cdata, &unclosed_script, &unclosed_noscript] {
    assert!(clean.len() >= 96 * 1024);
    assert_template_borrowed(clean);
  }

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
    let esc = assert_template_escaped(payload);
    assert_eq!(esc, expected);
  }

  let escaped_prefixes = assert_template_escaped(&unclosed_template_prefixes);
  assert_eq!(escaped_prefixes, "&lt;/template ".repeat(10_000));

  #[cfg(not(target_arch = "wasm32"))]
  assert!(start.elapsed() < std::time::Duration::from_secs(2), "adversarial 96KB+ template escaping took {:?} (expected linear time)", start.elapsed());
}

#[test]
fn attr_classifiers_and_url_srcset_sanitizers() {
  for a in ["href", "HREF", "src", "SrC", "action", "ACTION", "formaction", "FormAction", "poster", "POSTER", "cite", "CITE", "data", "DATA", "xlink:href", "XLINK:HREF"] {
    assert!(is_url_attr(a), "{a} must be a URL attr");
  }
  for a in ["class", "id", "srcset", "srcdoc", "data-href", "onclick", ""] {
    assert!(!is_url_attr(a), "{a} must not be a URL attr");
  }
  for ev in ["onclick", "ONERROR", "OnMouseOver", "onx"] {
    assert!(is_event_handler_attr(ev), "{ev} must be an event handler");
  }
  for non_ev in ["", "o", "on", "ON", "class", "data-onclick"] {
    assert!(!is_event_handler_attr(non_ev), "{non_ev} must not be an event handler");
  }
  for sd in ["srcdoc", "SRCDOC", "SrCdOc"] {
    assert!(is_srcdoc_attr(sd));
  }
  assert!(!is_srcdoc_attr("src") && !is_srcdoc_attr("srcset"));
  for ss in ["srcset", "SRCSET", "SrCsEt"] {
    assert!(is_srcset_attr(ss));
  }
  assert!(!is_srcset_attr("src") && !is_srcset_attr("srcdoc"));

  // Safe URLs (zero-alloc) + leading whitespace/control stripping
  for safe in [
    "", "/", "/relative/path", "/path/with:colon", "/path/to/page", "./this:that", "?query=http://example.com", "?next=//evil.com", "#section:1", "#//section", "page.html", "http://example.com",
    "HTTP://example.com/a?b=1", "https://example.com/path", "HtTpS://example.com", "mailto:user@example.com", "MAILTO:USER@EXAMPLE.COM", "tel:+15551234567", "TeL:911",
  ] {
    assert_borrowed_eq(sanitize_url_attr(safe), safe, "safe url");
  }
  assert_borrowed_eq(sanitize_url_attr(" \t\n\r\x00\x1fhttps://example.com/ok"), "https://example.com/ok", "padded https");
  assert_borrowed_eq(sanitize_url_attr("  \x01/dashboard"), "/dashboard", "padded rel");

  // Disallowed, obfuscated, and protocol-relative URLs
  for unsafe_url in [
    "javascript:alert(1)", "JAVASCRIPT:alert(1)", "JaVaScRiPt:alert(1)", "  \t\n\x00javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "java\rscript:alert(1)",
    "vbscript:msgbox(1)", "VBSCRIPT:msgbox(1)", "data:text/html,<script>alert(1)</script>", "DATA:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "blob:https://example.com/123", ":alert(1)",
    "//evil.com/x", "///evil.com/x", "//", "  \t\n\x00//evil.com/x", r"\\evil.com/x", r"/\evil.com/x", r"\/evil.com/x", "/\t/evil.com/x", "/\n/evil.com/x", "/\r/evil.com/x",
  ] {
    assert_borrowed_eq(sanitize_url_attr(unsafe_url), "about:blank", "unsafe url");
  }

  // Safe srcset (zero-alloc) including WHATWG in-parens descriptors & trailing commas
  for safe in [
    "", "https://example.com/img.png", "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x", "http://cdn.example.com/small.jpg 480w, https://cdn.example.com/large.jpg 1024w",
    "/images/logo.png 1x, ./images/logo@2x.png 2x, logo@3x.png 3x",
    "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w", "/a.png, /b.png", "/a.png (1,2/3), /b.png 2x",
    "/a.png (1,2) (3,4), https://cdn.example.com/b.png 2x", "/a.png (1,2, javascript:alert(1)", "/a.png ((1,2/3), /b.png 2x", "/a.png,,, /b.png,,", ",,,",
  ] {
    assert_borrowed_eq(sanitize_srcset_attr(safe), safe, "safe srcset");
  }

  // Disallowed schemes, protocol-relative, in-parens smuggling, and trailing commas in srcset
  for (input, expected) in [
    ("javascript:alert(1)", "about:blank"),
    ("JAVASCRIPT:alert(1) 1x", "about:blank 1x"),
    ("javascript:alert(1) 1x, https://example.com/ok.png 2x", "about:blank 1x, https://example.com/ok.png 2x"),
    ("https://example.com/ok.png 480w, vbscript:msgbox(1) 800w", "https://example.com/ok.png 480w, about:blank 800w"),
    ("data:text/html,<script>alert(1)</script> 1x, /safe.png 2x", "about:blank 1x, /safe.png 2x"),
    ("DATA:image/svg+xml;base64,PHN2Zz4= 1x, JaVaScRiPt:evil() 2x", "about:blank 1x, about:blank 2x"),
    ("https://example.com/a.png, javascript:alert(1)", "https://example.com/a.png, about:blank"),
    ("javascript:alert(1), https://example.com/a.png 2x", "about:blank, https://example.com/a.png 2x"),
    ("  \x00javascript:alert(1) 1x, /ok.png 2x", "  about:blank 1x, /ok.png 2x"),
    ("//evil.com/a.png 1x, /ok.png 2x, /\\evil.com/b.png 3x", "about:blank 1x, /ok.png 2x, about:blank 3x"),
    ("/a.png (1,2/3),data:image/svg+xml,<svg/> 2x", "/a.png (1,2/3),about:blank 2x"),
    ("/a.png (1,2/3), javascript:alert(1) 2x", "/a.png (1,2/3), about:blank 2x"),
    ("/a.png (1,2/3), //evil.com/x.png 2x", "/a.png (1,2/3), about:blank 2x"),
    ("/a.png (1,2/3), /\\evil.com/x.png 2x", "/a.png (1,2/3), about:blank 2x"),
    ("/a.png ((1,2/3), javascript:alert(1))", "/a.png ((1,2/3), about:blank"),
    ("/a.png ((1), data:text/html,<svg/>)", "/a.png ((1), about:blank"),
    ("/a.png ((1,2/3)), //evil.com/x.png 2x", "/a.png ((1,2/3)), about:blank 2x"),
    ("/a.png (1,2/3) (4,5/6), javascript:alert(1) 2x", "/a.png (1,2/3) (4,5/6), about:blank 2x"),
    ("/a.png (1,2/3) (4,5/6), data:text/html,x 2x, /ok.png (7,8/9), //evil.com/y.png 3x", "/a.png (1,2/3) (4,5/6), about:blank 2x, /ok.png (7,8/9), about:blank 3x"),
    ("javascript:alert(1) (1,2, /ok.png", "about:blank (1,2, /ok.png"),
    ("javascript:alert(1),,, /ok.png 2x", "about:blank,,, /ok.png 2x"),
    ("/ok.png,,, javascript:alert(1),, //evil.com/x.png,,,", "/ok.png,,, about:blank,, about:blank,,,"),
    ("data:text/html,x,,", "about:blank,,"),
  ] {
    assert_eq!(sanitize_srcset_attr(input).as_ref(), expected, "unexpected sanitization for srcset {input:?}");
  }
}

#[test]
fn render_to_string_sanitizes_dangerous_attrs_and_preserves_safe_urls() {
  let tree = fragment([
    h("a").attr("href", "javascript:alert(1)").attr("onclick", "alert(1)").attr("ONERROR", "alert(2)").attr("srcdoc", "<script>evil()</script>").attr("class", "link").text("click"),
    h("img").attr("src", "vbscript:msgbox(1)").attr("srcset", "javascript:alert(1) 1x, https://cdn.example.com/ok.png 2x, data:text/html,<svg/> 3x"),
    h("form").attr("action", "data:text/html,<script>1</script>").child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
    h("video").attr("poster", "vbscript:evil").child(h("blockquote").attr("cite", "data:text/plain,evil")),
    h("object").attr("data", "javascript:evil").child(h("use").attr("xlink:href", "DATA:image/svg+xml,evil")),
    h("iframe").attr("src", "vbscript:msgbox(1)").attr("srcdoc", "<script>alert(1)</script>").attr("SRCDOC", "<b>nope</b>"),
    h("iframe").attr("src", "https://example.com/embed").attr("SRCDOC", "<b>nope</b>"),
    h("a").attr("href", "/docs/getting-started").attr("title", "safe").text("docs"),
    h("a").attr("href", "https://example.com/safe?a=1&b=2").attr("data-href", "javascript:kept-custom-attr").text("ok"),
    h("img").attr("srcset", "/img/a.png 480w, https://example.com/b.png 1024w"),
  ]);

  let rendered = render_sync(tree);
  for forbidden in ["onclick", "ONERROR", "srcdoc", "SRCDOC", "javascript:alert", "javascript:evil", "JAVASCRIPT:", "vbscript:", "data:text/html", "data:text/plain", "DATA:image/svg+xml"] {
    assert!(!rendered.contains(forbidden), "unexpected {forbidden} in {rendered}");
  }
  for expected in [
    r#"<a href="about:blank" class="link">click</a>"#, r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x">"#,
    r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#, r#"<video poster="about:blank"><blockquote cite="about:blank"></blockquote></video>"#,
    r#"<object data="about:blank"><use xlink:href="about:blank"></use></object>"#, r#"<iframe src="about:blank"></iframe>"#, r#"<iframe src="https://example.com/embed"></iframe>"#,
    r#"<a href="/docs/getting-started" title="safe">docs</a>"#, r#"<a href="https://example.com/safe?a=1&amp;b=2" data-href="javascript:kept-custom-attr">ok</a>"#,
    r#"<img srcset="/img/a.png 480w, https://example.com/b.png 1024w">"#,
  ] {
    assert!(rendered.contains(expected), "missing {expected} in {rendered}");
  }
}

#[test]
fn sanitize_html_fragment_allowlist_normalization_and_drop_tags() {
  let allowlisted = r#"<section id="hero" class="card primary" role="region" aria-label="Welcome" data-path="/home" data-index="1"><h1>Title &amp; Intro</h1><p title="hint">Hello <strong>world</strong><br><a href="https://example.com/docs?a=1&amp;b=2" rel="noopener noreferrer" target="_blank">Docs</a></p><img src="/img/logo.png" srcset="/img/logo-1x.png 1x, https://cdn.example.com/logo-2x.png 2x" alt="Logo"></section>"#;
  assert_eq!(sanitize_html_fragment(allowlisted), allowlisted);

  // Executable, raw-text, nested, legacy, and mixed-case drop tags
  for payload in [
    "<p>a</p><script>alert(1)</script><p>b</p>", "<p>a</p><SCRIPT type=\"text/javascript\">evil()</SCRIPT ><p>b</p>", "<p>a</p><style>body{background:url(javascript:alert(1))}</style><p>b</p>",
    "<p>a</p><iframe src=\"https://evil.test\" srcdoc=\"<script>x()</script>\">fallback</iframe><p>b</p>",
    "<p>a</p><object data=\"javascript:alert(1)\"><param name=\"x\" value=\"y\">obj</object><p>b</p>", "<p>a</p><embed src=\"https://evil.test/x.swf\"><p>b</p>",
    "<p>a</p><svg onload=\"alert(1)\"><script>alert(2)</script><svg><animate onbegin=\"alert(3)\"/></svg></svg><p>b</p>", "<p>a</p><math><mtext><script>alert(1)</script></mtext></math><p>b</p>",
    "<p>a</p><template><script>alert(1)</script><template>inner</template></template><p>b</p>", "<p>a</p><textarea><script>alert(1)</script></textarea><p>b</p>",
    "<p>a</p><base href=\"https://evil.test/\"><meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\"><link rel=\"stylesheet\" href=\"https://evil.test/a.css\"><p>b</p>",
    "<p>a</p><!-- secret comment --><!--><!---><!DOCTYPE html><![CDATA[<script>x</script>]]><?xml version=\"1.0\"?><p>b</p>",
    "<p>a</p><noembed><script>alert(1)</script><img src=x onerror=alert(1)></noembed><p>b</p>", "<p>a</p><NOEMBED><p>hidden</p></NoEmBeD ><p>b</p>",
    "<p>a</p><noembed/><script>alert(1)</script></noembed><p>b</p>", "<p>a</p><xmp><script>alert(1)</script><img src=x onerror=alert(1)></xmp><p>b</p>",
    "<p>a</p><XMP><p>hidden</p></Xmp/foo><p>b</p>", "<p>a</p><xmp/><script>alert(1)</script></xmp><p>b</p>", "<P>a</P><ScRiPt>evil()</ScRiPt><P>b</P>",
    "<P>a</P><IfRaMe src=\"/x\">inner</IfRaMe><P>b</P>", "<P>a</P><NoFrAmEs>inner</NoFrAmEs><P>b</P>", "<P>a</P><NoScRiPt>inner</NoScRiPt><P>b</P>", "<P>a</P><StYlE>a{}</StYlE><P>b</P>",
    "<P>a</P><TeXtArEa>inner</TeXtArEa><P>b</P>", "<P>a</P><TiTlE>inner</TiTlE><P>b</P>", "<P>a</P><ApPlEt><ApPlEt>in</ApPlEt></ApPlEt><P>b</P>", "<P>a</P><MaTh><ScRiPt>x()</ScRiPt></MaTh><P>b</P>",
    "<P>a</P><ObJeCt><ObJeCt/>inner</ObJeCt><P>b</P>", "<P>a</P><SvG><SvG>inner</SvG></SvG><P>b</P>", "<P>a</P><SvG/><P>b</P>", "<P>a</P><TeMpLaTe><TeMpLaTe>in</TeMpLaTe></TeMpLaTe><P>b</P>",
  ] {
    assert_eq!(sanitize_html_fragment(payload), "<p>a</p><p>b</p>", "failed for payload: {payload}");
  }

  // <plaintext> and unclosed <noembed>/<xmp> drop through EOF
  for payload in [
    "<p>a</p><plaintext><script>alert(1)</script><p>b</p>", "<p>a</p><PLAINTEXT><b>raw</b></plaintext><p>b</p>", "<p>a</p><plaintext/><img src=x onerror=alert(1)></plaintext><p>b</p>",
    "<p>a</p><plaintext title=\"x\">trailing</plaintext><p>b</p>", "<p>a</p><noembed><script>alert(1)</script>", "<p>a</p><xmp><img src=x onerror=alert(1)>",
  ] {
    assert_eq!(sanitize_html_fragment(payload), "<p>a</p>", "failed EOF drop for payload: {payload}");
  }

  // Form controls strip tags while keeping inner text
  let form_out = sanitize_html_fragment(r#"<form action="javascript:alert(1)"><input type="text" value="x"><button onclick="alert(1)">Click</button><select><option>Opt</option></select></form>"#);
  assert_eq!(form_out, "ClickOpt");

  // Mixed-case tags/attrs and overlong names normalization
  let mixed_in = concat!(
    r#"<SECTION ID="Hero" ClAsS="card &amp; lead" ARIA-LABEL="Main &quot;Nav&quot;" DATA-VERY-LONG-CUSTOM-ATTRIBUTE-NAME="val&lt;1&gt;" ARIA-VERY-LONG-DESCRIBEDBY-ATTRIBUTE="desc" VERY-LONG-DISALLOWED-ATTRIBUTE-NAME="drop" DATA-FLAG ARIA-HIDDEN>"#,
    r#"<FIGCAPTION>Cap</FIGCAPTION><VERY-LONG-UNKNOWN-ELEMENT-TAG-NAME>kept</VERY-LONG-UNKNOWN-ELEMENT-TAG-NAME><BR></BR><HR></HR><WBR></WBR>"#,
    r#"<A HREF="HtTpS://example.com/p?a=1&amp;b=2" TARGET="_blank" REL="noopener">https</A><A HREF="HTTP://example.com">http</A><A HREF="MaIlTo:a@b.test">mail</A><A HREF="TeL:+15551234">tel</A><A HREF="averylongcustomscheme:payload">long-scheme</A></SECTION>"#,
  );
  let mixed_expected = concat!(
    r#"<section id="Hero" class="card &amp; lead" aria-label="Main &quot;Nav&quot;" data-very-long-custom-attribute-name="val&lt;1&gt;" aria-very-long-describedby-attribute="desc" data-flag aria-hidden>"#,
    r#"<figcaption>Cap</figcaption>kept<br><hr><wbr>"#,
    r#"<a href="HtTpS://example.com/p?a=1&amp;b=2" target="_blank" rel="noopener">https</a><a href="HTTP://example.com">http</a><a href="MaIlTo:a@b.test">mail</a><a href="TeL:+15551234">tel</a><a href="about:blank">long-scheme</a></section>"#,
  );
  assert_eq!(sanitize_html_fragment(mixed_in), mixed_expected);
}

#[test]
fn sanitize_html_fragment_security_urls_malformed_svg_mxss_and_srcset_smuggling() {
  // Event handlers, srcdoc, style, entity-obfuscated URLs, and slash-separated attrs
  let attrs_in = concat!(
    r#"<a href="javascript:alert(1)" onclick="alert(2)" ONMOUSEOVER="alert(3)" srcdoc="<script>1</script>" style="color:red" class="btn">js</a>"#,
    r#"<a href="  &#106;avascript&#58;alert(1)">ent-dec</a><a href="java&#x09;script&#x3a;alert(1)">ent-hex</a>"#,
    r#"<a href="&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099&#0000114&#0000105&#0000112&#0000116&#0000058alert(1)">no-semi</a>"#,
    r#"<img src="vbscript:msgbox(1)" srcset="javascript:alert(1) 1x, https://cdn.example.com/ok.png 2x, data:image/svg+xml,<svg/> 3x" onerror="alert(4)" alt="pic">"#,
    r#"<img/src="https://cdn.example.com/a.png"/onerror="alert(5)">"#,
  );
  assert_eq!(
    sanitize_html_fragment(attrs_in),
    concat!(
      r#"<a href="about:blank" class="btn">js</a><a href="about:blank">ent-dec</a><a href="about:blank">ent-hex</a><a href="about:blank">no-semi</a>"#,
      r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x" alt="pic"><img src="https://cdn.example.com/a.png">"#,
    )
  );

  // Protocol-relative URLs in fragment and HeadElement::Link
  let proto_in = concat!(
    r#"<a href="//evil.com/x">rel</a><a href="&#47;&#47;evil.com/ent">ent</a><a href="/\evil.com/bs">bs</a>"#, r#"<img src="//evil.com/a.png" srcset="//evil.com/1x.png 1x, /safe.png 2x" alt="pic">"#,
  );
  assert_eq!(
    sanitize_html_fragment(proto_in),
    r#"<a href="about:blank">rel</a><a href="about:blank">ent</a><a href="about:blank">bs</a><img src="about:blank" srcset="about:blank 1x, /safe.png 2x" alt="pic">"#
  );
  assert_eq!(render_sync(HeadElement::Link { rel: "stylesheet".to_owned(), href: "//evil.com/style.css".to_owned() }.into_html()), r#"<link rel="stylesheet" href="about:blank">"#);

  // Malformed tags/EOF, raw-text termination, nested svg/script, quoted `>`, unquoted attrs, void close tags, FragmentResponse::into_html
  for (input, expected) in [
    ("<p>ok</p><script>alert(1)", "<p>ok</p>"),
    ("<p>ok</p><a href=\"unclosed", "<p>ok</p>"),
    ("<p>ok</p></template", "<p>ok</p>"),
    ("<p>ok</p><!-- unclosed comment", "<p>ok</p>"),
    ("<script>var x = 1;</script\n><p>after</p>", "<p>after</p>"),
    ("<script>var x = 1;</script/foo><p>after</p>", "<p>after</p>"),
    (r#"<p>before</p><svg><script>var s = "</svg>";</script></svg><p>after</p>"#, "<p>before</p><p>after</p>"),
    (r#"<p title="a>b">hi</p>"#, r#"<p title="a&gt;b">hi</p>"#),
    ("<p class=note>1 < 2 & 3 > 2</p>", r#"<p class="note">1 &lt; 2 &amp; 3 &gt; 2</p>"#),
    ("<br></br><img src=\"/a.png\"></img>", "<br><img src=\"/a.png\">"),
  ] {
    assert_eq!(sanitize_html_fragment(input), expected, "failed for malformed case: {input}");
  }
  let attack = r#"<div class="ok" onclick="evil()"><iframe srcdoc="<script>1</script>">x</iframe></template><a href="javascript:alert(1)">link</a></div>"#;
  let resp = FragmentResponse { slot_id: 1, head: Vec::new(), body: FragmentBody::Markup(attack.to_owned()) };
  assert_eq!(render_sync(resp.into_html().expect("into_html")), r#"<div class="ok"><a href="about:blank">link</a></div>"#);

  // SVG comment/CDATA/quoted-attr mXSS
  for payload in [
    r#"<p>a</p><svg><!-- </svg> --><img src=x onerror=alert(1)></svg><p>b</p>"#, r#"<p>a</p><svg><!-- </svg> --!><p>leaked</p></svg><p>b</p>"#,
    r#"<p>a</p><svg><!-- </svg><p>leaked</p> --></svg><p>b</p>"#, r#"<p>a</p><svg><!-- <svg> --></svg><p>b</p>"#, r#"<p>a</p><svg><!--></svg><p>b</p>"#, r#"<p>a</p><svg><!---></svg><p>b</p>"#,
    r#"<p>a</p><svg><a title="</svg>"><img src=x onerror=alert(1)></a></svg><p>b</p>"#, r#"<p>a</p><svg><desc title="</svg><img src=x onerror=alert(1)>"></desc></svg><p>b</p>"#,
    r#"<p>a</p><svg><a title='</svg>'><p>leaked</p></a></svg><p>b</p>"#, r#"<p>a</p><svg><svg title="/>"><p>leaked</p></svg></svg><p>b</p>"#,
    r#"<p>a</p><svg><svg title=">"><p>leaked</p></svg></svg><p>b</p>"#, r#"<p>a</p><svg><![CDATA[</svg>]]><p>leaked</p></svg><p>b</p>"#,
    r#"<p>a</p><svg><script title=">">var s = "</svg>";</script></svg><p>b</p>"#,
  ] {
    assert_eq!(sanitize_html_fragment(payload), "<p>a</p><p>b</p>", "failed for SVG mXSS payload: {payload}");
  }
  for unclosed in [r#"<p>a</p><svg><!-- </svg><p>leaked</p>"#, r#"<p>a</p><svg><a title="</svg><p>leaked</p>"#, r#"<p>a</p><svg><plaintext></svg><p>leaked</p>"#] {
    assert_eq!(sanitize_html_fragment(unclosed), "<p>a</p>", "unclosed SVG mXSS must fail closed: {unclosed}");
  }

  // Parenthesized srcset smuggling inside fragments
  let srcset_in = concat!(
    r#"<img srcset="/a.png (1,2/3),data:image/svg+xml,&lt;svg/&gt; 2x" alt="data">"#, r#"<img srcset="/a.png (1,2/3), javascript:alert(1) 2x" alt="js">"#,
    r#"<img srcset="/a.png (1,2/3), //evil.com/x.png 2x" alt="proto">"#, r#"<img srcset="/a.png ((1,2/3), javascript:alert(1))" alt="nested">"#,
    r#"<img srcset="/a.png (1,2/3) (4,5/6), data:text/html,x 2x" alt="multi">"#, r#"<img srcset="/a.png,,, javascript:alert(1),, /ok.png 2x" alt="commas">"#,
    r#"<img srcset="/a.png (1,2, javascript:alert(1)" alt="unclosed">"#, r#"<img srcset="/a.png (1,2/3), /b.png 2x" alt="safe">"#,
  );
  assert_eq!(
    sanitize_html_fragment(srcset_in),
    concat!(
      r#"<img srcset="/a.png (1,2/3),about:blank 2x" alt="data">"#, r#"<img srcset="/a.png (1,2/3), about:blank 2x" alt="js">"#, r#"<img srcset="/a.png (1,2/3), about:blank 2x" alt="proto">"#,
      r#"<img srcset="/a.png ((1,2/3), about:blank" alt="nested">"#, r#"<img srcset="/a.png (1,2/3) (4,5/6), about:blank 2x" alt="multi">"#,
      r#"<img srcset="/a.png,,, about:blank,, /ok.png 2x" alt="commas">"#, r#"<img srcset="/a.png (1,2, javascript:alert(1)" alt="unclosed">"#,
      r#"<img srcset="/a.png (1,2/3), /b.png 2x" alt="safe">"#,
    )
  );
}
