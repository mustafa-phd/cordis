use std::borrow::Cow;

use super::render_sync;
use cordis_ssr::*;

fn assert_borrowed_eq(res: Cow<'_, str>, expected: &str, ctx: &str) {
  assert!(matches!(res, Cow::Borrowed(_)), "must not allocate for {ctx}: {expected:?}");
  assert_eq!(res.as_ref(), expected);
}

fn assert_esc(cow_fn: fn(&str) -> Cow<'_, str>, write_fn: fn(&str, &mut String), input: &str, expected: &str) {
  let esc = cow_fn(input);
  assert_eq!(esc.as_ref(), expected, "mismatch for {input:?}");
  let mut buf = String::new();
  write_fn(input, &mut buf);
  assert_eq!(buf, expected, "writer mismatch for {input:?}");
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
  assert_borrowed_eq(escape_text("Hello, Cordis 123!"), "Hello, Cordis 123!", "text");
  assert_esc(escape_text, write_escaped_text, "<script>alert('xss' & \"1\")</script>", "&lt;script&gt;alert('xss' &amp; \"1\")&lt;/script&gt;");

  assert_borrowed_eq(escape_attr("/dashboard/items?page=1"), "/dashboard/items?page=1", "attr");
  assert_esc(escape_attr, write_escaped_attr, "\" onmouseover='alert(1)' & <tag>", "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;");

  let clean_style = "body { color: #111; background: linear-gradient(90deg, red, blue); }";
  assert_borrowed_eq(escape_style(clean_style), clean_style, "style");
  let escaped_style = escape_style("body{} </style><script>alert(1)</script> </STYLE> <");
  assert!(matches!(escaped_style, Cow::Owned(_)) && !escaped_style.contains("</"));
  assert_eq!(escaped_style.as_ref(), r"body{} <\/style><script>alert(1)<\/script> <\/STYLE> <");

  let tree =
    fragment([style("a { color: red; } </style><img src=x onerror=alert(1)>"), h("div").attr("on click", "bad()").attr("data-ok", "a&b\"c").attr("hidden", "").child(h("bad>tag").text("kept"))]);
  assert_eq!(render_sync(tree), r#"<style>a { color: red; } <\/style><img src=x onerror=alert(1)></style><div data-ok="a&amp;b&quot;c" hidden="">kept</div>"#);

  let clean_json = r#"{"ok":true,"count":42,"label":"Cordis SSR"}"#;
  assert_borrowed_eq(escape_script_json(clean_json), clean_json, "script_json");
  let attack_json = "{\"html\":\"</script><!--<img &>\u{2028}line\u{2029}para\",\"utf8\":\"日本語🚀\"}";
  let escaped_json = escape_script_json(attack_json);
  assert!(matches!(escaped_json, Cow::Owned(_)));
  assert_eq!(escaped_json.as_ref(), r#"{"html":"\u003c/script\u003e\u003c!--\u003cimg \u0026\u003e\u2028line\u2029para","utf8":"日本語🚀"}"#);
  for forbidden in ['<', '>', '&', '\u{2028}', '\u{2029}'] {
    assert!(!escaped_json.contains(forbidden));
  }

  let rendered =
    render_sync(h("script").attr("id", "app-state").attr("type", "application/json").child(raw(escape_script_json("{\"user\":\"alice\",\"bio\":\"</script><!-- & >\u{2028}\u{2029}\"}").into_owned())));
  assert!(rendered.starts_with("<script id=\"app-state\" type=\"application/json\">") && rendered.ends_with("</script>") && !rendered.contains("<@/script>"));
  assert!(rendered.contains(r"\u003c/script\u003e\u003c!-- \u0026 \u003e\u2028\u2029"));
  assert_eq!(
    render_sync(h("script").attr("id", "raw-state").attr("type", "application/json").child(raw(escape_script_json("{\"a\":\"<b>&</b>\"}").into_owned()))),
    r#"<script id="raw-state" type="application/json">{"a":"\u003cb\u003e\u0026\u003c/b\u003e"}</script>"#
  );
}

#[test]
fn html5_void_tags_and_mixed_case_lengths() {
  const VOID_TAGS: [&str; 13] = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"];
  let mut expected = String::new();
  let nodes: Vec<Html> = VOID_TAGS
    .iter()
    .map(|&tag| {
      assert!(is_void_tag(tag) && is_void_tag(&tag.to_ascii_uppercase()));
      expected.push_str(&format!("<{tag} data-v=\"1\">"));
      h(tag).attr("data-v", "1")
    })
    .collect();
  let rendered = render_sync(fragment(nodes));
  assert_eq!(rendered, expected);
  for tag in VOID_TAGS {
    assert!(!rendered.contains(&format!("</{tag}>")));
  }
  for tag in ["Br", "Hr", "CoL", "WbR", "ArEa", "LiNk", "MeTa", "EmBeD", "TrAcK", "SoUrCe"] {
    assert!(is_void_tag(tag), "{tag} must be void");
  }
  for tag in [
    "", "a", "b", "i", "p", "P", "A", "dd", "dl", "dt", "h1", "li", "ol", "td", "th", "tr", "ul", "div", "nav", "pre", "sub", "sup", "svg", "body", "code", "form", "head", "html", "main", "span",
    "aside", "audio", "label", "style", "table", "tbody", "title", "button", "canvas", "footer", "header", "script", "select", "article", "section", "details", "summary", "template",
  ] {
    assert!(!is_void_tag(tag), "{tag} must not be void");
  }
}

fn assert_single_char_escapes(
  total: usize, positions: impl IntoIterator<Item = usize>, fill: &str, targets: &[(char, &str)], cow_fn: fn(&str) -> Cow<'_, str>, write_fn: fn(&str, &mut String), check_owned: bool,
) {
  for pos in positions {
    for &(ch, expected) in targets {
      let mut input = fill.repeat(total);
      input.replace_range(pos..pos + 1, &ch.to_string());
      let want = format!("{}{}{}", fill.repeat(pos), expected, fill.repeat(total - pos - 1));
      if check_owned {
        assert!(matches!(cow_fn(&input), Cow::Owned(_)));
      }
      assert_esc(cow_fn, write_fn, &input, &want);
    }
  }
}

#[test]
fn write_escaped_helpers_swar_word_offsets_simd_boundaries_and_large_json() {
  const TEXT_TARGETS: [(char, &str); 3] = [('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;")];
  const ATTR_TARGETS: [(char, &str); 5] = [('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;"), ('"', "&quot;"), ('\'', "&#39;")];

  for s in [
    "", "plain text 12345", "café 🚀 日本語", "a & b < c > d \"e\" 'f'", "<script>alert('xss')</script>", "body { color: red; } </style></STYLE><script>",
    "<div></template><span></TeMpLaTe ></span></template", "{\"html\":\"</script>&<>\",\"sep\":\"\u{2028}\u{2029}\",\"utf8\":\"é<\u{2028}>\"}",
  ] {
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

  for len in (0..=24).chain([31, 32, 33, 63, 64, 65, 256, 1024]) {
    let clean = "a".repeat(len);
    assert_borrowed_eq(escape_text(&clean), &clean, "clean text");
    assert_borrowed_eq(escape_attr(&clean), &clean, "clean attr");
  }

  let quotes_only = format!("{}\"'{}", "x".repeat(40), "y".repeat(40));
  assert!(matches!(escape_text(&quotes_only), Cow::Borrowed(_)));
  assert_esc(escape_attr, write_escaped_attr, &quotes_only, &format!("{}&quot;&#39;{}", "x".repeat(40), "y".repeat(40)));

  // Exhaustive SWAR 8-byte word offsets (1..=24) + SIMD lane boundaries at total=96
  for total in 1..=24 {
    assert_single_char_escapes(total, 0..total, "x", &ATTR_TARGETS, escape_attr, write_escaped_attr, true);
  }
  let simd_pos = [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95];
  assert_single_char_escapes(96, simd_pos, "z", &TEXT_TARGETS, escape_text, write_escaped_text, false);
  assert_single_char_escapes(96, simd_pos, "z", &ATTR_TARGETS, escape_attr, write_escaped_attr, false);

  // Adjacent escapables & SWAR borrow-propagation edge cases
  assert_esc(escape_text, write_escaped_text, "&&<<>>", "&amp;&amp;&lt;&lt;&gt;&gt;");
  for (input, expected) in [
    ("\"'&<>'\"&", "&quot;&#39;&amp;&lt;&gt;&#39;&quot;&amp;"),
    ("&'<=<>\"'", "&amp;&#39;&lt;=&lt;&gt;&quot;&#39;"),
    ("aaaaaa&'bbbbbbbb", "aaaaaa&amp;&#39;bbbbbbbb"),
    ("aaaaaaa<=bbbbbbb", "aaaaaaa&lt;=bbbbbbb"),
    ("0123456\"'0123456", "0123456&quot;&#39;0123456"),
    ("\"&'<>\"&'<>", "&quot;&amp;&#39;&lt;&gt;&quot;&amp;&#39;&lt;&gt;"),
  ] {
    assert_esc(escape_attr, write_escaped_attr, input, expected);
  }
  let (a35, b35, c35) = ("a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_esc(escape_attr, write_escaped_attr, &format!("{a35}\"{b35}<{c35}"), &format!("{a35}&quot;{b35}&lt;{c35}"));
  assert_esc(escape_attr, write_escaped_attr, &format!("{a35}<{b35}'{c35}"), &format!("{a35}&lt;{b35}&#39;{c35}"));

  // Multi-byte UTF-8 across 8-byte word boundaries
  for clean_utf8 in ["éééééééé", "日本語日本語日本語", "🚀🎉🔥✨🚀🎉🔥✨", "aé日本🚀b"] {
    assert_borrowed_eq(escape_attr(clean_utf8), clean_utf8, "clean utf8");
  }
  for pad in 0..=9 {
    let prefix = "a".repeat(pad);
    let input = format!("{prefix}é日本🚀\"'&<>🚀日本é{prefix}");
    assert_esc(escape_attr, write_escaped_attr, &input, &format!("{prefix}é日本🚀&quot;&#39;&amp;&lt;&gt;🚀日本é{prefix}"));
  }
  let utf8 = format!("{}日本語<&>🚀\"'é{}", "α".repeat(30), "Ω".repeat(30));
  assert_esc(escape_text, write_escaped_text, &utf8, &format!("{}日本語&lt;&amp;&gt;🚀\"'é{}", "α".repeat(30), "Ω".repeat(30)));
  assert_esc(escape_attr, write_escaped_attr, &utf8, &format!("{}日本語&lt;&amp;&gt;🚀&quot;&#39;é{}", "α".repeat(30), "Ω".repeat(30)));

  // Large (~64 KiB) quote-heavy JSON attribute without &, <, or > (regression for O(N^2) rescanning)
  let entry = r#"{"id":12345,"name":"cordis-island-prop","active":true,"tags":["ssr","wasm","perf"]},"#;
  let count = (64 * 1024) / entry.len() + 1;
  let mut json = format!("[{}]", entry.repeat(count));
  json.remove(json.len() - 2);
  assert!(json.len() >= 64 * 1024);
  let expected_json = json.replace('"', "&quot;");
  assert!(matches!(escape_attr(&json), Cow::Owned(_)));
  assert_esc(escape_attr, write_escaped_attr, &json, &expected_json);
}

#[test]
fn shared_html_scanning_helpers_handle_tags_attrs_comments_and_decls() {
  for (input, expected) in [
    ("div data-x=\"a>b\" title='c/>d'>rest", Some(("div data-x=\"a>b\" title='c/>d'", "rest", false))),
    ("img src=\"x\" />tail", Some(("img src=\"x\" ", "tail", true))),
    ("div unclosed=\"x", None),
    ("div =\"></template>\">", Some(("div =\"", "</template>\">", false))),
    ("div a==\"></template>\">", Some(("div a==\"", "</template>\">", false))),
    ("div = \"></template>\">", Some(("div = \"", "</template>\">", false))),
    ("div=\"></template>\">", Some(("div=\"", "</template>\">", false))),
    ("div a = \"x>y\" b = 'p>q'>rest", Some(("div a = \"x>y\" b = 'p>q'", "rest", false))),
  ] {
    assert_eq!(scan_tag_open(input), expected, "scan_tag_open({input:?})");
  }

  for (input, expected) in [("<!-- hello -->after", Some(14)), ("<!-- unclosed", None), ("<!-- x --!>after", Some(11)), ("<!-->after", Some(5)), ("<!--->after", Some(6))] {
    assert_eq!(scan_html_comment(input), expected);
  }
  for (input, expected) in [("<!DOCTYPE html>rest", Some(15)), ("<![CDATA[a>b]]>rest", Some(15)), ("<![cdata[a>b]]>rest", Some(11)), ("<![CData[a>b]]>rest", Some(11)), ("<!unclosed", None)] {
    assert_eq!(scan_markup_decl(input), expected);
  }

  for (src, tag, expected) in [
    ("</STYLE \t>rest", "style", Some(10)),
    ("</style >", "style", Some(9)),
    ("</stylex>", "style", None),
    ("</ style>", "style", None),
    ("</\tstyle>", "style", None),
    ("</\nscript>", "script", None),
    ("</script foo=\"bar\">rest", "script", Some(19)),
    ("</script/>rest", "script", Some(10)),
    ("</style/x>rest", "style", Some(10)),
    ("</script a=\"><script>\">rest", "script", Some(13)),
    ("</script a='><script>'>rest", "script", Some(13)),
    ("</style/a=\"x>y\">rest", "style", Some(13)),
    ("</script a=\">unclosed", "script", Some(13)),
    ("</style a='>unclosed", "style", Some(12)),
    ("</div \"foo>rest", "div", Some(11)),
    ("</div 'foo>rest", "div", Some(11)),
    ("</div \"foo", "div", None),
    ("</script ' >rest", "script", Some(12)),
    ("</script \"", "script", None),
  ] {
    assert_eq!(scan_close_tag(src, tag), expected, "scan_close_tag({src:?}, {tag:?})");
  }

  for (src, tag, expected) in [
    ("</div \"foo>rest", "div", CloseTagScan::Matched(11)),
    ("</div 'foo>rest", "div", CloseTagScan::Matched(11)),
    ("</div a=\"unclosed>rest", "div", CloseTagScan::Matched(18)),
    ("</script ' >rest", "script", CloseTagScan::Matched(12)),
    ("</div \"foo", "div", CloseTagScan::NoGt),
    ("</div 'foo", "div", CloseTagScan::NoGt),
    ("</div/unclosed", "div", CloseTagScan::NoGt),
    ("</divx>", "div", CloseTagScan::NoMatch),
  ] {
    assert_eq!(scan_close_tag_status(src, tag), expected, "scan_close_tag_status({src:?}, {tag:?})");
  }
  assert_eq!(scan_close_tag_exact_status("</Div \"foo>rest", "Div"), CloseTagScan::Matched(11));
  assert_eq!(scan_close_tag_exact_status("</div \"foo>rest", "Div"), CloseTagScan::NoMatch);
  assert_eq!(scan_close_tag_exact_status("</Div \"foo", "Div"), CloseTagScan::NoGt);

  let (mut attrs, mut s) = (Vec::new(), " class=\"a b\" disabled data-id='42' is:global");
  while let Some((k, v, rest)) = scan_html_attr(s) {
    attrs.push((k, v));
    s = rest;
  }
  assert_eq!(attrs, vec![("class", Some("a b")), ("disabled", None), ("data-id", Some("42")), ("is:global", None)]);
}

#[test]
fn find_raw_tag_close_handles_quotes_comments_and_double_escaped_scripts() {
  for (src, tag, expected) in [
    ("body { color: red; } </style >after", "style", Some((21, 30))),
    ("x</style a=\">\">tail", "style", Some((1, 13))),
    ("x</style a='>'>tail", "style", Some((1, 13))),
    ("x</style a=\">unclosed", "style", Some((1, 13))),
    ("x</script a=\"><script>\">tail", "script", Some((1, 14))),
    ("x</script a='><script>'>tail", "script", Some((1, 14))),
    ("x</script a=\">unclosed", "script", Some((1, 14))),
    ("x</script \"foo>tail", "script", Some((1, 15))),
    ("x</script 'foo>tail", "script", Some((1, 15))),
    ("x</style \"foo>after</style>", "style", Some((1, 14))),
    ("x</div \"foo><b>ok</b></div>", "div", Some((1, 12))),
    ("x</script \"unclosed-no-gt", "script", None),
    ("x</style 'unclosed-no-gt", "style", None),
    ("body { content: '</div'; }", "style", None),
    ("x</textarea a=b>tail", "textarea", Some((1, 16))),
    ("a </ style> b </style>after", "style", Some((14, 22))),
    ("a </ style> b", "style", None),
    ("a <!-- <style></style> --> </style>", "style", Some((14, 22))),
    ("<meta></head><body>", "head", Some((6, 13))),
    ("<!-- comment --></script>tail", "script", Some((16, 25))),
    ("<!-- </script> -->", "script", Some((5, 14))),
    ("<!--><script></script>tail", "script", Some((13, 22))),
    ("<!---><script></script>tail", "script", Some((14, 23))),
  ] {
    assert_eq!(find_raw_tag_close(src, tag), expected, "find_raw_tag_close({src:?}, {tag:?})");
  }

  let double_escaped = "<!-- <script></script> var x = '{payload}'; // --></script>after";
  let exp = double_escaped.rfind("</script>").expect("outer close");
  for t in ["script", "SCRIPT", "ScRiPt"] {
    assert_eq!(find_raw_tag_close(double_escaped, t), Some((exp, exp + 9)));
  }
  let upper_double = "<!-- <SCRIPT></SCRIPT> function f() { return 1; } // --></SCRIPT >tail";
  let uexp = upper_double.rfind("</SCRIPT >").expect("outer upper close");
  for t in ["SCRIPT", "script"] {
    assert_eq!(find_raw_tag_close(upper_double, t), Some((uexp, uexp + 10)));
  }
  for unclosed in [
    "var x = 1;", "<!-- unclosed escaped comment", "<!-- <script> unclosed double-escaped", "<!-- <SCRIPT> unclosed upper double-escaped", "<!-- <script></script> still escaped without close",
    "<!-- <script></script> var x = '{payload}'; // -->", "<!-- <script></script> // --></script", "<!--<script", "<script><!--<script", "<!--<script></script", "<script><!--<script></script",
    "<!--<SCRIPT", "<!--<script></SCRIPT", "<!--<script ", "<!--<script></script ", "<!--", "<!---", "<!-->", "--->", "</script", "</script ",
  ] {
    assert_eq!(find_raw_tag_close(unclosed, "script"), None, "expected None for {unclosed:?}");
    assert_eq!(find_raw_tag_close(unclosed, "SCRIPT"), None, "expected None for {unclosed:?}");
  }
  for (src, tag) in [("</style", "style"), ("</style ", "style"), ("</textarea", "textarea"), ("</title", "title"), ("</head", "head")] {
    assert_eq!(find_raw_tag_close(src, tag), None, "expected None for ({src:?}, {tag:?})");
  }
}

#[test]
fn escape_template_preserves_safe_markup_and_neutralizes_breakouts() {
  for preserved in [
    "<p>hello <b>world</b></p>", "<template-box>ok</template-box>", "<TEMPLATE-ITEM data-x=\"1\">ok</TEMPLATE-ITEM>", "<template id=\"card\"><div>hi</div>", "<!-- comment --><p>after</p>",
    "<script>const s = \"hello\";</script>", "<style>/* comment */ .a { color: red; }</style>",
  ] {
    assert_template_borrowed(preserved);
  }

  let escaped = assert_template_escaped("hi</template><script>alert(1)</script></TEMPLATE ></TeMpLaTe>");
  assert!(escaped.contains("&lt;/template><script>alert(1)</script>") && escaped.contains("&lt;/TEMPLATE >") && escaped.contains("&lt;/TeMpLaTe>"));

  let frag = FragmentResponse {
    slot_id: 1,
    head: Vec::new(),
    body: FragmentBody::Nodes(vec![HtmlNode::text("ok"), HtmlNode::element("script").child("evil()"), HtmlNode::element("template").child("hidden")]),
  };
  assert_eq!(render_sync(frag.into_html().expect("nodes into_html")), "ok");

  for (input, expected) in [
    ("<template>ok</template></template>", "<template>ok&lt;/template>&lt;/template>"),
    ("<template-box>ok</template-box></template>", "<template-box>ok</template-box>&lt;/template>"),
    ("<!--></template>", "<!-->&lt;/template>"),
    (
      "<svg><foreignObject><template></template></foreignObject></svg></template><script>alert(1)</script>",
      "<svg><foreignObject><template>&lt;/template></foreignObject></svg>&lt;/template><script>alert(1)</script>",
    ),
    ("<template><svg><style></template></style></svg></template>", "<template><svg><style>&lt;/template></style></svg>&lt;/template>"),
  ] {
    assert_eq!(escape_template(input).as_ref(), expected);
  }
}

#[test]
fn escape_template_blocks_html5_parser_differentials_and_foreign_breakouts() {
  for payload in [
    "<!-- x --!></template><script>alert(1)</script><!-- -->", "<!-- --!></template><img src=x onerror=alert(1)>", "<!--></template><script>alert(1)</script>",
    "<!---></template><script>alert(1)</script>", "<![CDATA[></template><script>alert(1)</script>]]>", "<![cdata[a></template>]]>", "<!foo></template><script>alert(1)</script>",
    "<?xml version=\"1.0\"?></template><script>alert(1)</script>", "<script></script foo=\"bar\"></template><script>alert(1)</script></script>",
    "<script></script/></template><script>alert(1)</script></script>", "<script></script/x></template><script>alert(1)</script></script>",
    "<script></script a=x\"y></template><script>alert(1)</script>\"", "<style></style foo=1></template><img src=x onerror=alert(1)></style>",
    "<textarea></textarea/x></template><script>alert(1)</script></textarea>", "<title></title attr=\"1\"></template><script>alert(1)</script></title>",
    "<div a=x\"y></template><script>alert(1)</script>\"", "<xmp><template></xmp></template><script>alert(1)</script>", "<iframe><template></iframe></template><script>alert(1)</script>",
    "<noembed><template></noembed></template><script>alert(1)</script>", "<noframes><template></noframes></template><script>alert(1)</script>",
    "<noscript><template></noscript></template><script>alert(1)</script>", "<noscript></template></noscript>", "<plaintext><template></template><script>alert(1)</script>",
    "<!-- unclosed </template><script>alert(1)</script>", "<!-- unclosed <template></template><script>alert(1)</script>", "<!unclosed </template", "<?unclosed </template",
    "<!unclosed ></template><script>alert(1)</script>", "<?unclosed ></template><script>alert(1)</script>", "<script>unclosed </template><img src=x onerror=alert(1)>",
    "<style>unclosed <template></template><img src=x onerror=alert(1)>", "<svg><style></template><script>alert(1)</script></style></svg>",
    "<svg><title></template><script>alert(1)</script></title></svg>", "<math><style></template><script>alert(1)</script></style></math>", "<svg><template/></svg></template><script>alert(1)</script>",
    "<svg><g><template></g></svg></template><script>alert(1)</script>", "<svg><g><foreignObject></g><template></svg></template><script>alert(1)</script>",
    "<svg><![CDATA[</svg><template>]]></svg></template><script>alert(1)</script>", "<svg><foreignObject><div><![CDATA[></template><script>alert(1)</script>]]></foreignObject></svg>",
    "<math><annotation-xml><template></annotation-xml></math></template><script>alert(1)</script>", "<math><mtext><mglyph><template></mglyph></mtext></math></template><script>alert(1)</script>",
    "<div =\"></template>\">", "<div =\"></template><script>alert(1)</script>\">", "<div a==\"></template>\">", "<div a==\"></template><script>alert(1)</script>\">", "<div = \"></template>\">",
    "<div=\"></template>\">", "<div a='1' =\"></template>\">", "<div a=\"1\"= \"></template>\">",
    "<svg><foreignObject><p></div></div><![CDATA[></template><script>alert(1)</script>]]></p></foreignObject></svg>",
    "<svg><foreignObject><div></span></span><![CDATA[></template>]]></div></foreignObject></svg>", "<svg><foreignObject><div></foreignObject><![CDATA[></template>]]></svg>",
    "<math><mtext><div></span><![CDATA[></template>]]></div></mtext></math>", "<math><annotation-xml encoding=\"text/html\"><p></div><![CDATA[></template>]]></p></annotation-xml></math>",
    "<svg><![cdata[></template><script>alert(1)</script>]]></svg>", "<svg><![CData[></template>]]></svg>", "<math><![cdata[></template>]]></math>",
    "<svg><foreignObject><p><hr></foreignObject><style></template><img src=x onerror=alert(1)></style>",
    "<svg><foreignObject><p><div></div></foreignObject><style></template><img src=x onerror=alert(1)></style>", "<svg><foreignObject><div></foreignObject><g><![CDATA[></template>]]></g></svg>",
    "</div a=\"<script>\"></template><img src=x onerror=alert(1)></script>", "</div a='<script>'></template><img src=x onerror=alert(1)></script>",
    "<script></script a=\"><script>\"></template><img src=x onerror=alert(1)></script>", "<script></script a='><script>'></template><img src=x onerror=alert(1)></script>",
    "<style></style a=\"><style>\"></template><img src=x onerror=alert(1)></style>", "</template a=\"</template>\">", "</div a=\"</template>", "</></template><img src=x onerror=alert(1)>",
    "</ <script>></template><img src=x onerror=alert(1)></script>", "</ unclosed </template",
  ] {
    assert_template_escaped(payload);
  }

  for (input, expected) in [
    ("<template></template a=\"<script>\"></template><img src=x onerror=alert(1)></script>", "<template>&lt;/template a=\"<script>\">&lt;/template><img src=x onerror=alert(1)></script>"),
    ("<template></template a=\"unclosed</template>", "<template>&lt;/template a=\"unclosed&lt;/template>"),
    ("</template a=\"</template>\">", "&lt;/template a=\"&lt;/template>\">"),
    ("<svg><foreignObject><template></foreignObject></template></svg></template>", "<svg><foreignObject><template></foreignObject>&lt;/template></svg>&lt;/template>"),
  ] {
    assert_eq!(escape_template(input).as_ref(), expected);
  }

  let (open_65, close_65) = ("<div>".repeat(65), "</div>".repeat(65));
  for payload in [
    format!("<svg><foreignObject>{open_65}{close_65}</foreignObject><style></template><img src=x onerror=alert(1)></style>"),
    format!("<svg><foreignObject>{open_65}</foreignObject><style></template><img src=x onerror=alert(1)></style>"),
    format!("<math><annotation-xml encoding=\"text/html\">{open_65}{close_65}</annotation-xml><style></template><img src=x onerror=alert(1)></style>"),
    format!("<math><annotation-xml encoding=\"text/html\">{open_65}</annotation-xml><style></template><img src=x onerror=alert(1)></style>"),
  ] {
    assert_template_escaped(&payload);
  }

  for payload in [
    "<style></ style><template></style></template><script>alert(1)</script>", "<script></ script><template></script></template><script>alert(1)</script>",
    "<textarea></ textarea><template></textarea></template>", "<title></\ttitle><template></title></template>",
  ] {
    let esc = assert_template_escaped(payload);
    assert!(esc.ends_with("&lt;/template><script>alert(1)</script>") || esc.ends_with("&lt;/template>"));
  }

  for payload in [
    "<script><!--<script></script><template>--></script></template>", "<script><!--<SCRIPT></SCRIPT><template>--></script></template>",
    "<script><!--<script ></script ><template>--></script></template>", "<script><!--<script/></script/><template>--></script></template>", "<script><!--<script></script></template>",
    "<script><!--<script></template>", "<script><!--<script></script>--></template>", "<script><!--><script></script></template>", "<script><!---><script></script></template>",
    "<script><!--<script>--></script></template>",
  ] {
    assert!(assert_template_escaped(payload).ends_with("&lt;/template>"));
  }

  assert_template_escaped(&format!("<svg><foreignObject>{}{}<![CDATA[></template>]]></foreignObject></svg>", "<div>".repeat(5_000), "</span>".repeat(5_000)));
}

#[test]
fn escape_template_stays_linear_on_adversarial_unclosed_constructs() {
  let (unclosed_divs, unclosed_svgs, unclosed_quotes, unclosed_comments, bang_comments, unclosed_bogus) =
    ("<div ".repeat(20_000), "<svg ".repeat(20_000), "<div a=\"".repeat(13_000), "<!-- ".repeat(20_000), "<!-- --!>".repeat(12_000), "<! ".repeat(35_000));
  let unclosed_cdata = format!("<svg>{}", "<![CDATA[".repeat(12_000));
  let unclosed_script = format!("<script>{}", "</script ".repeat(12_000));
  let unclosed_noscript = format!("<noscript>{}", "</noscript ".repeat(10_000));
  let unclosed_close_quotes = "</div a=\"".repeat(12_000);
  let unclosed_script_quotes = format!("<script>{}", "</script a=\"".repeat(9_000));

  for clean in [
    &unclosed_divs, &unclosed_svgs, &unclosed_quotes, &unclosed_comments, &bang_comments, &unclosed_bogus, &unclosed_cdata, &unclosed_script, &unclosed_noscript, &unclosed_close_quotes,
    &unclosed_script_quotes,
  ] {
    assert!(clean.len() >= 96 * 1024);
    assert_template_borrowed(clean);
  }

  for (prefix, suffix, expected_suffix) in [
    (&unclosed_divs, "</template", "&lt;/template"),
    (&unclosed_svgs, "</template", "&lt;/template"),
    (&unclosed_divs, "a=\"></template>", "a=\">&lt;/template>"),
    (&unclosed_comments, "</template>", "&lt;/template>"),
    (&bang_comments, "</template>", "&lt;/template>"),
    (&unclosed_script, "</template", "&lt;/template"),
    (&unclosed_script, "></template>", ">&lt;/template>"),
    (&unclosed_noscript, "</template", "&lt;/template"),
    (&unclosed_noscript, "></template>", ">&lt;/template>"),
  ] {
    let payload = format!("{prefix}{suffix}");
    assert!(payload.len() >= 96 * 1024);
    let esc = assert_template_escaped(&payload);
    assert_eq!(esc.len(), payload.len() + 3);
    assert_eq!(esc, format!("{prefix}{expected_suffix}"));
  }

  let prefixes = "</template ".repeat(10_000);
  let esc_p = assert_template_escaped(&prefixes);
  assert_eq!(esc_p, "&lt;/template ".repeat(10_000));
  assert_eq!(assert_template_escaped(&format!("{prefixes}>")), format!("{esc_p}>"));
}

#[test]
fn attr_classifiers_and_url_srcset_sanitizers() {
  for a in ["href", "HREF", "src", "SrC", "action", "ACTION", "formaction", "FormAction", "poster", "POSTER", "cite", "CITE", "data", "DATA", "xlink:href", "XLINK:HREF"] {
    assert!(is_url_attr(a));
  }
  for a in ["class", "id", "srcset", "srcdoc", "data-href", "onclick", ""] {
    assert!(!is_url_attr(a));
  }
  for ev in ["onclick", "ONERROR", "OnMouseOver", "onx"] {
    assert!(is_event_handler_attr(ev));
  }
  for non_ev in ["", "o", "on", "ON", "class", "data-onclick"] {
    assert!(!is_event_handler_attr(non_ev));
  }
  for sd in ["srcdoc", "SRCDOC", "SrCdOc"] {
    assert!(is_srcdoc_attr(sd));
  }
  assert!(!is_srcdoc_attr("src") && !is_srcdoc_attr("srcset"));
  for ss in ["srcset", "SRCSET", "SrCsEt"] {
    assert!(is_srcset_attr(ss));
  }
  assert!(!is_srcset_attr("src") && !is_srcset_attr("srcdoc"));

  for safe in [
    "", "/", "/relative/path", "/path/with:colon", "/path/to/page", "./this:that", "?query=http://example.com", "?next=//evil.com", "#section:1", "#//section", "page.html", "http://example.com",
    "HTTP://example.com/a?b=1", "https://example.com/path", "HtTpS://example.com", "mailto:user@example.com", "MAILTO:USER@EXAMPLE.COM", "tel:+15551234567", "TeL:911",
  ] {
    assert_borrowed_eq(sanitize_url_attr(safe), safe, "safe url");
  }
  assert_borrowed_eq(sanitize_url_attr(" \t\n\r\x00\x1fhttps://example.com/ok"), "https://example.com/ok", "padded https");
  assert_borrowed_eq(sanitize_url_attr("  \x01/dashboard"), "/dashboard", "padded rel");

  for unsafe_url in [
    "javascript:alert(1)", "JAVASCRIPT:alert(1)", "JaVaScRiPt:alert(1)", "  \t\n\x00javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "java\rscript:alert(1)",
    "vbscript:msgbox(1)", "VBSCRIPT:msgbox(1)", "data:text/html,<script>alert(1)</script>", "DATA:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "blob:https://example.com/123", ":alert(1)",
    "//evil.com/x", "///evil.com/x", "//", "  \t\n\x00//evil.com/x", r"\\evil.com/x", r"/\evil.com/x", r"\/evil.com/x", "/\t/evil.com/x", "/\n/evil.com/x", "/\r/evil.com/x",
  ] {
    assert_borrowed_eq(sanitize_url_attr(unsafe_url), "about:blank", "unsafe url");
  }

  for safe in [
    "", "https://example.com/img.png", "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x", "http://cdn.example.com/small.jpg 480w, https://cdn.example.com/large.jpg 1024w",
    "/images/logo.png 1x, ./images/logo@2x.png 2x, logo@3x.png 3x",
    "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w", "/a.png, /b.png", "/a.png (1,2/3), /b.png 2x",
    "/a.png (1,2) (3,4), https://cdn.example.com/b.png 2x", "/a.png (1,2, javascript:alert(1)", "/a.png ((1,2/3), /b.png 2x", "/a.png,,, /b.png,,", ",,,",
  ] {
    assert_borrowed_eq(sanitize_srcset_attr(safe), safe, "safe srcset");
  }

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
    assert_eq!(sanitize_srcset_attr(input).as_ref(), expected);
  }
}

#[test]
fn srcset_lazy_cow_streaming_parity_and_short_circuit_errors() {
  fn collect_url(input: &str) -> String {
    let mut out = String::new();
    let Ok(()) = visit_sanitized_url_attr::<std::convert::Infallible>(input, |seg| {
      assert!(!seg.is_empty(), "visitor must not emit empty segments for {input:?}");
      out.push_str(seg);
      Ok(())
    });
    out
  }
  fn collect_srcset(input: &str) -> String {
    let mut out = String::new();
    let Ok(()) = visit_sanitized_srcset_attr::<std::convert::Infallible>(input, |seg| {
      assert!(!seg.is_empty(), "visitor must not emit empty segments for {input:?}");
      out.push_str(seg);
      Ok(())
    });
    out
  }

  // Exact pointer identity for clean srcset inputs (zero heap allocations).
  let clean_srcsets = [
    "", "   ", ",,,", "  ,,,  ", "https://example.com/img.png", "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x",
    "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w", "/a.png (1,2/3), /b.png 2x",
    "/a.png ((1,2/3), /b.png 2x", "/a.png,,, /b.png,,",
  ];
  for input in clean_srcsets {
    let sanitized = sanitize_srcset_attr(input);
    match sanitized {
      Cow::Borrowed(borrowed) => {
        assert_eq!(borrowed.as_ptr(), input.as_ptr(), "borrowed pointer mismatch for {input:?}");
        assert_eq!(borrowed.len(), input.len(), "borrowed length mismatch for {input:?}");
      }
      Cow::Owned(_) => panic!("expected Cow::Borrowed for clean srcset {input:?}"),
    }
    assert_eq!(collect_srcset(input), input, "streaming parity mismatch for clean srcset {input:?}");
  }

  // Dirty, mixed, and control-char-trimmed srcset inputs allocate Cow::Owned and match streaming visitor.
  let dirty_srcsets = [
    ("javascript:alert(1)", "about:blank"),
    ("https://example.com/ok.png 1x, javascript:alert(1) 2x", "https://example.com/ok.png 1x, about:blank 2x"),
    ("https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, data:text/html,<svg/> 600w", "https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, about:blank 600w"),
    ("  \x01/ok.png 1x", "  /ok.png 1x"),
    ("  \x00", "  "),
    ("/a.png 1x, \x00 2x", "/a.png 1x,  2x"),
    ("/a.png (1,2/3), //evil.com/x.png 2x, /b.png,,, vbscript:bad(),,", "/a.png (1,2/3), about:blank 2x, /b.png,,, about:blank,,"),
  ];
  for (input, expected) in dirty_srcsets {
    let sanitized = sanitize_srcset_attr(input);
    assert!(matches!(sanitized, Cow::Owned(_)), "expected Cow::Owned for dirty srcset {input:?}");
    assert_eq!(sanitized.as_ref(), expected, "sanitize_srcset_attr mismatch for {input:?}");
    assert_eq!(collect_srcset(input), expected, "visit_sanitized_srcset_attr mismatch for {input:?}");
  }

  // URL streaming parity across clean, padded, empty, and unsafe inputs.
  for input in [
    "", "   \t\x00", "/", "  \x01/dashboard", "https://example.com/path?a=1&b=2#frag", "javascript:alert(1)", "  \t\n\x00javascript:alert(1)", "//evil.com/x", r"/\evil.com/x",
    "data:text/html,<script>alert(1)</script>",
  ] {
    assert_eq!(collect_url(input), sanitize_url_attr(input).as_ref(), "visit_sanitized_url_attr mismatch for {input:?}");
  }

  // Short-circuit error propagation in visit_sanitized_url_attr.
  let mut url_calls = 0usize;
  let url_err = visit_sanitized_url_attr("https://example.com/ok", |seg| {
    url_calls += 1;
    assert_eq!(seg, "https://example.com/ok");
    Err("stop-url")
  });
  assert_eq!(url_err, Err("stop-url"));
  assert_eq!(url_calls, 1);
  let mut empty_url_calls = 0usize;
  assert_eq!(
    visit_sanitized_url_attr::<&str>("  \x00", |_| {
      empty_url_calls += 1;
      Err("must-not-run")
    }),
    Ok(())
  );
  assert_eq!(empty_url_calls, 0);

  // Short-circuit error propagation in visit_sanitized_srcset_attr stops immediately without scanning the rest.
  let mut large = String::from("https://example.com/first.png 1x, javascript:alert(1) 2x");
  for i in 0..500 {
    large.push_str(&format!(", https://example.com/img-{i}.png {w}w", w = i + 100));
  }
  let mut seen = Vec::new();
  let err = visit_sanitized_srcset_attr(&large, |seg| {
    seen.push(seg.to_owned());
    if seen.len() == 4 { Err(42usize) } else { Ok(()) }
  });
  assert_eq!(err, Err(42));
  assert_eq!(seen, vec!["https://example.com/first.png", " 1x,", " ", "about:blank"]);
}

#[test]
fn render_to_string_sanitizes_dangerous_attrs() {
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
    assert!(!rendered.contains(forbidden), "unexpected {forbidden}");
  }
  for expected in [
    r#"<a href="about:blank" class="link">click</a>"#, r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x">"#,
    r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#, r#"<video poster="about:blank"><blockquote cite="about:blank"></blockquote></video>"#,
    r#"<object data="about:blank"><use xlink:href="about:blank"></use></object>"#, r#"<iframe src="about:blank"></iframe>"#, r#"<iframe src="https://example.com/embed"></iframe>"#,
    r#"<a href="/docs/getting-started" title="safe">docs</a>"#, r#"<a href="https://example.com/safe?a=1&amp;b=2" data-href="javascript:kept-custom-attr">ok</a>"#,
    r#"<img srcset="/img/a.png 480w, https://example.com/b.png 1024w">"#,
  ] {
    assert!(rendered.contains(expected), "missing {expected}");
  }
}

#[test]
fn html_node_allowlist_drops_forbidden_tags_and_neutralizes_urls() {
  // HtmlNode allowlist, case normalization, drop tags, and dangerous URL neutralization
  let nodes = FragmentResponse {
    slot_id: 1,
    head: Vec::new(),
    body: FragmentBody::Nodes(vec![
      HtmlNode::element("SECTION")
        .attr("ID", "hero")
        .attr("ClAsS", "card primary")
        .attr("ROLE", "region")
        .attr("ARIA-LABEL", "Welcome")
        .attr("DATA-PATH", "/home")
        .attr("DATA-INDEX", "1")
        .attr("STYLE", "color:red")
        .attr("VERY-LONG-DISALLOWED-ATTRIBUTE-NAME", "drop")
        .child(HtmlNode::element("h1").child("Title & Intro"))
        .child(
          HtmlNode::element("p")
            .attr("title", "hint")
            .child("Hello ")
            .child(HtmlNode::element("strong").child("world"))
            .child(HtmlNode::element("br").child("ignored-void-child"))
            .child(HtmlNode::element("a").attr("href", "https://example.com/docs?a=1&b=2").attr("rel", "noopener noreferrer").attr("target", "_blank").child("Docs")),
        )
        .child(HtmlNode::element("img").attr("src", "/img/logo.png").attr("srcset", "/img/logo-1x.png 1x, https://cdn.example.com/logo-2x.png 2x").attr("alt", "Logo")),
    ]),
  };
  assert_eq!(
    render_sync(nodes.into_html().expect("into_html")),
    r#"<section id="hero" class="card primary" role="region" aria-label="Welcome" data-path="/home" data-index="1"><h1>Title &amp; Intro</h1><p title="hint">Hello <strong>world</strong><br><a href="https://example.com/docs?a=1&amp;b=2" rel="noopener noreferrer" target="_blank">Docs</a></p><img src="/img/logo.png" srcset="/img/logo-1x.png 1x, https://cdn.example.com/logo-2x.png 2x" alt="Logo"></section>"#
  );

  for forbidden_tag in [
    "script", "SCRIPT", "style", "iframe", "object", "embed", "svg", "math", "template", "textarea", "title", "base", "meta", "link", "noembed", "noframes", "noscript", "xmp", "plaintext", "applet",
    "form", "input", "button", "select", "custom-unknown-tag", "bad>tag",
  ] {
    let resp = FragmentResponse {
      slot_id: 2,
      head: Vec::new(),
      body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("a"), HtmlNode::element(forbidden_tag).attr("src", "https://evil.test").child("evil()"), HtmlNode::element("p").child("b")]),
    };
    assert_eq!(render_sync(resp.into_html().expect("into_html")), "<p>a</p><p>b</p>");
  }

  let evil = FragmentResponse {
    slot_id: 3,
    head: Vec::new(),
    body: FragmentBody::Nodes(vec![
      HtmlNode::element("div")
        .attr("class", "ok")
        .attr("onclick", "evil()")
        .attr("ONMOUSEOVER", "alert(3)")
        .attr("srcdoc", "<script>1</script>")
        .attr("style", "color:red")
        .attr("bad attr", "dropped")
        .child(HtmlNode::element("iframe").attr("srcdoc", "<script>1</script>").child("x"))
        .child(HtmlNode::text("</template><script>alert(1)</script> & 1 < 2"))
        .child(HtmlNode::element("a").attr("href", "javascript:alert(1)").child("js"))
        .child(HtmlNode::element("a").attr("href", "//evil.com/x").child("rel"))
        .child(HtmlNode::element("img").attr("src", "vbscript:msgbox(1)").attr("srcset", "javascript:alert(1) 1x, https://cdn.example.com/ok.png 2x, //evil.com/x.png 3x").attr("alt", "pic")),
    ]),
  };
  assert_eq!(
    render_sync(evil.into_html().expect("into_html")),
    concat!(
      r#"<div class="ok">&lt;/template&gt;&lt;script&gt;alert(1)&lt;/script&gt; &amp; 1 &lt; 2"#, r#"<a href="about:blank">js</a><a href="about:blank">rel</a>"#,
      r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x" alt="pic"></div>"#,
    )
  );
  assert_eq!(render_sync(HeadElement::Link { rel: "stylesheet".to_owned(), href: "//evil.com/style.css".to_owned() }.into_html()), "");
  assert_eq!(render_sync(HeadElement::Link { rel: "canonical".to_owned(), href: "//evil.com/page".to_owned() }.into_html()), r#"<link rel="canonical" href="about:blank">"#);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn suspense_template_persists_raw_text_element_foreign_and_split_modes() {
  use super::{collect_slot, slot_template_body};

  for tag in ["textarea", "style", "script", "title", "xmp", "iframe", "noembed", "noframes", "noscript"] {
    let chunk = collect_slot(fragment([h(tag).child(raw("<template>")), raw("</template><script>alert(1)</script>")])).await;
    assert_eq!(slot_template_body(&chunk), format!("<{tag}><template></{tag}>&lt;/template><script>alert(1)</script>"));
  }
  for (node, expected) in [
    (fragment([h("textarea").child(h("template").child("hi")), raw("</template>")]), "<textarea><template>hi&lt;/template></textarea>&lt;/template>"),
    (fragment([h("plaintext").child(raw("<template>")), h("template").child("x"), raw("</template>")]), "&lt;plaintext><template><template>x</template></template>"),
    (fragment([h("script").child(raw("<!-- <script>")), raw("<template></script></template>")]), "<script><!-- <script></script><template></script>&lt;/template>"),
    (h("svg").child(h("style").child(raw("</template><script>alert(1)</script>"))), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (h("svg").child(h("style").child(raw("<template>")).child(raw("</template>"))), "<svg><style><template>&lt;/template></style></svg>"),
    (fragment([h("svg").child(h("title").child(raw("<template></template>"))), raw("</template>")]), "<svg><title><template></template></title></svg>&lt;/template>"),
  ] {
    assert_eq!(slot_template_body(&collect_slot(node).await), expected);
  }

  for (chunks, expected) in [
    (vec!["<!-- <template> ", "still comment ", "-->", "<template>ok</template></template>"], "<!-- <template> still comment --><template>ok</template>&lt;/template>"),
    (vec!["<!-- <template> ", "x --!>", "<template>ok</template></template>"], "<!-- <template> x --!><template>ok</template>&lt;/template>"),
    (vec!["<!foo <template>", " bar>", "<template>ok</template></template>"], "<!foo <template> bar><template>ok</template>&lt;/template>"),
    (vec!["<svg><![CDATA[ <template>", " ]]>", "</svg></template>"], "<svg><![CDATA[ <template> ]]></svg>&lt;/template>"),
    (vec!["<textarea>hello <template>", " world", "</textarea></template>"], "<textarea>hello <template> world</textarea>&lt;/template>"),
    (vec!["<noscript><template>", "</template>", "</noscript></template>"], "<noscript><template>&lt;/template></noscript>&lt;/template>"),
    (vec!["<script><!-- ", "<script>", "</script><template>--></script></template>"], "<script><!-- <script></script><template>--></script>&lt;/template>"),
    (vec!["<script><!-- ", "-->", "<template></script></template>"], "<script><!-- --><template></script>&lt;/template>"),
    (vec!["<div data-x=\"1", "\"></template><script>alert(1)</script>"], "<div data-x=\"1\">&lt;/template><script>alert(1)</script>"),
    (vec!["<div data-x=\"1", "\"><template></template>"], "<div data-x=\"1\"><template></template>"),
    (vec!["<div data-x=\"1", "><template>\"></template>"], "<div data-x=\"1><template>\">&lt;/template>"),
    (vec!["<textarea>hello </text", "area></template></textarea>"], "<textarea>hello </textarea>&lt;/template></textarea>"),
    (vec!["<textarea>hello </text", "area><template></template>"], "<textarea>hello </textarea><template></template>"),
    (vec!["<textarea>hello </textarea ", "></template></textarea>"], "<textarea>hello </textarea >&lt;/template></textarea>"),
    (vec!["<!--", "></template>-->"], "<!-->&lt;/template>-->"),
    (vec!["<!--", "-><template></template>"], "<!---><template></template>"),
    (vec!["<!-- foo --", "></template>-->"], "<!-- foo -->&lt;/template>-->"),
    (vec!["<!-", "- foo ><template>--></template>"], "<!-- foo ><template>-->&lt;/template>"),
    (vec!["<svg><![CDATA[foo]", "]></template>]]>"], "<svg><![CDATA[foo]]>&lt;/template>]]>"),
    (vec!["<script><!-- <script></script", "></template></script>"], "<script><!-- <script></script>&lt;/template></script>"),
    (vec!["</div a=\"<script>\">", "</template><img src=x onerror=alert(1)></script>"], "</div a=\"<script>\">&lt;/template><img src=x onerror=alert(1)></script>"),
    (vec!["<script></script a=\"><script>\">", "</template><img src=x onerror=alert(1)></script>"], "<script></script a=\"><script>\">&lt;/template><img src=x onerror=alert(1)></script>"),
    (vec!["<template></template a=\"<script>\">", "</template><img src=x onerror=alert(1)></script>"], "<template></template a=\"<script>\">&lt;/template><img src=x onerror=alert(1)></script>"),
    (
      vec!["<svg><foreignObject><p><hr>", "</foreignObject><style></template><img src=x onerror=alert(1)></style>"],
      "<svg><foreignObject><p><hr></foreignObject><style>&lt;/template><img src=x onerror=alert(1)></style>",
    ),
  ] {
    let chunk = collect_slot(fragment(chunks.iter().copied().map(raw))).await;
    assert_eq!(slot_template_body(&chunk), expected, "failed for {chunks:?}");
  }

  // Split-chunk </template> breakouts, single-byte splits, nested <template>, unclosed nested <template>, and partial prefixes
  for (chunks, expected) in [
    (vec!["</tem", "plate><script>alert(1)</script>"], "&lt;/template><script>alert(1)</script>"),
    (vec!["</TeM", "pLaTe><script>alert(1)</script>"], "&lt;/TeMpLaTe><script>alert(1)</script>"),
    (vec!["</tem", "plate >x"], "&lt;/template >x"),
    (vec!["</tem", "plate\t>x"], "&lt;/template\t>x"),
    (vec!["</tem", "plate/>x"], "&lt;/template/>x"),
    (vec!["</template", "-box>"], "</template-box>"),
    (vec!["</tem", "</template>"], "</tem&lt;/template>"),
    (vec!["<", "/", "t", "e", "m", "p", "l", "a", "t", "e", ">", "<script>alert(1)</script>"], "&lt;/template><script>alert(1)</script>"),
    (vec!["<", "t", "e", "m", "p", "l", "a", "t", "e", ">", "ok", "<", "/", "t", "e", "m", "p", "l", "a", "t", "e", ">"], "<template>ok</template>"),
    (vec!["<tem", "plate>inner</tem", "plate></tem", "plate><script>xss()</script>"], "<template>inner</template>&lt;/template><script>xss()</script>"),
    (vec!["<tem", "plate>unclosed"], "<template>unclosed</template>"),
    (vec!["<template><template>deep"], "<template><template>deep</template></template>"),
    (vec!["hello</tem"], "hello&lt;/tem"),
    (vec!["hello</template"], "hello&lt;/template"),
  ] {
    let chunk = collect_slot(fragment(chunks.iter().copied().map(raw))).await;
    assert_eq!(slot_template_body(&chunk), expected, "failed split case {chunks:?}");
  }

  // Partial prefix followed by non-raw nodes (Html::Text, Html::Element, Frame::Close)
  for (node, expected) in [
    (fragment([raw("a</tem"), Html::from("plate>")]), "a&lt;/template&gt;"),
    (fragment([raw("a</template"), Html::from(" world")]), "a&lt;/template world"),
    (fragment([raw("a</tem"), h("span").text("b")]), "a&lt;/tem<span>b</span>"),
    (h("div").child(raw("a</tem")), "<div>a&lt;/tem</div>"),
    (h("template").child(raw("<template>inner</template>")), "<template><template>inner</template></template>"),
    (fragment([h("template").child(h("p").text("ok")), raw("</tem"), raw("plate><script>1</script>")]), "<template><p>ok</p></template>&lt;/template><script>1</script>"),
  ] {
    assert_eq!(slot_template_body(&collect_slot(node).await), expected);
  }

  let repeated = "x".repeat(32) + "</text";
  let mut adversarial = Vec::with_capacity(4_002);
  adversarial.push(raw("<textarea>"));
  adversarial.extend((0..4_000).map(|_| raw(repeated.clone())));
  adversarial.push(raw("area></template>"));
  let body = slot_template_body(&collect_slot(fragment(adversarial)).await).to_owned();
  assert!(!body.to_ascii_lowercase().contains("</template"));
  assert_eq!(body, format!("<textarea>{}area>&lt;/template>", repeated.repeat(4_000)));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn suspense_template_confines_self_closing_raw_tags_and_structured_plaintext() {
  use super::{collect_slot, collect_stream, doc, slot_template_body};

  // 1. Self-closing HTML raw-text / RCDATA tags in Html::Raw must still enter raw mode and close before </template>.
  for tag in ["script", "style", "textarea", "title", "xmp", "noembed", "noframes", "iframe", "noscript"] {
    let bare = format!("<{tag}/>");
    let chunk = collect_slot(raw(bare.clone())).await;
    assert_eq!(slot_template_body(&chunk), format!("<{tag}/></{tag}>"), "missing close tag for {bare}");
    assert!(chunk.ends_with("</template><script>$cordisRC(0)</script></body></html>"));

    let with_breakout = format!("<{tag}/></template><p>after</p>");
    let chunk = collect_slot(raw(with_breakout.clone())).await;
    assert_eq!(slot_template_body(&chunk), format!("<{tag}/>&lt;/template><p>after</p></{tag}>"), "breakout failed for {with_breakout}");

    let with_explicit_close = format!("<{tag}/></{tag}>");
    let chunk = collect_slot(raw(with_explicit_close.clone())).await;
    assert_eq!(slot_template_body(&chunk), with_explicit_close, "duplicate close tag for {with_explicit_close}");
  }

  for (chunks, expected) in [
    (vec!["<script type=\"text/javascript\"/>"], "<script type=\"text/javascript\"/></script>"),
    (vec!["<style media=\"screen\"/>"], "<style media=\"screen\"/></style>"),
    (vec!["<textarea rows=\"2\"/>"], "<textarea rows=\"2\"/></textarea>"),
    (vec!["<title data-a=\"1\"/>"], "<title data-a=\"1\"/></title>"),
    (vec!["<iframe src=\"/x\"/>"], "<iframe src=\"/x\"/></iframe>"),
    (vec!["<script", "/>"], "<script/></script>"),
    (vec!["<script/", ">"], "<script/></script>"),
    (vec!["<script type=\"text/javascript\"", "/>"], "<script type=\"text/javascript\"/></script>"),
    (vec!["<script/"], "<script/></script>"),
    // Foreign SVG/MathML content still supports self-closing tags without spurious closing tags.
    (vec!["<svg><script/></svg>"], "<svg><script/></svg>"),
    (vec!["<svg><style/></svg>"], "<svg><style/></svg>"),
    (vec!["<svg><title/></svg>"], "<svg><title/></svg>"),
    (vec!["<math><style/></math>"], "<math><style/></math>"),
    // Self-closing <svg/> stays in HTML context, so a following <script/> must close.
    (vec!["<svg/><script/>"], "<svg/><script/></script>"),
  ] {
    let chunk = collect_slot(fragment(chunks.iter().copied().map(raw))).await;
    assert_eq!(slot_template_body(&chunk), expected, "failed for {chunks:?}");
    assert!(chunk.ends_with("</template><script>$cordisRC(0)</script></body></html>"));
  }

  // 2. Structured Html::Element("plaintext", ...) and case variants are neutralized inside Suspense templates.
  for (node, expected) in [
    (h("plaintext").child("hello"), "&lt;plaintext>hello"),
    (h("PLAINTEXT").attr("id", "p1").child("hello"), "&lt;PLAINTEXT id=\"p1\">hello"),
    (h("PlainText").attr("title", "</template>").child(raw("</template><script>xss()</script>")), "&lt;PlainText title=\"&lt;/template&gt;\">&lt;/template><script>xss()</script>"),
    (fragment([h("plaintext").child(raw("<template>inner")), raw("</template></template>")]), "&lt;plaintext><template>inner</template>&lt;/template>"),
    (h("div").child(h("plaintext").child(h("span").text("ok"))), "<div>&lt;plaintext><span>ok</span></div>"),
    // Inside an RCDATA element like <textarea>, <plaintext> is literal text and does not enter PLAINTEXT state.
    (h("textarea").child(h("plaintext").child("ok")), "<textarea><plaintext>ok</plaintext></textarea>"),
  ] {
    let chunk = collect_slot(node).await;
    assert_eq!(slot_template_body(&chunk), expected);
    assert!(chunk.ends_with("</template><script>$cordisRC(0)</script></body></html>"));
  }

  // Deferred Html::Head inside Suspense also neutralizes structured plaintext.
  let head_chunk = collect_slot(fragment([Html::Head(vec![h("plaintext").child("in-head")]), h("p").text("ok")])).await;
  assert_eq!(
    head_chunk,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\">&lt;plaintext>in-head</template><script>$cordisRC(0)</script></body></html>"
  );

  // 3. Multi-boundary out-of-order streaming with CSP nonce: swap scripts and later chunks stay outside/intact.
  let page = doc(
    Vec::<Html>::new(),
    [
      suspense("loading-0", async { raw("<script type=\"text/javascript\"/>") }),
      suspense("loading-1", async { h("PLAINTEXT").attr("data-k", "v").child(raw("</template>swallow")) }),
      suspense("loading-2", async { h("p").text("third-slot") }),
    ],
  );
  let chunks = collect_stream(page, Some(RenderOptions::default().with_nonce("n123"))).await;
  let full = chunks.concat();
  assert!(
    full.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><script type=\"text/javascript\"/></script></template><script nonce=\"n123\">$cordisRC(0)</script>"),
    "slot 0 not properly confined: {full}"
  );
  assert!(
    full.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\">&lt;PLAINTEXT data-k=\"v\">&lt;/template>swallow</template><script nonce=\"n123\">$cordisRC(1)</script>"),
    "slot 1 not properly confined: {full}"
  );
  assert!(full.contains("<template id=\"cordis-c-2\" data-cordis-c=\"2\"><p>third-slot</p></template><script nonce=\"n123\">$cordisRC(2)</script>"), "slot 2 missing or swallowed: {full}");
}

#[test]
fn scan_close_tag_exact_status_and_decode_entities() {
  for (src, tag, expected) in [
    ("</Header>rest", "Header", Some(9)),
    ("</Header \t>rest", "Header", Some(11)),
    ("</Header/>rest", "Header", Some(10)),
    ("</Header/x>rest", "Header", Some(11)),
    ("</Header a=\">\">rest", "Header", Some(13)),
    ("</header>rest", "Header", None),
    ("</HEADER>rest", "Header", None),
    ("</HeAdEr>rest", "Header", None),
    ("</HeaderExtra>rest", "Header", None),
    ("</Header-1>rest", "Header", None),
    ("</ Header>rest", "Header", None),
    ("<Header>rest", "Header", None),
  ] {
    assert_eq!(scan_close_tag_exact(src, tag), expected);
  }
  for (src, tag, expected) in [
    ("</DIV>rest", "div", CloseTagScan::Matched(6)),
    ("</div \t>rest", "div", CloseTagScan::Matched(8)),
    ("</divx>rest", "div", CloseTagScan::NoMatch),
    ("</span >rest", "div", CloseTagScan::NoMatch),
    ("</div", "div", CloseTagScan::NoMatch),
    ("</div  unclosed", "div", CloseTagScan::NoGt),
    ("</DIV/unclosed", "div", CloseTagScan::NoGt),
    ("</div a=\">unclosed", "div", CloseTagScan::Matched(10)),
  ] {
    assert_eq!(scan_close_tag_status(src, tag), expected);
  }
  for (src, tag, expected) in [
    ("</Card>rest", "Card", CloseTagScan::Matched(7)),
    ("</Card \n>rest", "Card", CloseTagScan::Matched(9)),
    ("</card>rest", "Card", CloseTagScan::NoMatch),
    ("</card  unclosed", "Card", CloseTagScan::NoMatch),
    ("</CardExtra>", "Card", CloseTagScan::NoMatch),
    ("</Card", "Card", CloseTagScan::NoMatch),
    ("</Card  unclosed", "Card", CloseTagScan::NoGt),
    ("</Card/unclosed", "Card", CloseTagScan::NoGt),
    ("</Card a=\">unclosed", "Card", CloseTagScan::Matched(11)),
  ] {
    assert_eq!(scan_close_tag_exact_status(src, tag), expected);
  }

  assert_borrowed_eq(decode_entities("plain text / café 🚀"), "plain text / café 🚀", "decode_entities plain");
  for (input, expected) in [
    ("&amp;&lt;&gt;&quot;&apos;&colon;&tab;&newline;&sol;&bsol;", "&<>\"':\t\n/\\"),
    ("&AMP;&LT;&GT;&QUOT;&APOS;&COLON;&TAB;&NewLine;&SOL;&BSOL;", "&<>\"':\t\n/\\"),
    ("java&#115;cript&#58;&#x61;lert&#X28;1&#41;", "javascript:alert(1)"),
    ("&#0;&#x110000;&#xD800;", "\u{FFFD}\u{FFFD}\u{FFFD}"),
    ("a&#58b", "a:b"),
    ("&unknown;&&colon&#;", "&unknown;&&colon&#;"),
    ("&ééé;&日本語;&🚀colon;&colon;", "&ééé;&日本語;&🚀colon;:"),
  ] {
    assert_eq!(decode_entities(input).as_ref(), expected);
  }
}

#[test]
fn html_node_blocks_dom_clobbering_ids_and_data_cordis_attrs() {
  for blocked_id in [
    "cordis-s-0", "cordis-c-1", "cordis-head-2", "cordis-live", "CORDIS-S-99", "  cordis-live  ", "$cordisRC", "$cordisIslands", "cordis", "window", "DOCUMENT", "location", "currentScript",
    "__proto__", "constructor", "prototype", "toString", "", "   ",
  ] {
    assert!(is_blocked_fragment_id(blocked_id), "helper must block {blocked_id:?}");
    let node = HtmlNode::element("div").attr("id", blocked_id).attr("class", "kept").child("hi");
    assert_eq!(render_sync(node.into_html()), r#"<div class="kept">hi</div>"#, "HtmlNode id {blocked_id:?} must be blocked");
    let elem = h("div").attr("id", blocked_id).attr("ID", blocked_id).attr("class", "kept").text("hi");
    assert_eq!(render_sync(elem), r#"<div class="kept">hi</div>"#, "Html::Element id {blocked_id:?} must be blocked");
  }
  assert!(!is_blocked_fragment_id("safe-section"));

  for reserved in ["data-cordis", "data-cordis-s", "DATA-CORDIS-ISLAND", "data-cordis-client", "data-cordis-props", "data-cordisx"] {
    assert!(is_reserved_cordis_attr(reserved), "helper must block {reserved:?}");
  }
  assert!(!is_reserved_cordis_attr("data-safe"));

  let reserved_data = HtmlNode::element("section")
    .attr("id", "safe-section")
    .attr("data-cordis-s", "0")
    .attr("DATA-CORDIS-ISLAND", "Evil")
    .attr("data-cordis-client", "load")
    .attr("data-cordis-props", "AAAA")
    .attr("data-cordis", "1")
    .attr("data-cordisx", "1")
    .attr("data-safe", "ok")
    .attr("aria-label", "Region")
    .child("body");
  assert_eq!(render_sync(reserved_data.into_html()), r#"<section id="safe-section" data-safe="ok" aria-label="Region">body</section>"#);

  let elem_reserved = h("section")
    .attr("id", "safe-section")
    .attr("data-cordis-s", "0")
    .attr("DATA-CORDIS-ISLAND", "Evil")
    .attr("data-cordis-props", "AAAA")
    .attr("data-cordis", "1")
    .attr("data-safe", "ok")
    .text("body");
  assert_eq!(render_sync(elem_reserved), r#"<section id="safe-section" data-safe="ok">body</section>"#);
}

#[test]
fn head_element_link_rel_allowlist_and_new_metadata_variants() {
  for disallowed_rel in ["stylesheet", "STYLESHEET", "import", "modulepreload", "preload", "prefetch", "manifest", "canonical stylesheet", "evil", ""] {
    let el = HeadElement::Link { rel: disallowed_rel.into(), href: "/assets/a".into() };
    assert_eq!(render_sync(el.clone().into_html()), "", "rel {disallowed_rel:?} must be blocked in IntoHtml");
    assert_eq!(render_head_elements(&[el]), "", "rel {disallowed_rel:?} must be blocked in render_head_elements");
  }
  for (rel, canonical) in [
    ("canonical", "canonical"),
    ("ICON", "icon"),
    (" alternate ", "alternate"),
    ("author", "author"),
    ("license", "license"),
    ("help", "help"),
    ("prev", "prev"),
    ("next", "next"),
    ("nofollow", "nofollow"),
    ("noopener", "noopener"),
    ("noreferrer", "noreferrer"),
  ] {
    let el = HeadElement::Link { rel: rel.into(), href: "/docs/x".into() };
    let expected = format!(r#"<link rel="{canonical}" href="/docs/x">"#);
    assert_eq!(render_sync(el.clone().into_html()), expected);
    assert_eq!(render_head_elements(&[el]), expected);
  }
  for (rel, canonical) in [("dns-prefetch", "dns-prefetch"), ("preconnect", "preconnect")] {
    let same_origin = HeadElement::Link { rel: rel.into(), href: "/assets".into() };
    let expected = format!(r#"<link rel="{canonical}" href="/assets">"#);
    assert_eq!(render_sync(same_origin.clone().into_html()), expected);
    assert_eq!(render_head_elements(&[same_origin]), expected);
    let cross_origin = HeadElement::Link { rel: rel.into(), href: "https://example.com/x".into() };
    assert_eq!(render_sync(cross_origin.clone().into_html()), "");
    assert_eq!(render_head_elements(&[cross_origin]), "");
  }

  // OpenGraph PropertyMeta, safe SEO Meta, Charset, HttpEquiv, and same-origin Preload validation & rendering
  let valid_els = vec![
    HeadElement::Meta { name: "description".into(), content: "Safe <desc>".into() },
    HeadElement::Meta { name: "twitter:card".into(), content: "summary".into() },
    HeadElement::PropertyMeta { property: "og:title".into(), content: "Cordis <SSR>".into() },
    HeadElement::Charset("UTF-8".into()),
    HeadElement::HttpEquiv { http_equiv: "X-UA-Compatible".into(), content: "IE=edge".into() },
    HeadElement::HttpEquiv { http_equiv: "content-language".into(), content: "en".into() },
    HeadElement::Preload { href: "/fonts/inter.woff2".into(), as_type: "FONT".into(), crossorigin: Some("ANONYMOUS".into()) },
    HeadElement::Preload { href: "/hero.webp".into(), as_type: "image".into(), crossorigin: None },
    HeadElement::Preload { href: "/theme.css".into(), as_type: "style".into(), crossorigin: Some("".into()) },
  ];
  let expected_valid = concat!(
    r#"<meta name="description" content="Safe &lt;desc&gt;">"#, r#"<meta name="twitter:card" content="summary">"#, r#"<meta property="og:title" content="Cordis &lt;SSR&gt;">"#,
    r#"<meta charset="utf-8">"#, r#"<meta http-equiv="x-ua-compatible" content="IE=edge">"#, r#"<meta http-equiv="content-language" content="en">"#,
    r#"<link rel="preload" href="/fonts/inter.woff2" as="font" crossorigin="anonymous">"#, r#"<link rel="preload" href="/hero.webp" as="image">"#,
    r#"<link rel="preload" href="/theme.css" as="style" crossorigin="">"#,
  );
  assert_eq!(render_head_elements(&valid_els), expected_valid);
  assert_eq!(render_sync(fragment(valid_els.into_iter().map(IntoHtml::into_html))), expected_valid);

  // Fail-closed: non-allowlisted Meta/PropertyMeta, invalid Link/Preload URLs, and blocked Charset/HttpEquiv are dropped
  let blocked_els = vec![
    HeadElement::Meta { name: "referrer".into(), content: "unsafe-url".into() },
    HeadElement::Meta { name: "x-custom".into(), content: "blocked".into() },
    HeadElement::PropertyMeta { property: "   ".into(), content: "x".into() },
    HeadElement::Link { rel: "canonical".into(), href: "relative/no-slash".into() },
    HeadElement::Link { rel: "canonical".into(), href: "/bad path".into() },
    HeadElement::Charset("utf-7".into()),
    HeadElement::Charset("utf-16".into()),
    HeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "0;url=https://evil.test".into() },
    HeadElement::HttpEquiv { http_equiv: "Set-Cookie".into(), content: "a=1".into() },
    HeadElement::HttpEquiv { http_equiv: "Content-Security-Policy".into(), content: "default-src *".into() },
    HeadElement::HttpEquiv { http_equiv: "content-type".into(), content: "text/html; charset=utf-7".into() },
    HeadElement::Preload { href: "https://cdn.example.com/f.woff2".into(), as_type: "font".into(), crossorigin: None },
    HeadElement::Preload { href: "//evil.com/f.woff2".into(), as_type: "font".into(), crossorigin: None },
    HeadElement::Preload { href: "/\\evil.com/f.woff2".into(), as_type: "font".into(), crossorigin: None },
    HeadElement::Preload { href: "javascript:alert(1)".into(), as_type: "style".into(), crossorigin: Some("".into()) },
    HeadElement::Preload { href: "/evil.js".into(), as_type: "script".into(), crossorigin: None },
    HeadElement::Preload { href: "/doc.html".into(), as_type: "document".into(), crossorigin: None },
    HeadElement::Preload { href: "/f.woff2".into(), as_type: "font".into(), crossorigin: Some("evil".into()) },
    HeadElement::Preload { href: "https://evil.example/track.png".into(), as_type: "image".into(), crossorigin: None },
    HeadElement::Preload { href: "//evil.example/track.png".into(), as_type: "image".into(), crossorigin: None },
  ];
  assert_eq!(render_head_elements(&blocked_els), "");
  assert_eq!(render_sync(fragment(blocked_els.into_iter().map(IntoHtml::into_html))), "");
}

#[test]
fn deep_html_node_and_html_iterative_conversion_render_and_drop() {
  const DEPTH: usize = 20_000;
  let mut node = HtmlNode::text("leaf");
  for _ in 0..DEPTH {
    node = HtmlNode::element("div").child(node);
  }
  // Drop a deeply nested HtmlNode directly without stack overflow
  let cloned_for_drop = {
    let mut n = HtmlNode::text("drop-only");
    for _ in 0..DEPTH {
      n = HtmlNode::element("span").child(n);
    }
    n
  };
  drop(cloned_for_drop);

  // Convert deeply nested HtmlNode -> Html iteratively and drop an unrendered Html directly
  let html_for_drop = {
    let mut n = HtmlNode::text("drop-html");
    for _ in 0..DEPTH {
      n = HtmlNode::element("div").child(n);
    }
    n.into_html()
  };
  drop(html_for_drop);

  // Convert & render deeply nested HtmlNode iteratively
  let rendered = render_sync(node.into_html());
  assert_eq!(rendered.len(), DEPTH * ("<div>".len() + "</div>".len()) + "leaf".len());
  assert!(rendered.starts_with("<div><div>") && rendered.contains("<div>leaf</div>") && rendered.ends_with("</div></div>"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn svg_and_mathml_foreign_content_does_not_latch_raw_mode() {
  use super::{collect_slot, slot_template_body};

  for (chunks, expected) in [
    (vec!["<svg><title/></svg><template>ok</template>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<svg><style/></svg><template>ok</template>"], "<svg><style/></svg><template>ok</template>"),
    (vec!["<math><title/></math><template>ok</template>"], "<math><title/></math><template>ok</template>"),
    (vec!["<svg><title/>", "</svg><template>ok</template>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<svg><ti", "tle/>", "</svg><tem", "plate>ok</tem", "plate>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<svg><style/>", "</svg><template>ok</template></template>"], "<svg><style/></svg><template>ok</template>&lt;/template>"),
    (vec!["<svg><script/></svg><template>ok</template>"], "<svg><script/></svg><template>ok</template>"),
    (vec!["<svg><title>svg title</title></svg><template>ok</template>"], "<svg><title>svg title</title></svg><template>ok</template>"),
  ] {
    let chunk = collect_slot(fragment(chunks.iter().copied().map(raw))).await;
    assert_eq!(slot_template_body(&chunk), expected, "failed foreign-content case {chunks:?}");
  }

  let structured = fragment([h("svg").child(h("title").text("icon")), h("template").child(h("span").text("ok")), raw("</template>")]);
  assert_eq!(slot_template_body(&collect_slot(structured).await), "<svg><title>icon</title></svg><template><span>ok</span></template>&lt;/template>");
}

#[test]
fn head_element_style_meta_property_and_link_security_hardening() {
  // 1. HeadElement::Style rejects dangerous CSS constructs including comment-splitting and hex escapes
  let dangerous_styles = [
    "@import url('https://evil.test/x.css');", "@IMPORT \"https://evil.test/x.css\";", "@im/**/port \"https://evil.test/x.css\";", "@\\69mport \"https://evil.test/x.css\";",
    "\\40import \"https://evil.test/x.css\";", "@charset \"utf-7\";", "div { width: expression(alert(1)); }", "div { width: EXPR/**/ESSION (alert(1)); }", "div { width: expr\\65ssion(alert(1)); }",
    "div { background: url(https://evil.test/leak); }", "div { background: u/**/rl(https://evil.test/leak); }", "div { background: \\75rl(https://evil.test/leak); }",
    "div { background: image-set(\"https://evil.test/a.png\" 1x); }", "div { background: -webkit-image-set(\"https://evil.test/a.png\" 1x); }", "div { background: javascript:alert(1); }",
    "div { background: java/**/script:alert(1); }", "div { background: vbscript:msgbox(1); }", "div { background: data:text/html,<script>1</script>; }", "div { -moz-binding: url('x.xml#xss'); }",
    "div { -moz-/**/binding: none; }", "div { behavior: url(xss.htc); }", "div { *behavior: none; }", "div { _behavior : none; }", "div { color: red\0; }", "div { /* unclosed comment",
    // Quoted comment bypasses (double quotes, single quotes, escaped quotes/backslashes, quotes inside comments, bad strings)
    r#"input[value^="a"] { content: "/*"; background: url(https://evil.example/a); content: "*/"; }"#, r#"div { content: '/*'; background: url(https://evil.example/a); content: '*/'; }"#,
    r#"div { content: "/*"; background: image-set("https://evil.example/a.png" 1x); content: "*/"; }"#,
    r#"div { content: "/*"; background: -webkit-image-set("https://evil.example/a.png" 1x); content: "*/"; }"#, r#"div { content: "/*"; @import "https://evil.example/x.css"; content: "*/"; }"#,
    r#"div { content: "/*"; @charset "utf-7"; content: "*/"; }"#, r#"div { content: "/*"; width: expression(alert(1)); content: "*/"; }"#,
    r#"div { content: "/*"; background: javascript:alert(1); content: "*/"; }"#, r#"div { content: "/*"; background: vbscript:msgbox(1); content: "*/"; }"#,
    r#"div { content: "/*"; background: data:text/html,xss; content: "*/"; }"#, r#"div { content: "/*"; -moz-binding: none; content: "*/"; }"#,
    r#"div { content: "/*"; behavior: none; content: "*/"; }"#, r#"div { content: "\"/*"; background: url(https://evil.example/a); content: "*/"; }"#,
    r#"div { content: '\'/*'; background: url(https://evil.example/a); content: '*/'; }"#, r#"div { content: "\\"; background: url(https://evil.example/a); /*"; */ }"#,
    r#"div { /* " */ background: url(https://evil.example/a); /* " */ }"#, r#"div { /* ' */ background: url(https://evil.example/a); /* ' */ }"#, "div { content: \"line1\nline2\"; }",
    "div { content: 'line1\rline2'; }", "div { content: \"line1\x0Cline2\"; }", r#"div { content: "unclosed"#, r#"div { content: 'unclosed"#, "div { content: \"trailing-escape\\",
  ];
  for css in dangerous_styles {
    let el = HeadElement::Style(css.to_owned());
    assert!(!is_safe_head_element(&el), "CSS must be rejected: {css:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), "", "CSS must not render: {css:?}");
    assert_eq!(render_sync(el.clone().into_html()), "", "CSS must not convert to Html: {css:?}");
    let frag = FragmentResponse { slot_id: 0, head: vec![el], body: FragmentBody::Text("ok".into()) };
    assert_eq!(render_sync(frag.into_html().expect("frag html")), "ok", "FragmentResponse must drop unsafe style: {css:?}");
  }

  // Benign CSS including scroll-behavior / overscroll-behavior, quoted strings, escaped newlines, and comments is preserved
  for safe_css in [
    "html { scroll-behavior: smooth; overscroll-behavior: contain; }", "body { color: #111; /* safe comment */ margin: 0; }",
    "body { font-family: \"Inter\", 'Helvetica Neue', sans-serif; /* \"theme\" */ content: \"ok\"; }", "div { content: \"hello \\\nworld\"; }", "div { content: \"hello \\\r\nworld\"; }",
    ".card { display: grid; gap: 1rem; }",
  ] {
    let el = HeadElement::Style(safe_css.to_owned());
    assert!(is_safe_head_element(&el), "safe CSS must be allowed: {safe_css:?}");
    let rendered = render_head_elements(std::slice::from_ref(&el));
    assert_eq!(rendered, format!("<style>{safe_css}</style>"));
    assert_eq!(render_sync(el.clone().into_html()), rendered);
    let frag = FragmentResponse { slot_id: 0, head: vec![el], body: FragmentBody::Text("ok".into()) };
    assert_eq!(render_sync(frag.into_html().expect("frag html")), format!("{rendered}ok"));
  }

  // 2. HeadElement::Meta & PropertyMeta allowlist enforcement
  for bad_meta in [
    "http-equiv", "HTTP-EQUIV", "refresh", "Refresh", "content-security-policy", "Content-Security-Policy", "set-cookie", "Set-Cookie", "referrer", "Referrer", "origin-trial", "x-arbitrary",
    "desc\"x", "description\r\n", "description\0", "  ", "", "twitter:", "og:", "twitter:bad name", "twitter:bad\tname",
  ] {
    let el = HeadElement::Meta { name: bad_meta.to_owned(), content: "val".to_owned() };
    assert!(!is_safe_head_element(&el), "meta name must be rejected: {bad_meta:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), "");
    assert_eq!(render_sync(el.into_html()), "");
  }
  for good_meta in [
    "description", "robots", "viewport", "author", "keywords", "theme-color", "color-scheme", "generator", "application-name", "twitter:card", "twitter:title", "twitter:image:alt", "og:title",
    "dc.title", "apple-mobile-web-app-capable",
  ] {
    let el = HeadElement::Meta { name: good_meta.to_owned(), content: "ok".to_owned() };
    assert!(is_safe_head_element(&el), "meta name must be allowed: {good_meta:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), format!(r#"<meta name="{good_meta}" content="ok">"#));
  }

  for bad_prop in ["http-equiv", "refresh", "content-security-policy", "set-cookie", "referrer", "evil:prop", "og:", "og:bad name", "og:title\n", "og:title\0", "", "   "] {
    let el = HeadElement::PropertyMeta { property: bad_prop.to_owned(), content: "val".to_owned() };
    assert!(!is_safe_head_element(&el), "meta property must be rejected: {bad_prop:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), "");
    assert_eq!(render_sync(el.into_html()), "");
  }
  for good_prop in ["og:title", "og:description", "og:image:alt", "article:published_time", "twitter:card", "profile:username", "product:price.amount"] {
    let el = HeadElement::PropertyMeta { property: good_prop.to_owned(), content: "ok".to_owned() };
    assert!(is_safe_head_element(&el), "meta property must be allowed: {good_prop:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), format!(r#"<meta property="{good_prop}" content="ok">"#));
  }

  // 3. HeadElement::Link & Preload tightened URL validation
  for bad_link in [
    HeadElement::Link { rel: "canonical".into(), href: "mailto:admin@example.com".into() },
    HeadElement::Link { rel: "canonical".into(), href: "tel:+15551234567".into() },
    HeadElement::Link { rel: "canonical".into(), href: "https://example.com/\r\ninject".into() },
    HeadElement::Link { rel: "canonical".into(), href: "".into() },
    HeadElement::Link { rel: "preconnect".into(), href: "https://evil.example".into() },
    HeadElement::Link { rel: "dns-prefetch".into(), href: "https://evil.example".into() },
    HeadElement::Link { rel: "preconnect".into(), href: "//evil.example".into() },
    HeadElement::Preload { href: "https://evil.example/a.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) },
    HeadElement::Preload { href: "http://evil.example/a.png".into(), as_type: "image".into(), crossorigin: None },
    HeadElement::Preload { href: "//evil.example/a.png".into(), as_type: "image".into(), crossorigin: None },
    HeadElement::Preload { href: "/\t/evil.example/a.png".into(), as_type: "image".into(), crossorigin: None },
    HeadElement::Preload { href: "relative-without-slash.png".into(), as_type: "image".into(), crossorigin: None },
  ] {
    assert!(!is_safe_head_element(&bad_link), "link must be rejected: {bad_link:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&bad_link)), "");
    assert_eq!(render_sync(bad_link.into_html()), "");
  }
}

#[test]
fn write_elem_attrs_blocks_dom_clobbering_id_name_and_data_cordis() {
  for blocked in [
    "cordis-s-0", "cordis-c-1", "cordis-head-2", "cordis-live", "CORDIS-S-99", "  cordis-live  ", "$cordisRC", "$cordisIslands", "cordis", "window", "DOCUMENT", "location", "currentScript",
    "__proto__", "constructor", "prototype", "toString", "", "   ",
  ] {
    let by_id = h("div").attr("id", blocked).attr("class", "kept").text("hi");
    assert_eq!(render_sync(by_id), r#"<div class="kept">hi</div>"#, "id {blocked:?} must be blocked on Html::Element");

    let by_name = h("form").attr("name", blocked).attr("ID", blocked).attr("NAME", blocked).attr("class", "kept").text("hi");
    assert_eq!(render_sync(by_name), r#"<form class="kept">hi</form>"#, "name {blocked:?} must be blocked on Html::Element");
  }

  let reserved = h("section")
    .attr("id", "safe-section")
    .attr("name", "safe-name")
    .attr("data-cordis-s", "0")
    .attr("DATA-CORDIS-ISLAND", "Evil")
    .attr("data-cordis-client", "load")
    .attr("data-cordis-props", "AAAA")
    .attr("data-cordis", "1")
    .attr("data-safe", "ok")
    .text("body");
  assert_eq!(render_sync(reserved), r#"<section id="safe-section" name="safe-name" data-safe="ok">body</section>"#);
}

#[test]
fn dom_clobbering_blocks_long_and_runtime_globals() {
  let newly_blocked = [
    "getElementById", "GETELEMENTBYID", "  getElementById  ", "createElement", "CREATEELEMENT", "readyState", "READYSTATE", "addEventListener", "ADDEVENTLISTENER", "querySelector", "QUERYSELECTOR",
    "  querySelector  ", "querySelectorAll", "QUERYSELECTORALL", "  querySelectorAll  ", "documentElement", "DOCUMENTELEMENT", "  documentElement  ", "requestIdleCallback", "REQUESTIDLECALLBACK",
    "  IntersectionObserver  ", "intersectionobserver", "matchMedia", "atob", "setTimeout", "clearTimeout", "cancelIdleCallback", "CANCELIDLECALLBACK",
  ];
  for name in newly_blocked {
    assert!(is_blocked_fragment_id(name), "{name:?} must be blocked");
    let rendered = render_sync(h("div").attr("id", name).attr("name", name).attr("class", "ok").text("x"));
    assert_eq!(rendered, r#"<div class="ok">x</div>"#, "{name:?} must be stripped from Html::Element");
    let frag = HtmlNode::element("div").attr("id", name).attr("class", "ok").child("x");
    assert_eq!(render_sync(frag.into_html()), r#"<div class="ok">x</div>"#, "{name:?} must be stripped from HtmlNode");
  }
  // Untrusted HtmlNode elements (including <img>) must never carry `name` attributes
  for name_val in ["getElementById", "createElement", "querySelector", "safeLogo", "banner"] {
    let img = HtmlNode::element("img").attr("src", "/logo.png").attr("alt", "Logo").attr("name", name_val).attr("NAME", name_val);
    assert_eq!(render_sync(img.into_html()), r#"<img src="/logo.png" alt="Logo">"#, "untrusted HtmlNode img must strip name={name_val:?}");
  }
  // Trusted Html::Element form controls still keep safe `name` attributes
  assert_eq!(render_sync(h("input").attr("name", "email").attr("id", "user-email")), r#"<input name="email" id="user-email">"#);

  for safe in ["my-very-long-safe-section-identifier", "hero_banner_2026", "article-content"] {
    assert!(!is_blocked_fragment_id(safe), "{safe:?} must remain allowed");
    assert_eq!(render_sync(h("div").attr("id", safe).text("x")), format!(r#"<div id="{safe}">x</div>"#));
  }
}

#[test]
fn rfc8288_link_header_formatting_and_injection_rejection() {
  assert_eq!(HeadElement::Link { rel: "stylesheet".into(), href: "/assets/app.css".into() }.to_link_header().as_deref(), Some("</assets/app.css>; rel=preload; as=style"));
  assert_eq!(HeadElement::Link { rel: "MODULEPRELOAD".into(), href: "/assets/app.js".into() }.to_link_header().as_deref(), Some("</assets/app.js>; rel=modulepreload"));
  assert_eq!(
    HeadElement::Preload { href: "/fonts/inter.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) }.to_link_header().as_deref(),
    Some("</fonts/inter.woff2>; rel=preload; as=font; crossorigin=anonymous")
  );
  assert_eq!(
    HeadElement::Preload { href: "/img/hero.webp".into(), as_type: "IMAGE".into(), crossorigin: Some("".into()) }.to_link_header().as_deref(),
    Some("</img/hero.webp>; rel=preload; as=image; crossorigin")
  );
  assert_eq!(
    HeadElement::Preload { href: "/data/init.bin".into(), as_type: "fetch".into(), crossorigin: Some("use-credentials".into()) }.to_link_header().as_deref(),
    Some("</data/init.bin>; rel=preload; as=fetch; crossorigin=use-credentials")
  );
  assert_eq!(HeadElement::Link { rel: "canonical".into(), href: "/home".into() }.to_link_header(), None);
  assert_eq!(HeadElement::Meta { name: "description".into(), content: "hi".into() }.to_link_header(), None);

  for bad_href in [
    "/a.css\r\nX-Injected: 1", "/a.css\nSet-Cookie: a=b", "/a.css\x00evil", "/a.css>; rel=evil", "/a.css<tag>", "/a.css, </evil.js>; rel=preload", "/a.css; as=script", "/a\"b.css", "/a b.css",
    "/\\evil.example/a.css", "//evil.example/a.css", "https://evil.example/a.css", "http://evil.example/a.css", "javascript:alert(1)", "data:text/css,body{}", "relative/app.css",
  ] {
    assert_eq!(format_link_header(bad_href, "stylesheet", None, None), None, "stylesheet must reject {bad_href:?}");
    assert_eq!(format_link_header(bad_href, "modulepreload", None, None), None, "modulepreload must reject {bad_href:?}");
    assert_eq!(format_link_header(bad_href, "preload", Some("font"), Some("anonymous")), None, "preload must reject {bad_href:?}");
  }
  assert_eq!(format_link_header("/ok.js", "preload", Some("script"), None), None);
  assert_eq!(format_link_header("/ok.woff2", "preload", Some("font"), Some("anonymous; evil=1")), None);
  assert_eq!(format_link_header("/ok.woff2", "preload", None, None), None);
}

#[test]
fn rfc9110_http_token_and_field_value_byte_boundaries() {
  assert!(!is_valid_http_token(""));
  assert!(is_valid_http_field_value(""));

  // Exhaustively verify every ASCII byte 0x00..=0x7F for both validators.
  for b in 0u8..=0x7F {
    let ch = [b];
    let s = std::str::from_utf8(&ch).expect("valid ASCII");
    let expected_token = b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
    assert_eq!(is_valid_http_token(s), expected_token, "is_valid_http_token failed for byte 0x{b:02X}");

    let expected_field = b == b'\t' || (0x20..=0x7E).contains(&b);
    assert_eq!(is_valid_http_field_value(s), expected_field, "is_valid_http_field_value failed for byte 0x{b:02X}");
    assert_eq!(is_valid_http_field_value(&format!("a{s}b")), expected_field, "embedded field value failed for byte 0x{b:02X}");
  }

  for valid_token in ["content-type", "X-Custom_1", "!#$%&'*+-.^_`|~09azAZ"] {
    assert!(is_valid_http_token(valid_token), "expected valid token: {valid_token:?}");
  }
  for invalid_token in [" ", "a b", "a\tb", "a\r\nb", "a\0b", "a\x7Fb", "a:b", "a/b", "a(b)", "a;b", "a=b", "a\"b", "a\\b", "é", "x-héader", "\u{0080}", "x-🚀"] {
    assert!(!is_valid_http_token(invalid_token), "expected invalid token: {invalid_token:?}");
  }

  for valid_val in ["text/html; charset=utf-8", "a b", "a\tb", "\u{0080}", "\u{00A0}", "café", "日本語", "🚀"] {
    assert!(is_valid_http_field_value(valid_val), "expected valid field value: {valid_val:?}");
  }
  for invalid_val in ["a\0b", "a\x08b", "a\nb", "a\rb", "a\r\nX-Injected: 1", "a\x1Fb", "a\x7Fb"] {
    assert!(!is_valid_http_field_value(invalid_val), "expected invalid field value: {invalid_val:?}");
  }
}

#[test]
fn template_value_postcard_alloc_weight_and_json_depth_boundaries() {
  use std::collections::{BTreeMap, HashMap};

  // Postcard round-trip across all TemplateValue variants and bounded decode rejections.
  let mut nested_map = BTreeMap::new();
  nested_map.insert("null".into(), TemplateValue::Null);
  nested_map.insert("bool_t".into(), TemplateValue::Bool(true));
  nested_map.insert("bool_f".into(), TemplateValue::Bool(false));
  nested_map.insert("int_min".into(), TemplateValue::Int(i64::MIN));
  nested_map.insert("int_max".into(), TemplateValue::Int(i64::MAX));
  nested_map.insert("float".into(), TemplateValue::Float(-12.5));
  nested_map.insert("empty_str".into(), TemplateValue::String(String::new()));
  nested_map.insert("utf8".into(), TemplateValue::from("café 🚀"));
  nested_map.insert("list".into(), TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::from("two")]));
  let root = TemplateValue::Map(nested_map);

  let encoded = root.to_postcard().expect("encode TemplateValue");
  assert_eq!(TemplateValue::from_postcard(&encoded).expect("decode TemplateValue"), root);

  // Empty, truncated, malformed, trailing-byte, and oversized payloads must fail closed.
  assert!(TemplateValue::from_postcard(&[]).is_err());
  assert!(TemplateValue::from_postcard(&encoded[..1]).is_err());
  assert!(TemplateValue::from_postcard(&encoded[..encoded.len() - 1]).is_err());
  assert!(TemplateValue::from_postcard(&[0xFF, 0xFF, 0xFF]).is_err());
  let mut with_trailing = encoded.clone();
  with_trailing.push(0x00);
  assert!(TemplateValue::from_postcard(&with_trailing).is_err());
  let oversized = vec![0u8; 2 * 1024 * 1024];
  assert!(TemplateValue::from_postcard(&oversized).is_err());

  let mut hm = HashMap::new();
  hm.insert("alpha".to_owned(), TemplateValue::Int(7));
  let hm_bytes = postcard::to_allocvec(&hm).expect("encode map");
  assert_eq!(TemplateValue::from_postcard_map(&hm_bytes).expect("decode map"), hm);
  assert!(TemplateValue::from_postcard_map(&hm_bytes[..hm_bytes.len() - 1]).is_err());
  assert!(TemplateValue::from_postcard_map(&oversized).is_err());

  // alloc_weight_capped: exact weights, limit boundaries, and early cutoff.
  assert_eq!(TemplateValue::Null.alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::Bool(true).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::Int(42).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::Float(1.5).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::String(String::new()).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::from("abcde").alloc_weight_capped(10), 5);
  assert_eq!(TemplateValue::List(Vec::new()).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::Map(BTreeMap::new()).alloc_weight_capped(10), 1);

  let sample_list = TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::from("hi"), TemplateValue::String(String::new())]);
  assert_eq!(sample_list.alloc_weight_capped(5), 5);
  assert!(sample_list.alloc_weight_capped(4) > 4);
  assert!(sample_list.alloc_weight_capped(3) > 3);

  let mut sample_map = BTreeMap::new();
  sample_map.insert("k".into(), TemplateValue::Int(1));
  sample_map.insert(String::new(), TemplateValue::from("abc"));
  let sample_map_val = TemplateValue::Map(sample_map);
  assert_eq!(sample_map_val.alloc_weight_capped(7), 7);
  assert!(sample_map_val.alloc_weight_capped(6) > 6);
  assert!(sample_map_val.alloc_weight_capped(4) > 4);

  let wide_list = TemplateValue::List((0..2_000).map(TemplateValue::Int).collect());
  assert!(wide_list.alloc_weight_capped(16) > 16);
  let wide_map = TemplateValue::Map((0..500).map(|i| (format!("k{i}"), TemplateValue::Int(i))).collect());
  assert!(wide_map.alloc_weight_capped(16) > 16);
  let big_key_map = TemplateValue::Map(BTreeMap::from([("x".repeat(512), TemplateValue::Null)]));
  assert!(big_key_map.alloc_weight_capped(16) > 16);

  // DEFAULT_MAX_JSON_DEPTH (128 preserved vs 129 truncated to null) & non-finite f64 -> null.
  assert_eq!(DEFAULT_MAX_JSON_DEPTH, 128);
  assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::NEG_INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(1.5).to_json_string(), "1.5");
  let nested_floats = TemplateValue::List(vec![TemplateValue::Float(f64::NAN), TemplateValue::Float(f64::INFINITY), TemplateValue::Float(f64::NEG_INFINITY), TemplateValue::Float(-0.5)]);
  assert_eq!(nested_floats.to_json_string(), "[null,null,null,-0.5]");

  let mut list_128 = TemplateValue::Int(42);
  let mut map_128 = TemplateValue::Int(42);
  let mut mixed_128 = TemplateValue::Int(42);
  for i in 0..DEFAULT_MAX_JSON_DEPTH {
    list_128 = TemplateValue::List(vec![list_128]);
    map_128 = TemplateValue::Map(BTreeMap::from([("a".into(), map_128)]));
    mixed_128 = if i % 2 == 0 { TemplateValue::List(vec![mixed_128]) } else { TemplateValue::Map(BTreeMap::from([("m".into(), mixed_128)])) };
  }
  for (label, val) in [("list", &list_128), ("map", &map_128), ("mixed", &mixed_128)] {
    let json = val.to_json_string();
    assert!(json.contains("42") && !json.contains("null"), "{label} depth 128 must preserve leaf: {json}");
  }

  let list_129 = TemplateValue::List(vec![list_128]);
  let map_129 = TemplateValue::Map(BTreeMap::from([("a".into(), map_128)]));
  let mixed_129 = TemplateValue::List(vec![mixed_128]);
  for (label, val) in [("list", &list_129), ("map", &map_129), ("mixed", &mixed_129)] {
    let json = val.to_json_string();
    assert!(json.contains("null") && !json.contains("42"), "{label} depth 129 must truncate inner container to null: {json}");
  }
}

#[test]
fn brace_aware_scanner_and_dom_id_helpers() {
  use cordis_ssr::{AttrScanError, TagOpenError, find_closing_brace, is_dom_id_attr, scan_html_attr_with, scan_tag_open_with, scan_unquoted_bytes};

  assert!(is_dom_id_attr("id") && is_dom_id_attr("ID") && is_dom_id_attr("name") && is_dom_id_attr("Name"));
  assert!(!is_dom_id_attr("class") && !is_dom_id_attr("data-id") && !is_dom_id_attr("id-x"));

  assert_eq!(scan_unquoted_bytes(b"\"a/b\" // c", |i, b| b == b'/' && b"\"a/b\" // c".get(i + 1) == Some(&b'/')), Some(6));
  assert_eq!(find_closing_brace("a + { b: \"}\" } } tail"), Some(15));
  assert_eq!(find_closing_brace("unclosed { brace"), None);

  assert_eq!(scan_tag_open_with(" x={a > b ? \"}\" : \"c\"} />rest", Some(find_closing_brace)), Ok((" x={a > b ? \"}\" : \"c\"} ", "rest", true)));
  assert_eq!(scan_tag_open_with(" x=\"unclosed", Some(find_closing_brace)), Err(TagOpenError::UnclosedQuote(3)));
  assert_eq!(scan_tag_open_with(" x={unbalanced", Some(find_closing_brace)), Err(TagOpenError::UnbalancedBrace(3)));
  assert_eq!(scan_tag_open_with(" x={ok}", Some(find_closing_brace)), Err(TagOpenError::UnclosedTag));

  let s = "a={1 + 2} b=\"x\" c";
  let a = scan_html_attr_with(s, 0, s.len(), |sl, q| if q { Ok(Some(1)) } else { find_closing_brace(&sl[1..]).map(|r| Some(2 + r)).ok_or(()) }).unwrap().unwrap();
  assert_eq!((a.name, a.val, a.next), ("a", Some((2, None, 2, 9)), 9));
  let b = scan_html_attr_with(s, 10, s.len(), |_, _| Ok(Some(1))).unwrap().unwrap();
  assert_eq!((b.name, b.val, b.next), ("b", Some((12, Some('"'), 13, 14)), 15));
  let c = scan_html_attr_with(s, 16, s.len(), |_, _| Ok(Some(1))).unwrap().unwrap();
  assert_eq!((c.name, c.val, c.next), ("c", None, 17));
  assert_eq!(scan_html_attr_with("a=", 0, 2, |_, _| Ok(Some(1))), Err(AttrScanError::MissingValue(2)));
  assert_eq!(scan_html_attr_with("a=x\"y", 0, 5, |_, _| Ok(Some(1))), Err(AttrScanError::UnquotedQuote(3)));
  assert_eq!(scan_html_attr_with("a=\"unclosed", 0, 11, |_, _| Ok(Some(1))), Err(AttrScanError::UnclosedQuote(2)));
  assert_eq!(scan_html_attr_with("a={bad", 0, 6, |_, _| Err(())), Err(AttrScanError::UnbalancedBrace(2)));
}
