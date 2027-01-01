use std::borrow::Cow;

#[cfg(not(target_arch = "wasm32"))]
use super::{assert_slot_body, assert_slot_chunks, body_doc, collect_slot, collect_stream, slot_template_body};
use super::{he_charset, he_http_equiv, he_link, he_meta, he_preload, he_prop, he_style, render_sync};
use cordis_ssr::__internal::*;
use cordis_ssr::*;

fn assert_borrowed_eq(res: Cow<'_, str>, expected: &str, ctx: &str) {
  match res {
    Cow::Borrowed(s) => assert_eq!(s, expected),
    Cow::Owned(o) => panic!("must not allocate for {ctx}: {expected:?} (got owned {o:?})"),
  }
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

fn esc_attr(input: &str) -> String {
  let mut buf = String::new();
  write_escaped_attr(input, &mut buf);
  buf
}

fn assert_attr_esc(input: &str, expected: &str) {
  assert_eq!(esc_attr(input), expected, "attr mismatch for {input:?}");
}

#[test]
fn escape_text_attr_style_and_script_json_zero_alloc_and_breakout_protection() {
  assert_borrowed_eq(escape_text("Hello, Cordis 123!"), "Hello, Cordis 123!", "text");
  assert_esc(escape_text, write_escaped_text, "<script>alert('xss' & \"1\")</script>", "&lt;script&gt;alert('xss' &amp; \"1\")&lt;/script&gt;");

  assert_attr_esc("/dashboard/items?page=1", "/dashboard/items?page=1");
  assert_attr_esc("\" onmouseover='alert(1)' & <tag>", "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;");
  assert_borrowed_eq(escape_attr("/dashboard/items?page=1"), "/dashboard/items?page=1", "escape_attr");
  assert_esc(escape_attr, write_escaped_attr, "\" onmouseover='alert(1)' & <tag>", "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;");

  // Exported SWAR/SIMD primitives
  assert_eq!(find_text_escape(b"clean text without specials 0123456789"), None);
  assert_eq!(find_text_escape(b"hello & world"), Some(6));
  assert_eq!(find_text_escape(b"01234567890123456789012345678901<end>"), Some(32));
  assert_eq!(find_attr_escape(b"clean_attr_value_0123456789_abcdefgh"), None);
  assert_eq!(find_attr_escape(b"short'quote"), Some(5));
  assert_eq!(find_attr_escape(b"01234567890123456789012345678901\"end"), Some(32));
  assert_eq!(has_zero_byte(u64::from_le_bytes(*b"abcdefgh")), 0);
  assert_eq!(first_mask_offset(has_zero_byte(u64::from_le_bytes(*b"abc\0efgh"))), 3);
  assert_eq!(swar_text_mask(u64::from_le_bytes(*b"\"'abcdef")), 0);
  assert_eq!(first_mask_offset(swar_text_mask(u64::from_le_bytes(*b"abcd<fgh"))), 4);
  assert_eq!(first_mask_offset(swar_attr_mask(u64::from_le_bytes(*b"ab\"defgh"))), 2);
  let mut attr_out = String::from("<a");
  write_attr(&mut attr_out, "title", "Tom & \"Jerry\"");
  assert_eq!(attr_out, r#"<a title="Tom &amp; &quot;Jerry&quot;""#);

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
  assert!(rendered.starts_with("<script id=\"app-state\" type=\"application/json\">") && rendered.ends_with("</script>") && rendered.matches("</script>").count() == 1);
  assert!(rendered.contains(r"\u003c/script\u003e\u003c!-- \u0026 \u003e\u2028\u2029"));
  assert_eq!(
    render_sync(h("script").attr("id", "raw-state").attr("type", "application/json").child(raw(escape_script_json("{\"a\":\"<b>&</b>\"}").into_owned()))),
    r#"<script id="raw-state" type="application/json">{"a":"\u003cb\u003e\u0026\u003c/b\u003e"}</script>"#
  );

  // Boundary: non-LS/PS 0xE2 UTF-8 sequences (em-dash E2 80 94, ellipsis E2 80 A6, euro E2 82 AC, arrow E2 86 92)
  let clean_e2 = r#"{"dash":"a—b","ellipsis":"wait…","price":"€10","dir":"x→y"}"#;
  assert_borrowed_eq(escape_script_json(clean_e2), clean_e2, "script_json non-LS/PS 0xE2");

  let mixed_e2 = "{\"lead\":\"—…€→\",\"ls\":\"—\u{2028}—\",\"tag\":\"—</script>&—\",\"ps\":\"…\u{2029}→\"}";
  let want_mixed_e2 = r#"{"lead":"—…€→","ls":"—\u2028—","tag":"—\u003c/script\u003e\u0026—","ps":"…\u2029→"}"#;
  let got_mixed_e2 = escape_script_json(mixed_e2);
  assert!(matches!(got_mixed_e2, Cow::Owned(_)));
  assert_eq!(got_mixed_e2.as_ref(), want_mixed_e2);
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

fn assert_attr_single_char_escapes(total: usize, positions: impl IntoIterator<Item = usize>, fill: &str, targets: &[(char, &str)]) {
  for pos in positions {
    for &(ch, expected) in targets {
      let mut input = fill.repeat(total);
      input.replace_range(pos..pos + 1, &ch.to_string());
      assert_attr_esc(&input, &format!("{}{}{}", fill.repeat(pos), expected, fill.repeat(total - pos - 1)));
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
    for (writer, expected) in [(write_escaped_text as fn(&str, &mut String), escape_text(s)), (write_escaped_style, escape_style(s)), (write_escaped_template, escape_template(s))] {
      let mut buf = String::from("prefix:");
      writer(s, &mut buf);
      assert_eq!(buf, format!("prefix:{expected}"));
    }
    let mut attr_buf = String::from("prefix:");
    write_escaped_attr(s, &mut attr_buf);
    assert_eq!(attr_buf, format!("prefix:{}", esc_attr(s)));
  }

  for len in (0..=24).chain([31, 32, 33, 63, 64, 65, 256, 1024]) {
    let clean = "a".repeat(len);
    assert_borrowed_eq(escape_text(&clean), &clean, "clean text");
    assert_attr_esc(&clean, &clean);
  }

  let quotes_only = format!("{}\"'{}", "x".repeat(40), "y".repeat(40));
  assert!(matches!(escape_text(&quotes_only), Cow::Borrowed(_)));
  assert_attr_esc(&quotes_only, &format!("{}&quot;&#39;{}", "x".repeat(40), "y".repeat(40)));

  // Exhaustive SWAR 8-byte word offsets (1..=24) + SIMD lane boundaries at total=96
  for total in 1..=24 {
    assert_attr_single_char_escapes(total, 0..total, "x", &ATTR_TARGETS);
  }
  let simd_pos = [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95];
  for pos in simd_pos {
    for &(ch, expected) in &TEXT_TARGETS {
      let mut input = "z".repeat(96);
      input.replace_range(pos..pos + 1, &ch.to_string());
      assert_esc(escape_text, write_escaped_text, &input, &format!("{}{}{}", "z".repeat(pos), expected, "z".repeat(96 - pos - 1)));
    }
  }
  assert_attr_single_char_escapes(96, simd_pos, "z", &ATTR_TARGETS);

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
    assert_attr_esc(input, expected);
  }
  let (a35, b35, c35) = ("a".repeat(35), "b".repeat(35), "c".repeat(35));
  assert_attr_esc(&format!("{a35}\"{b35}<{c35}"), &format!("{a35}&quot;{b35}&lt;{c35}"));
  assert_attr_esc(&format!("{a35}<{b35}'{c35}"), &format!("{a35}&lt;{b35}&#39;{c35}"));

  // Multi-byte UTF-8 across 8-byte word boundaries
  for clean_utf8 in ["éééééééé", "日本語日本語日本語", "🚀🎉🔥✨🚀🎉🔥✨", "aé日本🚀b"] {
    assert_attr_esc(clean_utf8, clean_utf8);
  }
  for pad in 0..=9 {
    let prefix = "a".repeat(pad);
    let input = format!("{prefix}é日本🚀\"'&<>🚀日本é{prefix}");
    assert_attr_esc(&input, &format!("{prefix}é日本🚀&quot;&#39;&amp;&lt;&gt;🚀日本é{prefix}"));
  }
  let utf8 = format!("{}日本語<&>🚀\"'é{}", "α".repeat(30), "Ω".repeat(30));
  assert_esc(escape_text, write_escaped_text, &utf8, &format!("{}日本語&lt;&amp;&gt;🚀\"'é{}", "α".repeat(30), "Ω".repeat(30)));
  assert_attr_esc(&utf8, &format!("{}日本語&lt;&amp;&gt;🚀&quot;&#39;é{}", "α".repeat(30), "Ω".repeat(30)));

  // Large (~64 KiB) quote-heavy JSON attribute without &, <, or > (regression for O(N^2) rescanning)
  let entry = r#"{"id":12345,"name":"cordis-island-prop","active":true,"tags":["ssr","wasm","perf"]},"#;
  let count = (64 * 1024) / entry.len() + 1;
  let mut json = format!("[{}]", entry.repeat(count));
  json.remove(json.len() - 2);
  assert!(json.len() >= 64 * 1024);
  let expected_json = json.replace('"', "&quot;");
  assert_attr_esc(&json, &expected_json);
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
    assert_eq!(scan_tag_open_with(input, None).ok(), expected, "scan_tag_open_with({input:?})");
  }
  for (input, expected) in [
    ("<!-- hello -->after", Some(14)),
    ("<!-- unclosed", None),
    ("<!-- x --!>after", Some(11)),
    ("<!-->after", Some(5)),
    ("<!--->after", Some(6)),
    ("<!DOCTYPE html>rest", Some(15)),
    ("<![CDATA[a>b]]>rest", Some(15)),
    ("<![cdata[a>b]]>rest", Some(11)),
    ("<![CData[a>b]]>rest", Some(11)),
    ("<!unclosed", None),
  ] {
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
    ("</script a=\"><script>\">rest", "script", Some(23)),
    ("</script a='><script>'>rest", "script", Some(23)),
    ("</style/a=\"x>y\">rest", "style", Some(16)),
    ("</script a=\">unclosed", "script", None),
    ("</style a='>unclosed", "style", None),
    ("</script a = \">\">rest", "script", Some(17)),
    ("</script a=\"1>2\" b='3>4'>rest", "script", Some(25)),
    ("</script a=\"x'y>z\">rest", "script", Some(19)),
    ("</style a='x\"y>z'>rest", "style", Some(18)),
    ("</script a=x\"y>rest", "script", Some(15)),
    ("</style a=x'y>rest", "style", Some(14)),
    ("</div \"foo>rest", "div", Some(11)),
    ("</div 'foo>rest", "div", Some(11)),
    ("</div \"foo", "div", None),
    ("</script ' >rest", "script", Some(12)),
    ("</script \"", "script", None),
  ] {
    assert_eq!(scan_close_tag(src, tag), expected, "scan_close_tag({src:?}, {tag:?})");
  }
  for (src, tag, expected) in [
    ("</Header>rest", "Header", Some(9)),
    ("</Header \t>rest", "Header", Some(11)),
    ("</Header/>rest", "Header", Some(10)),
    ("</Header/x>rest", "Header", Some(11)),
    ("</Header a=\">\">rest", "Header", Some(15)),
    ("</header>rest", "Header", None),
    ("</HEADER>rest", "Header", None),
    ("</HeAdEr>rest", "Header", None),
    ("</HeaderExtra>rest", "Header", None),
    ("</Header-1>rest", "Header", None),
    ("</ Header>rest", "Header", None),
    ("<Header>rest", "Header", None),
  ] {
    assert_eq!(scan_close_tag_exact(src, tag), expected, "scan_close_tag_exact({src:?}, {tag:?})");
  }
  use CloseTagScan::{Matched, NoGt, NoMatch};
  for (src, tag, expected) in [
    ("</DIV>rest", "div", Matched(6)),
    ("</div \t>rest", "div", Matched(8)),
    ("</div \"foo>rest", "div", Matched(11)),
    ("</div 'foo>rest", "div", Matched(11)),
    ("</div a=\"unclosed>rest", "div", NoGt),
    ("</div a=\">unclosed", "div", NoGt),
    ("</script ' >rest", "script", Matched(12)),
    ("</div \"foo", "div", NoGt),
    ("</div 'foo", "div", NoGt),
    ("</div  unclosed", "div", NoGt),
    ("</DIV/unclosed", "div", NoGt),
    ("</divx>", "div", NoMatch),
    ("</span >rest", "div", NoMatch),
    ("</div", "div", NoMatch),
  ] {
    assert_eq!(scan_close_tag_status(src, tag), expected, "scan_close_tag_status({src:?}, {tag:?})");
  }
  for (src, tag, expected) in [
    ("</Div \"foo>rest", "Div", Matched(11)),
    ("</div \"foo>rest", "Div", NoMatch),
    ("</Div \"foo", "Div", NoGt),
    ("</Card>rest", "Card", Matched(7)),
    ("</Card \n>rest", "Card", Matched(9)),
    ("</Card a=\">unclosed", "Card", NoGt),
    ("</card>rest", "Card", NoMatch),
    ("</card  unclosed", "Card", NoMatch),
    ("</CardExtra>", "Card", NoMatch),
    ("</Card", "Card", NoMatch),
    ("</Card  unclosed", "Card", NoGt),
    ("</Card/unclosed", "Card", NoGt),
  ] {
    assert_eq!(scan_close_tag_exact_status(src, tag), expected, "scan_close_tag_exact_status({src:?}, {tag:?})");
  }

  let src = " class=\"a b\" disabled data-id='42' is:global";
  let (mut attrs, mut pos) = (Vec::new(), 0usize);
  while pos < src.len() {
    while pos < src.len() && src.as_bytes()[pos].is_ascii_whitespace() {
      pos += 1;
    }
    let Some(a) = scan_html_attr_with(src, pos, src.len(), |_, _| Ok(Some(1))).unwrap() else { break };
    attrs.push((a.name, a.val.map(|v| &src[v.content_start..v.content_end])));
    pos = a.next;
  }
  assert_eq!(attrs, vec![("class", Some("a b")), ("disabled", None), ("data-id", Some("42")), ("is:global", None)]);

  assert_borrowed_eq(decode_entities("plain text / café 🚀"), "plain text / café 🚀", "decode_entities plain");
  for (input, expected) in [
    ("&amp;&lt;&gt;&quot;&apos;&colon;&Tab;&NewLine;&sol;&bsol;", "&<>\"':\t\n/\\"),
    ("&AMP;&LT;&GT;&QUOT;&APOS;&COLON;&TAB;&tab;&NewLine;&newline;&SOL;&BSOL;", "&<>\"&APOS;&COLON;&TAB;&tab;\n&newline;&SOL;&BSOL;"),
    ("java&#115;cript&#58;&#x61;lert&#X28;1&#41;", "javascript:alert(1)"),
    ("&#0;&#x110000;&#xD800;", "\u{FFFD}\u{FFFD}\u{FFFD}"),
    ("&#127;&#128;&#x80;&#129;&#146;&#159;&#160;", "\x7F€€\u{0081}’Ÿ\u{00A0}"),
    ("a&#58b", "a:b"),
    ("&unknown;&&colon&#;", "&unknown;&&colon&#;"),
    ("&ééé;&日本語;&🚀colon;&colon;", "&ééé;&日本語;&🚀colon;:"),
  ] {
    assert_eq!(decode_entities(input).as_ref(), expected);
  }
}

#[test]
fn find_raw_tag_close_handles_quotes_comments_and_double_escaped_scripts() {
  for (src, tag, expected) in [
    ("body { color: red; } </style >after", "style", Some((21, 30))),
    ("x</style a=\">\">tail", "style", Some((1, 15))),
    ("x</style a='>'>tail", "style", Some((1, 15))),
    ("x</style a=\">unclosed", "style", None),
    ("x</script a=\"><script>\">tail", "script", Some((1, 24))),
    ("x</script a='><script>'>tail", "script", Some((1, 24))),
    ("x</script a=\">unclosed", "script", None),
    ("x</script a = \">\">tail", "script", Some((1, 18))),
    ("x</script a=\"1>2\" b='3>4'>tail", "script", Some((1, 26))),
    ("x</script a=\"x'y>z\">tail", "script", Some((1, 20))),
    ("x</script a=x\"y>tail", "script", Some((1, 16))),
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
    assert_eq!((find_raw_tag_close(unclosed, "script"), find_raw_tag_close(unclosed, "SCRIPT")), (None, None), "expected None for {unclosed:?}");
  }
  for (src, tag) in [("</style", "style"), ("</style ", "style"), ("</textarea", "textarea"), ("</title", "title"), ("</head", "head")] {
    assert_eq!(find_raw_tag_close(src, tag), None);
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
    assert_eq!(classify_attr(a), AttrKind::Url);
  }
  for a in ["class", "id", "srcset", "srcdoc", "data-href", "onclick", ""] {
    assert_ne!(classify_attr(a), AttrKind::Url);
  }
  for ev in ["onclick", "ONERROR", "OnMouseOver", "onx"] {
    assert_eq!(classify_attr(ev), AttrKind::Blocked);
  }
  for non_ev in ["o", "on", "ON", "class", "data-onclick"] {
    assert_eq!(classify_attr(non_ev), AttrKind::Normal);
  }
  assert_eq!(classify_attr(""), AttrKind::Blocked);
  for sd in ["srcdoc", "SRCDOC", "SrCdOc"] {
    assert_eq!(classify_attr(sd), AttrKind::Blocked);
  }
  assert_ne!(classify_attr("src"), AttrKind::Blocked);
  assert_ne!(classify_attr("srcset"), AttrKind::Blocked);
  for ss in ["srcset", "SRCSET", "SrCsEt"] {
    assert_eq!(classify_attr(ss), AttrKind::Srcset);
  }
  assert_ne!(classify_attr("src"), AttrKind::Srcset);
  assert_ne!(classify_attr("srcdoc"), AttrKind::Srcset);

  fn collect_sanitized(input: &str, label: &str, visit: impl FnOnce(&str, &mut dyn FnMut(&str) -> Result<(), std::convert::Infallible>) -> Result<(), std::convert::Infallible>) -> String {
    let mut out = String::new();
    let Ok(()) = visit(input, &mut |seg| {
      assert!(!seg.is_empty(), "empty {label} seg for {input:?}");
      out.push_str(seg);
      Ok(())
    });
    out
  }
  let collect_url = |input: &str| collect_sanitized(input, "url", |i, f| visit_sanitized_url_attr(i, f));
  let collect_srcset = |input: &str| collect_sanitized(input, "srcset", |i, f| visit_sanitized_srcset_attr(i, f));

  for safe in [
    "", "/", "/relative/path", "/path/with:colon", "/path/to/page", "./this:that", "?query=http://example.com", "?next=//evil.com", "#section:1", "#//section", "page.html", "http://example.com",
    "HTTP://example.com/a?b=1", "https://example.com/path", "HtTpS://example.com", "mailto:user@example.com", "MAILTO:USER@EXAMPLE.COM", "tel:+15551234567", "TeL:911",
  ] {
    assert_eq!(collect_url(safe), safe, "safe url");
  }
  assert_eq!(collect_url(" \t\n\r\x00\x1fhttps://example.com/ok"), "https://example.com/ok", "padded https");
  assert_eq!(collect_url("  \x01/dashboard"), "/dashboard", "padded rel");

  for unsafe_url in [
    "javascript:alert(1)", "JAVASCRIPT:alert(1)", "JaVaScRiPt:alert(1)", "  \t\n\x00javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "java\rscript:alert(1)",
    "vbscript:msgbox(1)", "VBSCRIPT:msgbox(1)", "data:text/html,<script>alert(1)</script>", "DATA:text/html;base64,PHNjcmlwdD4=", "file:///etc/passwd", "blob:https://example.com/123", ":alert(1)",
    "//evil.com/x", "///evil.com/x", "//", "  \t\n\x00//evil.com/x", r"\\evil.com/x", r"/\evil.com/x", r"\/evil.com/x", "/\t/evil.com/x", "/\n/evil.com/x", "/\r/evil.com/x",
  ] {
    assert_eq!(collect_url(unsafe_url), "about:blank", "unsafe url");
  }

  for safe in [
    "", "   ", ",,,", "  ,,,  ", "https://example.com/img.png", "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x",
    "http://cdn.example.com/small.jpg 480w, https://cdn.example.com/large.jpg 1024w", "/images/logo.png 1x, ./images/logo@2x.png 2x, logo@3x.png 3x",
    "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w", "/a.png, /b.png", "/a.png (1,2/3), /b.png 2x",
    "/a.png (1,2) (3,4), https://cdn.example.com/b.png 2x", "/a.png (1,2, javascript:alert(1)", "/a.png ((1,2/3), /b.png 2x", "/a.png,,, /b.png,,",
  ] {
    assert_eq!(collect_srcset(safe), safe);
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
    ("https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, data:text/html,<svg/> 600w", "https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, about:blank 600w"),
    ("  \x01/ok.png 1x", "  /ok.png 1x"),
    ("  \x00", "  "),
    ("/a.png 1x, \x00 2x", "/a.png 1x,  2x"),
  ] {
    assert_eq!(collect_srcset(input), expected);
  }

  // Short-circuit error propagation in URL & srcset visitors
  let mut url_calls = 0usize;
  assert_eq!(
    visit_sanitized_url_attr("https://example.com/ok", |seg| {
      url_calls += 1;
      assert_eq!(seg, "https://example.com/ok");
      Err("stop-url")
    }),
    Err("stop-url")
  );
  assert_eq!(url_calls, 1);
  assert_eq!(visit_sanitized_url_attr::<&str>("  \x00", |_| Err("must-not-run")), Ok(()));

  let mut large = String::from("https://example.com/first.png 1x, javascript:alert(1) 2x");
  for i in 0..500 {
    large.push_str(&format!(", https://example.com/img-{i}.png {w}w", w = i + 100));
  }
  let mut seen = Vec::new();
  let err = visit_sanitized_srcset_attr(&large, |seg| {
    seen.push(seg.to_owned());
    if seen.len() == 2 { Err(42usize) } else { Ok(()) }
  });
  assert_eq!(err, Err(42));
  assert_eq!(seen, vec!["https://example.com/first.png 1x, ", "about:blank"]);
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
  assert_eq!(render_sync(he_link("stylesheet", "//evil.com/style.css").into_html()), "");
  assert_eq!(render_sync(he_link("canonical", "//evil.com/page").into_html()), r#"<link rel="canonical" href="about:blank">"#);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn suspense_template_persists_raw_text_element_foreign_and_split_modes() {
  for tag in ["textarea", "style", "script", "title", "xmp", "iframe", "noembed", "noframes", "noscript"] {
    assert_slot_body(fragment([h(tag).child(raw("<template>")), raw("</template><script>alert(1)</script>")]), &format!("<{tag}><template></{tag}>&lt;/template><script>alert(1)</script>")).await;
  }
  for (node, expected) in [
    (fragment([h("textarea").child(h("template").child("hi")), raw("</template>")]), "<textarea><template>hi&lt;/template></textarea>&lt;/template>"),
    (fragment([h("plaintext").child(raw("<template>")), h("template").child("x"), raw("</template>")]), "&lt;plaintext><template><template>x</template></template>"),
    (fragment([h("script").child(raw("<!-- <script>")), raw("<template></script></template>")]), "<script><!-- <script></script><template></script>&lt;/template>"),
    (h("svg").child(h("style").child(raw("</template><script>alert(1)</script>"))), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (h("svg").child(h("style").child(raw("<template>")).child(raw("</template>"))), "<svg><style><template>&lt;/template></style></svg>"),
    (fragment([h("svg").child(h("title").child(raw("<template></template>"))), raw("</template>")]), "<svg><title><template></template></title></svg>&lt;/template>"),
  ] {
    assert_slot_body(node, expected).await;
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
    assert_slot_chunks(&chunks, expected).await;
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
    assert_slot_chunks(&chunks, expected).await;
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
    assert_slot_body(node, expected).await;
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
  // 1. Self-closing HTML raw-text / RCDATA tags in Html::Raw must still enter raw mode and close before </template>.
  for tag in ["script", "style", "textarea", "title", "xmp", "noembed", "noframes", "iframe", "noscript"] {
    for (input, expected) in [
      (format!("<{tag}/>"), format!("<{tag}/></{tag}>")),
      (format!("<{tag}/></template><p>after</p>"), format!("<{tag}/>&lt;/template><p>after</p></{tag}>")),
      (format!("<{tag}/></{tag}>"), format!("<{tag}/></{tag}>")),
    ] {
      assert_slot_body(raw(input), &expected).await;
    }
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
    // Foreign SVG/MathML content supports self-closing tags without latching raw mode or spurious closing tags.
    (vec!["<svg><script/></svg><template>ok</template>"], "<svg><script/></svg><template>ok</template>"),
    (vec!["<svg><style/></svg><template>ok</template>"], "<svg><style/></svg><template>ok</template>"),
    (vec!["<svg><title/></svg><template>ok</template>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<math><style/></math><template>ok</template>"], "<math><style/></math><template>ok</template>"),
    (vec!["<math><title/></math><template>ok</template>"], "<math><title/></math><template>ok</template>"),
    (vec!["<svg><title/>", "</svg><template>ok</template>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<svg><ti", "tle/>", "</svg><tem", "plate>ok</tem", "plate>"], "<svg><title/></svg><template>ok</template>"),
    (vec!["<svg><style/>", "</svg><template>ok</template></template>"], "<svg><style/></svg><template>ok</template>&lt;/template>"),
    (vec!["<svg><title>svg title</title></svg><template>ok</template>"], "<svg><title>svg title</title></svg><template>ok</template>"),
    // Self-closing <svg/> stays in HTML context, so a following <script/> must close.
    (vec!["<svg/><script/>"], "<svg/><script/></script>"),
  ] {
    assert_slot_chunks(&chunks, expected).await;
  }
  let structured_svg = fragment([h("svg").child(h("title").text("icon")), h("template").child(h("span").text("ok")), raw("</template>")]);
  assert_slot_body(structured_svg, "<svg><title>icon</title></svg><template><span>ok</span></template>&lt;/template>").await;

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
    assert_slot_body(node, expected).await;
  }

  // Deferred Html::Head inside Suspense also neutralizes structured plaintext.
  let head_chunk = collect_slot(fragment([Html::Head(vec![h("plaintext").child("in-head")]), h("p").text("ok")])).await;
  assert_eq!(
    head_chunk,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\">&lt;plaintext>in-head</template><script>$cordisRC(0)</script></body></html>"
  );

  // 3. Multi-boundary out-of-order streaming with CSP nonce: swap scripts and later chunks stay outside/intact.
  let page = body_doc([
    suspense("loading-0", async { raw("<script type=\"text/javascript\"/>") }),
    suspense("loading-1", async { h("PLAINTEXT").attr("data-k", "v").child(raw("</template>swallow")) }),
    suspense("loading-2", async { h("p").text("third-slot") }),
  ]);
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
fn dom_clobbering_ids_names_and_reserved_cordis_attrs() {
  for blocked in [
    "cordis-s-0", "cordis-c-1", "cordis-head-2", "cordis-live", "CORDIS-S-99", "  cordis-live  ", "$cordisRC", "$cordisIslands", "cordis", "window", "DOCUMENT", "location", "currentScript",
    "__proto__", "constructor", "prototype", "toString", "", "   ", "getElementById", "GETELEMENTBYID", "  getElementById  ", "createElement", "CREATEELEMENT", "readyState", "READYSTATE",
    "addEventListener", "ADDEVENTLISTENER", "querySelector", "QUERYSELECTOR", "  querySelector  ", "querySelectorAll", "QUERYSELECTORALL", "  querySelectorAll  ", "documentElement",
    "DOCUMENTELEMENT", "  documentElement  ", "requestIdleCallback", "REQUESTIDLECALLBACK", "  IntersectionObserver  ", "intersectionobserver", "matchMedia", "atob", "setTimeout", "clearTimeout",
    "cancelIdleCallback", "CANCELIDLECALLBACK",
  ] {
    assert!(is_blocked_fragment_id(blocked), "helper must block {blocked:?}");
    assert_eq!(render_sync(HtmlNode::element("div").attr("id", blocked).attr("class", "kept").child("hi").into_html()), r#"<div class="kept">hi</div>"#);
    assert_eq!(render_sync(h("div").attr("id", blocked).attr("ID", blocked).attr("name", blocked).attr("NAME", blocked).attr("class", "kept").text("hi")), r#"<div class="kept">hi</div>"#);
  }
  for name_val in ["getElementById", "createElement", "querySelector", "safeLogo", "banner"] {
    let img = HtmlNode::element("img").attr("src", "/logo.png").attr("alt", "Logo").attr("name", name_val).attr("NAME", name_val);
    assert_eq!(render_sync(img.into_html()), r#"<img src="/logo.png" alt="Logo">"#);
  }
  assert_eq!(render_sync(h("input").attr("name", "email").attr("id", "user-email")), r#"<input name="email" id="user-email">"#);
  for safe in ["safe-section", "my-very-long-safe-section-identifier", "hero_banner_2026", "article-content"] {
    assert!(!is_blocked_fragment_id(safe));
    assert_eq!(render_sync(h("div").attr("id", safe).text("x")), format!(r#"<div id="{safe}">x</div>"#));
  }

  for reserved in ["data-cordis", "data-cordis-s", "DATA-CORDIS-ISLAND", "data-cordis-client", "data-cordis-props", "data-cordisx"] {
    assert!(is_reserved_cordis_attr(reserved));
  }
  assert!(!is_reserved_cordis_attr("data-safe"));

  let reserved_node = HtmlNode::element("section")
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
  assert_eq!(render_sync(reserved_node.into_html()), r#"<section id="safe-section" data-safe="ok" aria-label="Region">body</section>"#);

  let reserved_elem = h("section")
    .attr("id", "safe-section")
    .attr("name", "safe-name")
    .attr("data-cordis-s", "0")
    .attr("DATA-CORDIS-ISLAND", "Evil")
    .attr("data-cordis-client", "load")
    .attr("data-cordis-props", "AAAA")
    .attr("data-cordis", "1")
    .attr("data-safe", "ok")
    .text("body");
  assert_eq!(render_sync(reserved_elem), r#"<section id="safe-section" name="safe-name" data-safe="ok">body</section>"#);
}

#[test]
fn head_element_security_allowlists_and_css_hardening() {
  for disallowed_rel in ["stylesheet", "STYLESHEET", "import", "modulepreload", "preload", "prefetch", "manifest", "canonical stylesheet", "evil", ""] {
    let el = he_link(disallowed_rel, "/assets/a");
    assert!(!is_safe_head_element(&el) && render_sync(el.clone().into_html()).is_empty() && render_head_elements(&[el]).is_empty());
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
    let el = he_link(rel, "/docs/x");
    let expected = format!(r#"<link rel="{canonical}" href="/docs/x">"#);
    assert_eq!((render_sync(el.clone().into_html()), render_head_elements(&[el])), (expected.clone(), expected));
  }
  for (rel, canonical) in [("dns-prefetch", "dns-prefetch"), ("preconnect", "preconnect")] {
    let same = he_link(rel, "/assets");
    let expected = format!(r#"<link rel="{canonical}" href="/assets">"#);
    assert_eq!((render_sync(same.clone().into_html()), render_head_elements(&[same])), (expected.clone(), expected));
    let cross = he_link(rel, "https://example.com/x");
    assert!(!is_safe_head_element(&cross) && render_sync(cross.clone().into_html()).is_empty() && render_head_elements(&[cross]).is_empty());
  }

  // Valid SEO Meta, OpenGraph PropertyMeta, Charset, HttpEquiv, and same-origin Preload
  let valid_els = vec![
    he_meta("description", "Safe <desc>"),
    he_meta("twitter:card", "summary"),
    he_prop("og:title", "Cordis <SSR>"),
    he_charset("UTF-8"),
    he_http_equiv("X-UA-Compatible", "IE=edge"),
    he_http_equiv("content-language", "en"),
    he_preload("/fonts/inter.woff2", "FONT", Some("ANONYMOUS")),
    he_preload("/hero.webp", "image", None),
    he_preload("/theme.css", "style", Some("")),
  ];
  let expected_valid = concat!(
    r#"<meta name="description" content="Safe &lt;desc&gt;">"#, r#"<meta name="twitter:card" content="summary">"#, r#"<meta property="og:title" content="Cordis &lt;SSR&gt;">"#,
    r#"<meta charset="utf-8">"#, r#"<meta http-equiv="x-ua-compatible" content="IE=edge">"#, r#"<meta http-equiv="content-language" content="en">"#,
    r#"<link rel="preload" href="/fonts/inter.woff2" as="font" crossorigin="anonymous">"#, r#"<link rel="preload" href="/hero.webp" as="image">"#,
    r#"<link rel="preload" href="/theme.css" as="style" crossorigin="">"#,
  );
  assert_eq!(render_head_elements(&valid_els), expected_valid);
  assert_eq!(render_sync(fragment(valid_els.into_iter().map(IntoHtml::into_html))), expected_valid);

  // HeadElement::Style rejects dangerous CSS (comment-splitting, hex escapes, quoted comment bypasses, unclosed strings/comments)
  for css in [
    "@import url('https://evil.test/x.css');", "@IMPORT \"https://evil.test/x.css\";", "@im/**/port \"https://evil.test/x.css\";", "@\\69mport \"https://evil.test/x.css\";",
    "\\40import \"https://evil.test/x.css\";", "@charset \"utf-7\";", "div { width: expression(alert(1)); }", "div { width: EXPR/**/ESSION (alert(1)); }", "div { width: expr\\65ssion(alert(1)); }",
    "div { background: url(https://evil.test/leak); }", "div { background: u/**/rl(https://evil.test/leak); }", "div { background: \\75rl(https://evil.test/leak); }",
    "div { background: image-set(\"https://evil.test/a.png\" 1x); }", "div { background: -webkit-image-set(\"https://evil.test/a.png\" 1x); }", "div { background: javascript:alert(1); }",
    "div { background: java/**/script:alert(1); }", "div { background: vbscript:msgbox(1); }", "div { background: data:text/html,<script>1</script>; }", "div { -moz-binding: url('x.xml#xss'); }",
    "div { -moz-/**/binding: none; }", "div { behavior: url(xss.htc); }", "div { *behavior: none; }", "div { _behavior : none; }", "div { color: red\0; }", "div { /* unclosed comment",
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
  ] {
    let el = HeadElement::Style(css.to_owned());
    assert!(!is_safe_head_element(&el), "CSS must be rejected: {css:?}");
    assert_eq!(render_head_elements(std::slice::from_ref(&el)), "");
    assert_eq!(render_sync(el.clone().into_html()), "");
    assert_eq!(render_sync(FragmentResponse { slot_id: 0, head: vec![el], body: FragmentBody::Text("ok".into()) }.into_html().expect("frag html")), "ok");
  }
  for safe_css in [
    "html { scroll-behavior: smooth; overscroll-behavior: contain; }", "body { color: #111; /* safe comment */ margin: 0; }",
    "body { font-family: \"Inter\", 'Helvetica Neue', sans-serif; /* \"theme\" */ content: \"ok\"; }", "div { content: \"hello \\\nworld\"; }", "div { content: \"hello \\\r\nworld\"; }",
    ".card { display: grid; gap: 1rem; }",
  ] {
    let el = HeadElement::Style(safe_css.to_owned());
    let expected = format!("<style>{safe_css}</style>");
    let expected_hoisted = format!(r#"<style data-cordis-sk="{}">{safe_css}</style>"#, crate::expected_style_key(safe_css));
    assert!(is_safe_head_element(&el));
    assert_eq!((render_head_elements(std::slice::from_ref(&el)), render_sync(el.clone().into_html())), (expected.clone(), expected.clone()));
    assert_eq!(render_sync(FragmentResponse { slot_id: 0, head: vec![el], body: FragmentBody::Text("ok".into()) }.into_html().expect("frag html")), format!("{expected_hoisted}ok"));
  }

  // Meta & PropertyMeta allowlists
  for good_meta in [
    "description", "robots", "viewport", "author", "keywords", "theme-color", "color-scheme", "generator", "application-name", "twitter:card", "twitter:title", "twitter:image:alt", "og:title",
    "dc.title", "apple-mobile-web-app-capable",
  ] {
    let el = he_meta(good_meta, "ok");
    assert!(is_safe_head_element(&el) && render_head_elements(&[el]) == format!(r#"<meta name="{good_meta}" content="ok">"#));
  }
  for good_prop in ["og:title", "og:description", "og:image:alt", "article:published_time", "twitter:card", "profile:username", "product:price.amount"] {
    let el = he_prop(good_prop, "ok");
    assert!(is_safe_head_element(&el) && render_head_elements(&[el]) == format!(r#"<meta property="{good_prop}" content="ok">"#));
  }

  // Fail-closed: non-allowlisted Meta/PropertyMeta, invalid Link/Preload URLs, blocked Charset/HttpEquiv
  let mut blocked: Vec<HeadElement> = [
    "http-equiv", "HTTP-EQUIV", "refresh", "Refresh", "content-security-policy", "Content-Security-Policy", "set-cookie", "Set-Cookie", "referrer", "Referrer", "origin-trial", "x-arbitrary",
    "desc\"x", "description\r\n", "description\0", "  ", "", "twitter:", "og:", "twitter:bad name", "twitter:bad\tname",
  ]
  .into_iter()
  .map(|n| he_meta(n, "val"))
  .collect();
  blocked.extend(
    ["http-equiv", "refresh", "content-security-policy", "set-cookie", "referrer", "evil:prop", "og:", "og:bad name", "og:title\n", "og:title\0", "", "   "].into_iter().map(|p| he_prop(p, "val")),
  );
  blocked.extend(
    [
      ("canonical", "relative/no-slash"),
      ("canonical", "/bad path"),
      ("canonical", "mailto:admin@example.com"),
      ("canonical", "tel:+15551234567"),
      ("canonical", "https://example.com/\r\ninject"),
      ("canonical", ""),
      ("preconnect", "https://evil.example"),
      ("dns-prefetch", "https://evil.example"),
      ("preconnect", "//evil.example"),
    ]
    .into_iter()
    .map(|(r, h)| he_link(r, h)),
  );
  blocked.extend(["utf-7", "utf-16"].into_iter().map(he_charset));
  blocked.extend(
    [("refresh", "0;url=https://evil.test"), ("Set-Cookie", "a=1"), ("Content-Security-Policy", "default-src *"), ("content-type", "text/html; charset=utf-7")]
      .into_iter()
      .map(|(k, v)| he_http_equiv(k, v)),
  );
  blocked.extend(
    [
      ("https://cdn.example.com/f.woff2", "font", None),
      ("http://evil.example/a.png", "image", None),
      ("//evil.com/f.woff2", "font", None),
      ("/\\evil.com/f.woff2", "font", None),
      ("/\t/evil.example/a.png", "image", None),
      ("javascript:alert(1)", "style", Some("")),
      ("/evil.js", "script", None),
      ("/doc.html", "document", None),
      ("/f.woff2", "font", Some("evil")),
      ("relative-without-slash.png", "image", None),
    ]
    .into_iter()
    .map(|(h, a, c)| he_preload(h, a, c)),
  );
  for el in &blocked {
    assert!(!is_safe_head_element(el), "must reject {el:?}");
  }
  assert_eq!(render_head_elements(&blocked), "");
  assert_eq!(render_sync(fragment(blocked.into_iter().map(IntoHtml::into_html))), "");
}

#[test]
fn deep_html_node_and_html_iterative_conversion_render_and_drop() {
  const DEPTH: usize = 20_000;
  let nest = |tag: &str, leaf: &str| {
    let mut n = HtmlNode::text(leaf);
    for _ in 0..DEPTH {
      n = HtmlNode::element(tag).child(n);
    }
    n
  };
  drop(nest("span", "drop-only"));
  drop(nest("div", "drop-html").into_html());
  let rendered = render_sync(nest("div", "leaf").into_html());
  assert_eq!(rendered.len(), DEPTH * ("<div>".len() + "</div>".len()) + "leaf".len());
  assert!(rendered.starts_with("<div><div>") && rendered.contains("<div>leaf</div>") && rendered.ends_with("</div></div>"));
}

#[test]
fn rfc8288_link_header_formatting_and_injection_rejection() {
  for (el, expected) in [
    (he_link("stylesheet", "/assets/app.css"), Some("</assets/app.css>; rel=preload; as=style")),
    (HeadElement::Stylesheet { href: "/assets/theme.css".into(), precedence: None }, Some("</assets/theme.css>; rel=preload; as=style")),
    (HeadElement::Stylesheet { href: "/assets/base.css".into(), precedence: Some("base".into()) }, Some("</assets/base.css>; rel=preload; as=style")),
    (HeadElement::Stylesheet { href: " /assets/trimmed.css ".into(), precedence: Some("components".into()) }, Some("</assets/trimmed.css>; rel=preload; as=style")),
    (he_link("MODULEPRELOAD", "/assets/app.js"), Some("</assets/app.js>; rel=modulepreload")),
    (he_preload("/fonts/inter.woff2", "font", Some("anonymous")), Some("</fonts/inter.woff2>; rel=preload; as=font; crossorigin=anonymous")),
    (he_preload("/img/hero.webp", "IMAGE", Some("")), Some("</img/hero.webp>; rel=preload; as=image; crossorigin")),
    (he_preload("/data/init.bin", "fetch", Some("use-credentials")), Some("</data/init.bin>; rel=preload; as=fetch; crossorigin=use-credentials")),
    (he_link("canonical", "/home"), None),
    (he_meta("description", "hi"), None),
  ] {
    assert_eq!(el.to_link_header().as_deref(), expected);
  }

  for bad_href in [
    "/a.css\r\nX-Injected: 1", "/a.css\nSet-Cookie: a=b", "/a.css\x00evil", "/a.css>; rel=evil", "/a.css<tag>", "/a.css, </evil.js>; rel=preload", "/a.css; as=script", "/a\"b.css", "/a b.css",
    "/\\evil.example/a.css", "//evil.example/a.css", "https://evil.example/a.css", "http://evil.example/a.css", "javascript:alert(1)", "data:text/css,body{}", "relative/app.css",
  ] {
    assert_eq!(HeadElement::Stylesheet { href: bad_href.into(), precedence: Some("base".into()) }.to_link_header(), None, "HeadElement::Stylesheet must reject {bad_href:?}");
    for (rel, as_type, crossorigin) in [("stylesheet", None, None), ("modulepreload", None, None), ("preload", Some("font"), Some("anonymous"))] {
      assert_eq!(format_link_header(bad_href, rel, as_type, crossorigin), None, "{rel} must reject {bad_href:?}");
    }
  }
  assert_eq!(format_link_header("/ok.js", "preload", Some("script"), None).as_deref(), Some("</ok.js>; rel=preload; as=script"));
  for (href, as_type, crossorigin) in [("/ok.html", Some("document"), None), ("/ok.woff2", Some("font"), Some("anonymous; evil=1")), ("/ok.woff2", None, None)] {
    assert_eq!(format_link_header(href, "preload", as_type, crossorigin), None);
  }
}

#[test]
fn brace_aware_scanner_and_dom_id_helpers() {
  for (name, expected) in [("id", true), ("ID", true), ("name", true), ("Name", true), ("class", false), ("data-id", false), ("id-x", false)] {
    assert_eq!(classify_attr(name) == AttrKind::DomId, expected);
  }

  assert_eq!(scan_unquoted_bytes(b"\"a/b\" // c", |i, b| b == b'/' && b"\"a/b\" // c".get(i + 1) == Some(&b'/')), Some(6));
  assert_eq!(find_closing_brace("a + { b: \"}\" } } tail"), Some(15));
  assert_eq!(find_closing_brace("unclosed { brace"), None);

  for (input, expected) in [
    (" x={a > b ? \"}\" : \"c\"} />rest", Ok((" x={a > b ? \"}\" : \"c\"} ", "rest", true))),
    (" x=\"unclosed", Err(TagOpenError::UnclosedQuote(3))),
    (" x={unbalanced", Err(TagOpenError::UnbalancedBrace(3))),
    (" x={ok}", Err(TagOpenError::UnclosedTag)),
  ] {
    assert_eq!(scan_tag_open_with(input, Some(find_closing_brace)), expected);
  }

  let s = "a={1 + 2} b=\"x\" c";
  let a = scan_html_attr_with(s, 0, s.len(), |sl, q| if q { Ok(Some(1)) } else { find_closing_brace(&sl[1..]).map(|r| Some(2 + r)).ok_or(()) }).unwrap().unwrap();
  assert_eq!((a.name, a.val, a.next), ("a", Some(HtmlAttrVal { raw_start: 2, quote: None, content_start: 2, content_end: 9 }), 9));
  let b = scan_html_attr_with(s, 10, s.len(), |_, _| Ok(Some(1))).unwrap().unwrap();
  assert_eq!((b.name, b.val, b.next), ("b", Some(HtmlAttrVal { raw_start: 12, quote: Some('"'), content_start: 13, content_end: 14 }), 15));
  let c = scan_html_attr_with(s, 16, s.len(), |_, _| Ok(Some(1))).unwrap().unwrap();
  assert_eq!((c.name, c.val, c.next), ("c", None, 17));
  for (input, ok_cb, expected) in [
    ("a=", true, Err(AttrScanError::MissingValue(2))),
    ("a=x\"y", true, Ok(Some(HtmlAttr { name: "a", after_name: 1, val: Some(HtmlAttrVal { raw_start: 2, quote: None, content_start: 2, content_end: 5 }), next: 5 }))),
    ("a=x'y b=1", true, Ok(Some(HtmlAttr { name: "a", after_name: 1, val: Some(HtmlAttrVal { raw_start: 2, quote: None, content_start: 2, content_end: 5 }), next: 5 }))),
    ("a=\"unclosed", true, Err(AttrScanError::UnclosedQuote(2))),
    ("a={bad", false, Err(AttrScanError::UnbalancedBrace(2))),
  ] {
    assert_eq!(scan_html_attr_with(input, 0, input.len(), |_, _| if ok_cb { Ok(Some(1)) } else { Err(()) }), expected);
  }
}

#[test]
fn background_imagesrcset_csp_nonce_and_linear_escape_regressions() {
  assert_eq!(classify_attr("background"), AttrKind::Url);
  assert_eq!(classify_attr("BACKGROUND"), AttrKind::Url);
  assert_eq!(classify_attr("imagesrcset"), AttrKind::Srcset);
  assert_eq!(classify_attr("ImageSrcSet"), AttrKind::Srcset);

  let tree = fragment([
    h("body").attr("background", "javascript:alert(1)"),
    h("td").attr("BACKGROUND", "https://cdn.example/bg.png"),
    h("link").attr("rel", "preload").attr("as", "image").attr("imagesrcset", "javascript:evil 1x, https://cdn.example/hero.webp 2x"),
  ]);
  assert_eq!(
    render_sync(tree),
    r#"<body background="about:blank"></body><td BACKGROUND="https://cdn.example/bg.png"></td><link rel="preload" as="image" imagesrcset="about:blank 1x, https://cdn.example/hero.webp 2x">"#
  );

  // Invalid CSP nonces (empty, control, whitespace, quotes, semicolons) must be rejected by try_for_request_with
  let base = RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest);
  for bad in ["", "a b", "a\tb", "a\r\nb", "abc'def", "abc;script-src 'unsafe-inline'", "abc\x7f"] {
    let err = base.try_for_request_with(|| Ok(bad.to_owned())).expect_err(&format!("invalid nonce must fail: {bad:?}"));
    assert!(matches!(err, SsrError::Deferred(ref msg) if msg.contains("nonce")), "expected SsrError::Deferred nonce error for {bad:?}, got {err:?}");
  }
  let ok_opts = base.try_for_request_with(|| Ok("validNonce_123-abc".to_owned())).expect("valid nonce");
  assert_eq!(ok_opts.nonce.as_deref(), Some("validNonce_123-abc"));

  // O(N) escaping on quote-heavy attributes & UTF-8 0xE2-heavy prose JSON (em-dash, curly quotes, euro, bullet)
  let prose = format!("{}\u{2028}{}", "“Cordis” — €10 • ".repeat(2048), "ok");
  let esc_json = escape_script_json(&prose);
  assert!(esc_json.contains(r"\u2028") && !esc_json.contains('\u{2028}'));

  let mixed_attr = format!("{}&{}", r#"a="1" b='2' "#.repeat(2048), r#"c="3""#.repeat(512));
  let expected_attr = mixed_attr.replace('&', "&amp;").replace('"', "&quot;").replace('\'', "&#39;");
  assert_attr_esc(&mixed_attr, &expected_attr);

  // CSS comment token-boundary preservation: comments between identifiers and forbidden functions must be rejected
  for bad_css in [
    "div { background: foo/* */url(https://evil.test/a); }", "div { background: a/**/url(https://evil.test/a); }", "div { width: foo/**/expression(alert(1)); }",
    "div { background: a/* */image-set(\"https://evil.test/a\" 1x); }", "div { background: a/* */-webkit-image-set(\"https://evil.test/a\" 1x); }", "a/**/@import \"https://evil.test/x.css\";",
  ] {
    assert!(!is_safe_head_element(&he_style(bad_css)), "comment-boundary CSS bypass must be rejected: {bad_css}");
  }
  assert!(is_safe_head_element(&he_style("div { /* safe comment */ color: red; }")));

  // Deterministic HTML5 unquoted/self-closing behavior in scan_tag_open_with regardless of trailing `{`
  for (input, expected) in [
    (" a=foo'bar>tail {later}", (" a=foo'bar", "tail {later}", false)),
    (" a=foo\"bar>tail {later}", (" a=foo\"bar", "tail {later}", false)),
    (" href=https://example.com/>tail {later}", (" href=https://example.com/", "tail {later}", false)),
    (" x={a}/>rest", (" x={a}", "rest", true)),
  ] {
    assert_eq!(scan_tag_open_with(input, Some(find_closing_brace)), Ok(expected));
  }
  // Linear O(N) scanning with many tags followed by a trailing `{`
  let mut many_tags = " a=1 />".repeat(4000);
  many_tags.push_str("{tail}");
  let mut cursor = many_tags.as_str();
  let mut count = 0usize;
  while let Ok((_, after, sc)) = scan_tag_open_with(cursor, Some(find_closing_brace)) {
    assert!(sc);
    count += 1;
    if after == "{tail}" {
      break;
    }
    cursor = after;
  }
  assert_eq!(count, 4000);

  // O(N) script-JSON escaping on U+2028/U+2029-heavy input with no `<`/`>`/`&`
  let ls_heavy = "\u{2028}\u{2029}".repeat(8192);
  let ls_esc = escape_script_json(&ls_heavy);
  assert_eq!(ls_esc.len(), 8192 * 12);
  assert!(!ls_esc.contains('\u{2028}') && !ls_esc.contains('\u{2029}'));
}

#[test]
fn single_pass_style_sanitizer_handles_all_forbidden_tokens_comments_escapes_and_boundaries() {
  for forbidden in [
    "@import 'evil.css';", "body { color: red; } @@IMPORT 'evil.css';", "@charset \"utf-8\";", "@c@charset 'utf-8';", "@im/**/port 'evil.css';", "a { background: url(https://evil.example/x.png); }",
    "a { background: URL \t\n (x); }", "a { background: url url(x); }", "a { background: u/**/rl(x); }", "a { background: url/**/(x); }", "a { background: \\75rl(x); }",
    "a { background: url\\28 x); }", "a { background: image-set(x 1x); }", "a { background: -webkit-image-set (x 1x); }", "a { width: expression(alert(1)); }", "a { -moz-binding: x; }",
    "a { -moz-bindingfoo: x; }", "a { behavior: x; }", "a { content: 'javascript:alert(1)'; }", "a { content: 'vbscript :1'; }", "a { content: 'data data:text/html,1'; }",
    "a { color: red; /* unclosed", "a { content: \"unclosed", "a { content: \"a\\\n\"; color: \0; }", "a { content: \"\\0\"; }",
  ] {
    assert!(!is_safe_head_element(&he_style(forbidden)), "must reject unsafe CSS: {forbidden:?}");
  }

  for safe in [
    "body { color: #111; margin: 0; padding: calc(1rem + 2px); }", ":root { --my-url: 1; --foo-data: 2; --bar-moz-binding: 3; }", ".foo-url(1) { color: blue; } .foo-data:hover { opacity: 0.9; }",
    ".x { font-family: 'Inter', sans-serif; /* safe comment */ background: linear-gradient(90deg, red, blue); }", "@media (min-width: 768px) { .grid { display: grid; gap: 1rem; } }",
    "/* comment 1 */ .a { color: red; } /* comment 2 */ .b { color: green; }",
  ] {
    assert!(is_safe_head_element(&he_style(safe)), "must allow safe CSS: {safe:?}");
  }
}

#[test]
fn large_payload_linear_escaping_attr_and_script_json_under_16mib_limit() {
  // Large quote-heavy HTML attribute payload (~512 KiB input -> ~2.6 MiB output, well under 16 MiB default cap)
  let attr_unit = "\"'\"'\"'\"'a";
  let attr_reps = (512 * 1024) / attr_unit.len();
  let large_attr = attr_unit.repeat(attr_reps);
  let mut attr_out = String::new();
  write_escaped_attr(&large_attr, &mut attr_out);
  let expected_unit = "&quot;&#39;&quot;&#39;&quot;&#39;&quot;&#39;a";
  assert_eq!(attr_out.len(), expected_unit.len() * attr_reps);
  assert!(attr_out.len() < DEFAULT_MAX_OUTPUT_BYTES);
  assert!(attr_out.starts_with(expected_unit) && attr_out.ends_with(expected_unit));
  assert!(!attr_out.contains('"') && !attr_out.contains('\''));

  let rendered = render_sync(h("div").attr("data-payload", large_attr));
  assert_eq!(rendered.len(), "<div data-payload=\"".len() + attr_out.len() + "\"></div>".len());
  assert!(rendered.starts_with(&format!("<div data-payload=\"{expected_unit}")));

  // Large U+2028/U+2029 + non-separator 0xE2 + HTML-special script JSON payload (~512 KiB input, < 16 MiB output)
  let json_unit = "{\"t\":\"\u{2028}\u{2029}—…€→</>&\"},";
  let json_reps = (512 * 1024) / json_unit.len();
  let large_json = json_unit.repeat(json_reps);
  let escaped_json = escape_script_json(&large_json);
  let expected_json_unit = r#"{"t":"\u2028\u2029—…€→\u003c/\u003e\u0026"},"#;
  assert!(matches!(escaped_json, Cow::Owned(_)));
  assert_eq!(escaped_json.len(), expected_json_unit.len() * json_reps);
  assert!(escaped_json.len() < DEFAULT_MAX_OUTPUT_BYTES);
  assert!(escaped_json.starts_with(expected_json_unit) && escaped_json.ends_with(expected_json_unit));
  for forbidden in ['<', '>', '&', '\u{2028}', '\u{2029}'] {
    assert!(!escaped_json.contains(forbidden));
  }

  // Large clean non-LS/PS 0xE2-heavy payload must stay zero-alloc (Cow::Borrowed)
  let clean_e2 = "—…€→".repeat(32 * 1024);
  assert_borrowed_eq(escape_script_json(&clean_e2), &clean_e2, "large non-LS/PS 0xE2");
}

#[test]
fn simd_style_sanitizer_differential_matches_reference_scalar() {
  let pad = ".card-header > .title { color: #1e293b; background: rgb(248, 250, 252); margin: 0 12px; }\n".repeat(2);
  for (raw_css, want) in [
    ("", true),
    ("body { color: red; }", true),
    ("/* license */ body { color: red; }", true),
    ("/* comment with \0 */ body { color: red; }", false),
    ("@@import 'x';", false),
    ("@-moz-binding: 1;", false),
    ("a { content: \"url(x)\"; }", false),
    ("a { content: 'javascript:1'; }", false),
    ("/* unclosed comment", false),
    ("a { content: \"unclosed", false),
  ] {
    assert_eq!(is_safe_head_element(&he_style(raw_css)), want, "CSS safety mismatch: {raw_css:?}");
  }
  for css in [format!("/* license */ {pad}"), format!("{pad} /* mid comment */ {pad}"), format!("{pad} content: \"/* not a comment */\"; {pad}")] {
    assert!(is_safe_head_element(&he_style(&css)), "safe padded CSS rejected: {css:?}");
  }
  for (suffix, want) in [
    ("content: 'unclosed /* comment';", true),
    ("content: \"a\\nb\";", true),
    ("content: \"a\\\nb\";", true),
    ("content: \"a\\\r\nb\";", true),
    ("content: \"a\nb\";", false),
    ("content: 'a\rb';", false),
    ("content: \"a\x0Cb\";", false),
    ("a { background: u/*x*/rl(x); }", false),
    ("a { background: ja/*x*/vascript:alert(1); }", false),
    ("@im/*x*/port 'x.css';", false),
    ("@char/*x*/set 'utf-8';", false),
    ("a { -moz-/*x*/binding: none; }", false),
    ("a { background: \\75rl(x); }", false),
    ("a { background: \\000075 rl(x); }", false),
    ("a { background: url\\28 x); }", false),
    ("a { content: \"\\0\"; }", false),
    ("a { content: \"ok\\", false),
    ("a { color: red; }\\", true),
    ("a { background: URL \t\n (x); }", false),
    ("a { background: IMAGE-SET(x); }", false),
    ("a { background: -WebKit-Image-Set (x); }", false),
    ("a { width: ExPrEsSiOn(1); }", false),
    ("a { behavior : url; }", false),
    ("a { content: 'vbscript :1'; }", false),
    ("a { content: 'data :text/html'; }", false),
    ("a { -MOZ-BINDING: 1; }", false),
    ("a { foo-moz-binding: 1; }", true),
    ("a { foo-url(1); --data: 2; }", true),
    ("a { content: \"a/b/c\"; } /* * / ** */ body { color: #000; }", true),
    ("a { content: \"open quote across comment /* still string */ end\"; }", true),
    ("a { content: \"open quote across \\\" escaped quote\"; }", true),
    ("/* leading */ a { color: red; } /* url( */ b { background: url(x); }", false),
    ("url/*x*/(a)", false),
    ("data/*x*/:text/plain,1", false),
    ("a { color: \0; }", false),
  ] {
    let css = format!("{pad} {suffix}");
    assert_eq!(is_safe_head_element(&he_style(&css)), want, "padded CSS mismatch: {suffix:?}");
  }
}

#[test]
fn simd_tag_open_scanner_differential_and_error_offsets() {
  fn ref_scan_tag_open(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
    let (b, mut p, mut st) = (s.as_bytes(), 0usize, 0u8);
    while p < b.len() {
      match b[p] {
        b'>' => return Ok((&s[..if st == 6 { p - 1 } else { p }], &s[p + 1..], st == 6)),
        b'/' if st <= 3 || st == 6 => (st, p) = (6, p + 1),
        c @ (b'"' | b'\'') if st == 4 => (st, p) = (1, p + 2 + b[p + 1..].iter().position(|&x| x == c).ok_or(TagOpenError::UnclosedQuote(p))?),
        b'{' if brace_hook.is_some() => (st, p) = (1, p + 2 + brace_hook.unwrap()(&s[p + 1..]).ok_or(TagOpenError::UnbalancedBrace(p))?),
        c => {
          st = if c.is_ascii_whitespace() {
            match st {
              2 => 3,
              0 | 5 | 6 => 1,
              _ => st,
            }
          } else if matches!(st, 2 | 3) && c == b'=' {
            4
          } else if matches!(st, 1 | 3 | 6) {
            2
          } else if st == 4 {
            5
          } else {
            st
          };
          p += 1;
        }
      }
    }
    Err(TagOpenError::UnclosedTag)
  }

  for input in [
    ">", "/>", "//>", "///>", "div>", "div/>", "div//>", "div///>", "div a=1/>rest", "div a=1 //>rest", "div a=1 ///>rest", "div a=http://example.com/x=1&y=2/>rest",
    "div a=http://example.com/x=1 />rest", "div a = \"hello > world\" b = 'x=y/>' />tail", "div a=\"unclosed>tail", "div a = 'unclosed", "div {expr} a={nested{1}} />tail", "div a = {unbalanced>tail",
    "div {unbalanced", "div a=x{y}z/>tail", "div=foo>tail", "div = >tail", "div a= >tail", "div a=/>tail", "div a= />tail", "div / / >tail", "div // / >tail", "unclosed tag",
  ] {
    assert_eq!(scan_tag_open_with(input, None), ref_scan_tag_open(input, None), "no-hook mismatch on {input:?}");
    assert_eq!(scan_tag_open_with(input, Some(find_closing_brace)), ref_scan_tag_open(input, Some(find_closing_brace)), "hook mismatch on {input:?}");
  }

  for (inp, hook, err) in [
    ("div a=\"unclosed", None, TagOpenError::UnclosedQuote(6)),
    ("div a = 'unclosed", None, TagOpenError::UnclosedQuote(8)),
    ("div a={unbalanced", Some(find_closing_brace as fn(&str) -> Option<usize>), TagOpenError::UnbalancedBrace(6)),
    ("div {unbalanced", Some(find_closing_brace), TagOpenError::UnbalancedBrace(4)),
  ] {
    assert_eq!(scan_tag_open_with(inp, hook), Err(err));
  }

  let (b63_esc, b60_span, b60_unclosed, b63_trail_bs) = (
    format!("{}\"a\\\"", "x".repeat(60)),
    format!("{}\"open_before_64}}close_after_64\"}}tail", "x".repeat(60)),
    format!("{}\"unclosed_across_64_boundary}}", "x".repeat(60)),
    format!("{}\"a\\", "x".repeat(60)),
  );
  for (inp, exp) in [
    (r#"a + "}" + { b: '\"' } + '\\'}rest"#, Some(28)),
    (r#""unclosed\"#, None),
    (r#""escaped\\"}rest"#, Some(11)),
    (&format!("{b63_esc}still_in_quote\"}}tail"), Some(b63_esc.len() + 15)),
    (&b60_span, Some(b60_span.len() - 5)),
    (&b60_unclosed, None),
    (&b63_trail_bs, None),
  ] {
    assert_eq!(find_closing_brace(inp), exp);
  }
  assert_eq!(scan_unquoted_bytes(br#""skip:x" 'skip\'s:y' target:here"#, |_, b| b == b':'), Some(27));
  assert_eq!(scan_unquoted_bytes(br#""unclosed\"#, |_, b| b == b'u'), None);

  let attr_src = "href=https://a.com/x?k=v&c=1}/>rest";
  let a = scan_html_attr_with(attr_src, 0, attr_src.len(), |_, _| Ok(None)).unwrap().unwrap();
  assert_eq!((a.name, a.val), ("href", Some(HtmlAttrVal { raw_start: 5, quote: None, content_start: 5, content_end: 29 })));
  assert_eq!(
    scan_html_attr_with("a=x\"y>", 0, 6, |_, _| Ok(None)),
    Ok(Some(HtmlAttr { name: "a", after_name: 1, val: Some(HtmlAttrVal { raw_start: 2, quote: None, content_start: 2, content_end: 5 }), next: 5 }))
  );
  assert_eq!(scan_html_attr_with("a=x{bad>", 0, 8, |_, _| Err(())), Err(AttrScanError::UnbalancedBrace(3)));

  for pad_len in 0..8 {
    let p = "a".repeat(pad_len);
    assert_eq!(escape_text(&format!("{p}<script>\"&'</script>")).as_ref(), format!("{p}&lt;script&gt;\"&amp;'&lt;/script&gt;"));
    assert_eq!(escape_text(&format!("{p}<=&'")).as_ref(), format!("{p}&lt;=&amp;'"));
    assert_attr_esc(&format!("{p}\"#&'<>"), &format!("{p}&quot;#&amp;&#39;&lt;&gt;"));
  }
}

#[test]
fn swar_borrow_pairs_boundaries_capacity_utf8_and_dense_payloads() {
  let cases =
    [("'&", "'&amp;", "&#39;&amp;", r"'\u0026"), ("=<", "=&lt;", "=&lt;", r"=\u003c"), ("#\"", "#\"", "#&quot;", "#\""), ("'&\u{00e9}", "'&amp;\u{00e9}", "&#39;&amp;\u{00e9}", "'\\u0026\u{00e9}")];
  for pad in (0..=16).chain(60..=72) {
    let (prefix, suffix) = ("x".repeat(pad), "y".repeat(16 - (pad % 8)));
    for &(pair, exp_text, exp_attr, exp_json) in &cases {
      let input = format!("{prefix}{pair}{suffix}");
      assert_esc(escape_text, write_escaped_text, &input, &format!("{prefix}{exp_text}{suffix}"));
      assert_attr_esc(&input, &format!("{prefix}{exp_attr}{suffix}"));
      let got_json = escape_script_json(&input);
      assert_eq!(got_json.as_ref(), format!("{prefix}{exp_json}{suffix}"));
      if pair == "#\"" {
        assert!(matches!(got_json, Cow::Borrowed(_)));
      }
      let chained = format!("{prefix}&{prefix}{pair}{suffix}");
      assert_esc(escape_text, write_escaped_text, &chained, &format!("{prefix}&amp;{prefix}{exp_text}{suffix}"));
      assert_attr_esc(&chained, &format!("{prefix}&amp;{prefix}{exp_attr}{suffix}"));
      assert_eq!(escape_script_json(&chained).as_ref(), format!("{prefix}\\u0026{prefix}{exp_json}{suffix}"));
    }
  }
  for pad in (0..=16).chain([63, 64, 65]) {
    let p = "z".repeat(pad);
    assert_eq!(escape_script_json(&format!("{p}'&\u{00e9}—€=<#\u{2028}'&\u{2029}\u{00e9}")).as_ref(), format!("{p}'\\u0026\u{00e9}—€=\\u003c#\\u2028'\\u0026\\u2029\u{00e9}"));
    let clean_e2 = format!("{p}—€…→'=#\"\u{00e9}");
    assert_borrowed_eq(escape_script_json(&clean_e2), &clean_e2, "script_json clean multibyte");
  }
  for pad in 0..=8 {
    let (pre, suf) = ("a".repeat(pad), "b".repeat(8 - pad));
    for (chunk, expected) in [
      ("'&      ", "'&amp;      "),
      ("=<      ", "=&lt;      "),
      ("?>      ", "?&gt;      "),
      ("'&=&lt?", "'&amp;=&amp;lt?"),
      ("      '&", "      '&amp;"),
      ("      =<", "      =&lt;"),
      ("      ?>", "      ?&gt;"),
    ] {
      let (input, want) = (format!("{pre}{chunk}{suf}"), format!("{pre}{expected}{suf}"));
      assert_esc(escape_text, write_escaped_text, &input, &want);
      assert_eq!(render_sync(h("p").text(input)), format!("<p>{want}</p>"));
    }
    for (chunk, expected) in [
      ("#\"      ", "#&quot;      "),
      ("('      ", "(&#39;      "),
      ("'&      ", "&#39;&amp;      "),
      ("=<      ", "=&lt;      "),
      ("?>      ", "?&gt;      "),
      ("      #\"", "      #&quot;"),
      ("      ('", "      (&#39;"),
    ] {
      let (input, want) = (format!("{pre}{chunk}{suf}"), format!("{pre}{expected}{suf}"));
      assert_attr_esc(&input, &want);
      assert_eq!(render_sync(h("div").attr("title", input)), format!("<div title=\"{want}\"></div>"));
    }
    for (chunk, expected) in
      [("'&\u{00e9}    ", "'\\u0026\u{00e9}    "), ("=<      ", "=\\u003c      "), ("?>      ", "?\\u003e      "), ("\u{3042}\u{2028} ", "\u{3042}\\u2028 "), ("\u{3042}\u{2029} ", "\u{3042}\\u2029 ")]
    {
      assert_eq!(escape_script_json(&format!("{pre}{chunk}{suf}")).as_ref(), format!("{pre}{expected}{suf}"));
    }
  }
  for len in [1, 16, 191, 192, 193, 512] {
    let (text_in, text_expected) = (format!("{}&", "a".repeat(len - 1)), format!("{}&amp;", "a".repeat(len - 1)));
    for cap in [len * 5, len, 0] {
      let mut buf = String::with_capacity(cap);
      write_escaped_text(&text_in, &mut buf);
      assert_eq!(buf, text_expected);
    }
    let (attr_in, attr_expected) = if len == 1 { ("'".into(), "&#39;".into()) } else { (format!("'{}\"", "b".repeat(len - 2)), format!("&#39;{}&quot;", "b".repeat(len - 2))) };
    for cap in [len * 6, len * 6 - 1, 0] {
      let mut abuf = String::with_capacity(cap);
      write_escaped_attr(&attr_in, &mut abuf);
      assert_eq!(abuf, attr_expected);
    }
  }
  let check_prefixed = |prefix: &str, input: &str, writer: fn(&str, &mut String), expected_suffix: &str| {
    let mut buf = String::from(prefix);
    writer(input, &mut buf);
    assert_eq!(buf, format!("{prefix}{expected_suffix}"));
  };
  for prefix in ["<p>", "x".repeat(64).as_str(), "y".repeat(256).as_str()] {
    check_prefixed(prefix, "é<&>日本語&<🚀>—&", write_escaped_text, "é&lt;&amp;&gt;日本語&amp;&lt;🚀&gt;—&amp;");
    check_prefixed(prefix, "café\"'&<>🚀\"'&", write_escaped_attr, "café&quot;&#39;&amp;&lt;&gt;🚀&quot;&#39;&amp;");
  }
  let (dense_text, want_text, dense_attr, want_attr) = ("&<>".repeat(80), "&amp;&lt;&gt;".repeat(80), "\"'&<>".repeat(64), "&quot;&#39;&amp;&lt;&gt;".repeat(64));
  assert_eq!(escape_text(&dense_text).as_ref(), want_text);
  check_prefixed("pre:", &dense_text, write_escaped_text, &want_text);
  assert_eq!(escape_attr(&dense_attr).as_ref(), want_attr);
  check_prefixed("pre:", &dense_attr, write_escaped_attr, &want_attr);
  assert_eq!(escape_script_json(&"<>&\u{2028}\u{2029}é🚀—".repeat(40)).as_ref(), r"\u003c\u003e\u0026\u2028\u2029é🚀—".repeat(40));

  let long_utf8 = "Café — 日本語 & <tag attr=\"val\" 'single'> ".repeat(12);
  check_prefixed("<p>prefix:", &long_utf8, write_escaped_text, &escape_text(&long_utf8));
  check_prefixed("<div data-x=\"prefix:", &long_utf8, write_escaped_attr, &escape_attr(&long_utf8));

  let out = render_sync(fragment([
    raw(
      r#"<!doctype html><html lang="en" data-copy="&copy; 2026 &mdash; A & B &nbsp; &#169; &#x2014; &amp;copy;" onclick="alert(1)" style="background:url(javascript:alert(1))"><head><title>E</title></head><body class="a&nbsp;b" title="Tom &amp; Jerry &copy;" id="cordis-s-0" style="color: red"><p>ok</p></body></html>"#,
    ),
    html_attrs().attr("dir", "ltr"),
    body_attrs().attr("class", "extra").attr("data-ok", "1"),
  ]));
  assert!(out.contains(r#"<html lang="en" data-copy="&copy; 2026 &mdash; A &amp; B &nbsp; &#169; &#x2014; &amp;copy;" dir="ltr">"#));
  assert!(out.contains(r#"<body class="a&nbsp;b extra" title="Tom &amp; Jerry &copy;" style="color: red" data-ok="1">"#));
}

#[test]
fn root_attr_hoisting_sanitizes_xss_event_handlers_dom_clobbering_and_ignores_decoy_tags() {
  // 1. Pre-flush splicing must block on* handlers, data-cordis*, invalid names, DOM-clobbering IDs, srcdoc, unsafe URLs, and escape quote breakouts
  let malicious_page = document(
    "en",
    h("head").child(h("title").text("Sec")),
    h("body").children([
      html_attrs()
        .attr("onclick", "alert(1)")
        .attr("ONLOAD", "evil()")
        .attr("data-cordis-island", "pwn")
        .attr("bad name", "x")
        .attr("id", "document")
        .attr("name", "location")
        .attr("srcdoc", "<script>alert(1)</script>")
        .attr("data-quote", r#"" onmouseover="alert(1)"#)
        .attr("dir", "rtl"),
      body_attrs().attr("onmouseover", "alert(2)").attr("data-cordis-s", "0").attr("id", "window").attr("href", "javascript:alert(3)").attr("class", r#"safe" onclick="evil()"#),
      h("p").text("ok"),
    ]),
  );
  let out = render_sync(malicious_page);
  for forbidden in [
    r#" onclick=""#, r#" ONLOAD=""#, r#" onload=""#, r#" onmouseover=""#, "data-cordis-island", "data-cordis-s", "bad name", r#"id="document""#, r#"name="location""#, r#"id="window""#, "srcdoc=",
    "javascript:",
  ] {
    assert!(!out.contains(forbidden), "forbidden payload {forbidden:?} leaked into output: {out}");
  }
  assert!(out.contains(r#"dir="rtl""#), "safe dir attr missing: {out}");
  assert!(out.contains(r#"data-quote="&quot; onmouseover=&quot;alert(1)""#), "quote breakout not escaped: {out}");
  assert!(out.contains(r#"class="safe&quot; onclick=&quot;evil()""#), "class quote breakout not escaped: {out}");

  // 2. Root tag finder must ignore decoy <html>/<body> tags inside comments, scripts, styles, titles, and quoted attributes
  for (label, prefix, html_open, mid, body_open, suffix) in [
    ("comment decoy", "<!doctype html><!-- <html class=\"fake\"><body> -->", "<html lang=\"en\">", "<head></head>", "<body>", "ok</body></html>"),
    ("script decoy", "<!doctype html>", "<html lang=\"en\">", "<head><script>const s = \"<body class='fake'>\";</script></head>", "<body>", "ok</body></html>"),
    ("style decoy", "<!doctype html>", "<html lang=\"en\">", "<head><style>/* <body> */</style></head>", "<body>", "ok</body></html>"),
    ("title decoy", "<!doctype html>", "<html lang=\"en\">", "<head><title><body></title></head>", "<body>", "ok</body></html>"),
    ("quoted attr decoy", "<!doctype html>", "<html lang=\"en\">", "<head><meta content=\"<body class='fake'>\"></head>", "<body>", "ok</body></html>"),
  ] {
    let raw_doc = format!("{prefix}{html_open}{mid}{body_open}{suffix}");
    let rendered = render_sync(fragment([raw(raw_doc), html_attrs().attr("dir", "rtl"), body_attrs().attr("data-real", "1")]));
    assert!(rendered.contains(&format!("{prefix}<html lang=\"en\" dir=\"rtl\">{mid}<body data-real=\"1\">{suffix}")), "decoy case {label} spliced into wrong tag: {rendered}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn late_suspense_root_attr_templates_block_xss_and_clobbering() {
  use futures_util::StreamExt;
  let page = document(
    "en",
    h("head").child(h("title").text("LateSec")),
    h("body").child(suspense("wait", async {
      fragment([
        html_attrs().attr("onclick", "alert(1)").attr("data-cordis-x", "1").attr("id", "document").attr("dir", "rtl"),
        body_attrs().attr("onload", "evil()").attr("data-quote", r#"" onload="x"#).attr("class", "ok"),
        h("p").text("done"),
      ])
    })),
  );
  let mut s = render_stream_with_options(page, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  let _shell = s.next().await.unwrap().unwrap();
  let deferred = s.next().await.unwrap().unwrap();
  for forbidden in [r#" onclick=""#, r#" onload=""#, "data-cordis-x", r#"id="document""#] {
    assert!(!deferred.contains(forbidden), "late template leaked {forbidden:?}: {deferred}");
  }
  assert!(deferred.contains(r#"<template id="cordis-ha-0"><i dir="rtl"></i></template>"#), "missing sanitized late html template: {deferred}");
  assert!(deferred.contains(r#"<template id="cordis-ba-0"><i data-quote="&quot; onload=&quot;x" class="ok"></i></template>"#), "missing sanitized late body template: {deferred}");
}

#[test]
fn srcset_sanitization_coalesces_clean_slices_and_handles_edge_cases() {
  let collect_segs = |input: &str| {
    let mut segs = Vec::new();
    let res: Result<(), ()> = visit_sanitized_srcset_attr(input, |seg| {
      assert!(!seg.is_empty(), "must never emit empty segment");
      segs.push(seg.to_owned());
      Ok(())
    });
    res.expect("visit_sanitized_srcset_attr must succeed");
    segs
  };

  // Clean multi-candidate srcset emits in a single contiguous slice (1 emit call)
  let clean = "https://cdn.example.com/a.jpg 320w, https://cdn.example.com/b.jpg 640w, /img/café.png 1024w, /img/日本語.webp 2x";
  assert_eq!(collect_segs(clean), vec![clean]);

  // Empty string emits 0 segments
  assert!(collect_segs("").is_empty());

  // Whitespace/commas-only emits 1 segment
  assert_eq!(collect_segs("  ,,,  "), vec!["  ,,,  "]);

  // Mixed safe/unsafe candidates coalesce surrounding clean slices instead of splitting per candidate
  let mixed = "/a.png 1x, https://cdn.example.com/b.png 2x, javascript:alert(1) 3x, /c.png 4x, /d.png 5x";
  assert_eq!(collect_segs(mixed), vec!["/a.png 1x, https://cdn.example.com/b.png 2x, ", "about:blank", " 3x, /c.png 4x, /d.png 5x"]);

  // Trailing commas, parenthesized descriptors, and control chars preserve exact output with minimal splits
  assert_eq!(collect_segs("javascript:alert(1),,, /ok.png (1,2/3), /café.png 2x"), vec!["about:blank", ",,, /ok.png (1,2/3), /café.png 2x"]);
  assert_eq!(collect_segs("  \x01/ok.png 1x, /next.png 2x"), vec!["  ", "/ok.png", " 1x, /next.png 2x"]);
  assert_eq!(collect_segs("  \x00"), vec!["  "]);
}

#[test]
fn unicode_whitespace_fragment_ids_and_sanitize_url_slice() {
  for blocked in [
    "", "   ", "\u{00A0}", "\u{2003}", "\u{3000}", "\u{00A0}location\u{00A0}", "\u{2003}window", "document\u{3000}", "\u{00A0}cordis-slot\u{2003}", "\u{3000}$cordis_rt", "\u{00A0}__proto__\u{3000}",
    "LOCATION",
  ] {
    assert!(is_blocked_fragment_id(blocked), "expected blocked fragment id for {blocked:?}");
  }
  for allowed in ["card-1", "section_main", "user\u{00A0}profile", "my-location", "item-42"] {
    assert!(!is_blocked_fragment_id(allowed), "expected allowed fragment id for {allowed:?}");
  }
  for (inp, exp) in [
    ("https://example.com/a?b=1", "https://example.com/a?b=1"),
    ("http://example.com/a", "http://example.com/a"),
    ("/relative/path", "/relative/path"),
    ("#anchor", "#anchor"),
    ("mailto:user@example.com", "mailto:user@example.com"),
    ("", ""),
    ("   \t\n", ""),
    ("javascript:alert(1)", "about:blank"),
    ("  \tJaVaScRiPt:alert(1)", "about:blank"),
    ("vbscript:msgbox(1)", "about:blank"),
    ("data:text/html,<script>1</script>", "about:blank"),
    ("//evil.example/x", "about:blank"),
    ("/\\evil.example/x", "about:blank"),
  ] {
    assert_eq!(sanitize_url_slice(inp), exp);
  }
}

#[test]
fn inline_style_attribute_strict_css_sanitization_and_attr_classification() {
  assert!(classify_attr("style") == AttrKind::Style && classify_attr("STYLE") == AttrKind::Style && classify_attr("Style") == AttrKind::Style);
  assert!(classify_attr("class") != AttrKind::Style && classify_attr("data-style") != AttrKind::Style);
  let visit_style = |css: &str| {
    let mut visited = String::new();
    let Ok(()) = visit_sanitized_style_attr::<std::convert::Infallible>(css, &mut |s: &str| {
      visited.push_str(s);
      Ok(())
    });
    visited
  };
  for css in [
    "color: red; font-weight: 600", "display: flex; gap: 0.5rem; align-items: center", "background-color: #fafafa; border: 1px solid rgba(0, 0, 0, 0.1)", "content: \"hello 'world'\"",
    "width: calc(100% - 2rem); z-index: 10", "color: #111; background-color: #fff; padding: 8px 16px; border-radius: 4px", "display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem",
    r#"content: "\2022""#, r"color: \72 ed", "color: #112233; margin: 4px 8px",
  ] {
    assert!(is_safe_css(css) && sanitize_style_attr(css) == Some(css) && visit_style(css) == css, "safe CSS rejected: {css:?}");
    let rendered = render_sync(h("div").attr("style", css).text("ok"));
    assert!(rendered.starts_with("<div style=\"") && rendered.ends_with(">ok</div>"), "safe style dropped: {rendered}");
  }
  assert_eq!(render_sync(h("div").attr("style", "content: \"a\"")), "<div style=\"content: &quot;a&quot;\"></div>");
  for bad in [
    "background: url(https://evil.example/leak?c=1)", "background-image: URL('https://evil.example/x.png')", "background: u/**/rl(https://evil.example/split)",
    "background: \\75rl(https://evil.example/esc)", "background: \\75\\72\\6c(https://evil.example/hex)", "width: expression(alert(1))", "width: EXPR/**/ESSION(alert(1))",
    "@import url(https://evil.example/a.css);", "@charset \"utf-7\";", "-moz-binding: url(https://evil.example/xbl#xss)", "behavior: url(xss.htc)", "background-image: image-set(url(a.png) 1x)",
    "background-image: -webkit-image-set(url(a.png) 1x)", "background: javascript:alert(1)", "background: vbscript:msgbox(1)", "background: data:text/html,<script>alert(1)</script>",
    "color: red; /* unclosed comment", "content: \"unclosed string", "content: \"line1\nline2\"", "color:\0red", r"expr\0ession(alert(1))", r"\000000url(https://evil.example/a)",
    r"behavior:\0 url(xss.htc)", r"color: \0red", r"color: \00red", r"color: \000000 red", "color: \\0\tred", "color: \\0\r\nred", "color: \\0\x0Cred", "content: \"\\\0\"", "color: \\\0red",
    r"color: red; padding: 12px; width: expr\0ession(alert(1))", "color: red; padding: 12px; content: \"\\\0\"", r"background: \000000\75rl(https://evil.example/x)", "color:red;<",
    "color:red; content:'<'", "color:blue;</style><script>alert(1)</script>", "<", "/* < */ color:green",
  ] {
    assert!(sanitize_style_attr(bad).is_none() && visit_style(bad).is_empty(), "must reject: {bad:?}");
    for attr_name in ["style", "STYLE", "Style"] {
      assert_eq!(render_sync(h("div").attr(attr_name, bad).attr("class", "keep").text("ok")), "<div class=\"keep\">ok</div>");
    }
  }
  let root_out = render_sync(crate::doc(
    [h("title").text("Style")],
    [html_attrs().attr("style", "background: url(https://evil.example/html)").attr("data-ok", "1"), body_attrs().attr("style", "color: #111").attr("class", "app"), h("p").text("hi")],
  ));
  assert!(root_out.contains("<html lang=\"en\" data-ok=\"1\">") && root_out.contains("<body style=\"color: #111\" class=\"app\">"));

  for (name, expected) in [
    ("class", AttrKind::Normal),
    ("data-user", AttrKind::Normal),
    ("aria-label", AttrKind::Normal),
    ("id", AttrKind::DomId),
    ("ID", AttrKind::DomId),
    ("name", AttrKind::DomId),
    ("NAME", AttrKind::DomId),
    ("href", AttrKind::Url),
    ("HREF", AttrKind::Url),
    ("src", AttrKind::Url),
    ("xlink:href", AttrKind::Url),
    ("formaction", AttrKind::Url),
    ("srcset", AttrKind::Srcset),
    ("imagesrcset", AttrKind::Srcset),
    ("style", AttrKind::Style),
    ("STYLE", AttrKind::Style),
    ("onclick", AttrKind::Blocked),
    ("ONERROR", AttrKind::Blocked),
    ("srcdoc", AttrKind::Blocked),
    ("SRCDOC", AttrKind::Blocked),
    ("data-cordis", AttrKind::Blocked),
    ("data-cordis-id", AttrKind::Blocked),
    ("DATA-CORDIS-SLOT", AttrKind::Blocked),
    ("", AttrKind::Blocked),
    ("bad name", AttrKind::Blocked),
    ("bad=name", AttrKind::Blocked),
    ("bad>name", AttrKind::Blocked),
    ("bad\"name", AttrKind::Blocked),
    ("bad'name", AttrKind::Blocked),
    ("bad/name", AttrKind::Blocked),
    ("bad\x00name", AttrKind::Blocked),
  ] {
    assert_eq!(classify_attr(name), expected, "classify_attr({name:?}) mismatch");
  }
}

#[test]
fn html5_unquoted_attr_quotes_preserve_trailing_attrs_and_foreign_breakouts() {
  let spliced = render_sync(fragment([
    raw("<!doctype html><html data-x=a\"b lang=\"en\" data-h=\"keep\"><head><title>T</title></head><body data-y=c'd class=\"orig\" data-b=\"keep\"><p>ok</p></body></html>"),
    html_attrs().attr("dir", "ltr"),
    body_attrs().attr("class", "extra").attr("data-added", "1"),
  ]));
  for want in ["data-x=\"a&quot;b\"", "lang=\"en\"", "data-h=\"keep\"", "dir=\"ltr\"", "data-y=\"c&#39;d\"", "class=\"orig extra\"", "data-b=\"keep\"", "data-added=\"1\""] {
    assert!(spliced.contains(want), "missing {want}: {spliced}");
  }
  for (raw_doc, head_el, expected_meta) in [
    ("<!doctype html><html><head><svg><font data-x=a\"b color=red></head><body><p>ok</p></body></html>", meta("description", "hoisted"), "<meta name=\"description\" content=\"hoisted\">"),
    (
      "<!doctype html><html><head><math><annotation-xml data-x=a'b encoding=text/html></head></annotation-xml></math><body><p>ok</p></body></html>",
      meta("robots", "noindex"),
      "<meta name=\"robots\" content=\"noindex\">",
    ),
  ] {
    let out = render_sync(fragment([raw(raw_doc), Html::Head(vec![head_el])]));
    assert!(out.find(expected_meta).expect("meta") < out.find("</head>").expect("head close"), "wrong splice: {out}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_scan_blocks_malformed_end_tag_breakouts_in_suspense_and_head() {
  for payload in [
    "</div <template>></template><script>alert(1)</script>", "</div a=\"<template>\"></template><script>alert(1)</script>", "</div a='<template>'></template><script>alert(1)</script>",
    "</tr <template>></template><script>alert(1)</script>", "</1<template>></template><script>alert(1)</script>", "</ <template>></template><script>alert(1)</script>",
    "</<template>></template><script>alert(1)</script>", "</div attr=\"x>y\" <template>></template><script>alert(1)</script>",
  ] {
    let out = collect_slot(raw(payload)).await;
    let body = slot_template_body(&out);
    assert!(!body.contains("</template>") && body.contains("&lt;/template><script>alert(1)</script>"), "breakout for {payload:?}: {body:?}");
  }
  for (chunks, expected) in [
    (&["</div ", "<template>></template><script>alert(1)</script>"][..], "</div <template>>&lt;/template><script>alert(1)</script>"),
    (&["</", "div <template>></template><script>alert(1)</script>"], "</div <template>>&lt;/template><script>alert(1)</script>"),
    (&["</tr", " <template>></template><script>alert(1)</script>"], "</tr <template>>&lt;/template><script>alert(1)</script>"),
    (&["</!", "<template>></template><script>alert(1)</script>"], "</!<template>>&lt;/template><script>alert(1)</script>"),
    (&["</!<template>></template><script>alert(1)</script>"], "</!<template>>&lt;/template><script>alert(1)</script>"),
    (&["<", "/", "!", "<template>", "></template><script>alert(1)</script>"], "</!<template>>&lt;/template><script>alert(1)</script>"),
    (&["</div a=\"", "<template>\"></template><script>alert(1)</script>"], "</div a=\"<template>\">&lt;/template><script>alert(1)</script>"),
    (&["<", "/", "div", " x=\"", "<template>", "\"></template><script>alert(1)</script>"], "</div x=\"<template>\">&lt;/template><script>alert(1)</script>"),
  ] {
    assert_slot_chunks(chunks, expected).await;
  }
  for payload in ["</div <template>></template><script>alert(1)</script>", "</div x=\"<template>\"></template><script>alert(1)</script>", "</!<template>></template><script>alert(1)</script>"] {
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_streaming_mode(mode);
      let page = body_doc([suspense("loading-a", async { h("p").text("ready") }), suspense("loading-b", async move { Html::Head(vec![raw(payload)]) })]);
      let full = collect_stream(page, Some(opts)).await.concat();
      let head_rest = &full[full.find("<template id=\"cordis-head-").expect("late head template wrapper")..];
      let head_end = head_rest.find("</template>").expect("closing head template");
      assert!(head_rest[..head_end].contains("&lt;/template><script>alert(1)</script>"));
      assert!(!head_rest[head_end + "</template>".len()..].starts_with("<script>alert(1)</script>"));
    }
  }
}

#[test]
fn css_multi_comment_bypass_and_safe_comments() {
  for blocked in [
    "a/*1*/u/*2*/rl(https://evil.com)", "u/*1*/u/*2*/rl(x)", "b/*1*/e/*2*/xpression(1)", "v/*1*/b/*2*/e/*3*/xpression(1)", "image/*1*/-/*2*/moz-binding", "@/*1*/im/*2*/port", "@/*1*/ch/*2*/arset",
    "b/*1*/e/*2*/havior:url(x)", "v/*1*/b/*2*/script:alert(1)", "j/*1*/a/*2*/vascript:1", "d/*1*/a/*2*/ta:text/html,1", "-/*1*/webkit/*2*/-image-set(x)", "a/*1*/\\75 /*2*/rl(https://evil.com)",
    "@/*1*/\\69 m/*2*/port", "background: a/*1*/u/*2*/rl(https://evil.com)", "@image-set(a 1x)", "@/*1*/im/*2*/age-set(a 1x)", "@url(https://evil.com)", "url  \t(https://evil.com)",
    "url/*1*/(https://evil.com)", "behavior \t : x", "-/*1*/moz-binding", "@@import 'a.css'", "data \n :text/html,1",
  ] {
    assert!(!is_safe_css(blocked), "is_safe_css must reject multi-comment bypass: {blocked:?}");
    assert!(sanitize_style_attr(blocked).is_none(), "sanitize_style_attr must reject: {blocked:?}");
    assert!(!is_safe_head_element(&he_style(blocked)), "HeadElement::Style must reject: {blocked:?}");
  }

  for safe in [
    "color:/*1*/red;/*2*/margin:/*3*/0", "background:/*1*/linear-gradient(/*2*/red, blue)", "a { /*1*/ color: /*2*/ #fff; /*3*/ border: /*4*/ 1px solid black; }", "content: 'a/*1*/u/*2*/rl(x)'",
    "font-family: /*1*/ 'Open Sans' /*2*/, sans-serif", "user-select: none; display: block; visibility: visible; border: 0; justify-content: center; empty-cells: hide; inline-size: 100%",
    "-webkit-transform: translateX(0); -moz-appearance: none; import: 1; charset: utf-8; urlx(1); data-attr: 1", "url foo(1); behavior foo: 1",
  ] {
    assert!(is_safe_css(safe), "is_safe_css must allow safe multi-comment CSS: {safe:?}");
    assert_eq!(sanitize_style_attr(safe), Some(safe));
    assert!(is_safe_head_element(&he_style(safe)));
  }
}

#[test]
fn scan_strict_entity_decoding_and_find_head_close() {
  for (name, expected) in [
    (&b"lt"[..], b'<'),
    (b"LT", b'<'),
    (b"gt", b'>'),
    (b"GT", b'>'),
    (b"amp", b'&'),
    (b"AMP", b'&'),
    (b"Tab", b'\t'),
    (b"sol", b'/'),
    (b"quot", b'"'),
    (b"QUOT", b'"'),
    (b"apos", b'\''),
    (b"bsol", b'\\'),
    (b"plus", b'+'),
    (b"dash", b'-'),
    (b"hyphen", b'-'),
    (b"colon", b':'),
    (b"dollar", b'$'),
    (b"lowbar", b'_'),
    (b"NewLine", b'\n'),
  ] {
    assert_eq!(decode_named_entity(name), Some(expected), "exact {:?}", core::str::from_utf8(name));
  }
  for wrong_case in [
    &b"Lt"[..],
    b"lT",
    b"Gt",
    b"gT",
    b"Amp",
    b"aMp",
    b"Quot",
    b"APOS",
    b"Apos",
    b"tab",
    b"TAB",
    b"newline",
    b"NEWLINE",
    b"Newline",
    b"SOL",
    b"BSOL",
    b"PLUS",
    b"COLON",
    b"Colon",
    b"DOLLAR",
    b"LOWBAR",
    b"DASH",
    b"HYPHEN",
  ] {
    assert_eq!(decode_named_entity(wrong_case), None, "wrong case must return None for {:?}", core::str::from_utf8(wrong_case));
  }
  for unknown in [&b""[..], b"a", b"lx", b"gx", b"amx", b"tax", b"sox", b"quox", b"apox", b"bsox", b"dasx", b"colox", b"hyphex", b"dollax", b"lowbax", b"newlinx", b"unknown", b"newlines"] {
    assert_eq!(decode_named_entity(unknown), None, "expected None for {:?}", core::str::from_utf8(unknown));
  }

  // WHATWG HTML5 §13.2.5.80 Windows-1252 C1 remapping (all 32 code points 0x80..=0x9F + adjacent boundaries).
  const WIN1252_EXPECTED: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
  ];
  for (off, expected_ch) in WIN1252_EXPECTED.into_iter().enumerate() {
    let cp = 0x80u32 + off as u32;
    let dec = format!("&#{cp};");
    let hex_lo = format!("&#x{cp:x};");
    let hex_hi = format!("&#X{cp:X};");
    let want = expected_ch.to_string();
    assert_eq!(decode_entities(&dec).as_ref(), want, "dec {dec}");
    assert_eq!(decode_entities(&hex_lo).as_ref(), want, "hex {hex_lo}");
    assert_eq!(decode_entities(&hex_hi).as_ref(), want, "HEX {hex_hi}");
    assert_eq!(decode_entities_strict(&dec).as_deref(), Some(want.as_str()), "strict {dec}");
  }
  assert_eq!(decode_entities("&#127;&#160;").as_ref(), "\x7F\u{00A0}");

  assert_eq!(decode_entities_strict("plain").as_deref(), Some("plain"));
  assert_eq!(decode_entities_strict("a&amp;b&dash;c&#65;&#x42;").as_deref(), Some("a&b-cAB"));
  assert_eq!(decode_entities_strict("a&Tab;b&NewLine;c").as_deref(), Some("a\tb\nc"));
  assert_eq!(decode_entities_strict("a&tab;b"), None);
  assert_eq!(decode_entities_strict("a&COLON;b"), None);
  assert_eq!(decode_entities_strict("a&unknown;b"), None);
  assert_eq!(decode_entities_strict("a&notsemi"), Some(Cow::Owned("a&notsemi".into())));

  let doc_str = "<!doctype html><html><head><!--</head>--><script>'</head>'</script><template></head></template></head><body></body></html>";
  let pos = find_head_close(doc_str).expect("real </head>");
  assert_eq!(&doc_str[pos..pos + 7], "</head>");
  assert!(pos > doc_str.find("</template>").unwrap());
  assert_eq!(find_head_close("<div>no head</div>"), None);
}

#[test]
fn html5_consecutive_slash_self_closing_and_attr_whitespace_scan() {
  // WHATWG HTML5 13.2.5.40: any run of 1+ `/` outside an attribute value before `>` is self-closing.
  for (input, want_sc) in [("/>", true), ("//>", true), ("/// >", false), ("///>", true), ("svg//>", true), ("desc//>", true), ("div a=1//>", false), ("div a=1 //>", true), ("div a=\"x\"//>", true)] {
    let (_, _, sc) = scan_tag_open_with(input, None).expect("valid tag open");
    assert_eq!(sc, want_sc, "scan_tag_open_with({input:?}) self-closing mismatch");
  }

  // `<svg//>` is self-closing so `</head>` immediately after is in HTML namespace, not foreign SVG.
  let svg_sc = "<head><svg//></head>";
  assert_eq!(find_head_close(svg_sc), Some(svg_sc.find("</head>").unwrap()));
  // `<svg><desc//>` stays in foreign SVG (self-closing `<desc//>` does not enter HTML integration point).
  let desc_sc = "<head><svg><desc//></head></svg></head>";
  assert_eq!(find_head_close(desc_sc), Some(desc_sc.rfind("</head>").unwrap()));
  // Repeated whitespace before `=` preserves HTML integration-point detection on `<annotation-xml>`.
  let ann_ws = "<head><math><annotation-xml encoding  =\"text/html\"></head></annotation-xml></math></head>";
  assert_eq!(find_head_close(ann_ws), Some(ann_ws.find("</head>").unwrap()));
}

#[test]
fn escape_script_content_prevents_html5_comment_escaped_state_and_script_close_breakout() {
  // Clean inputs (including harmless `<`, `<!`, `<!-`, `</div`, `</scrip`, and UTF-8 after `<`) stay Cow::Borrowed.
  for clean in ["", "window.__BOOT__ = 1 < 2 && 3 > 1;", "const a = '<!'; const b = '<!-';", "const s = '</div></scrip><é';", "<"] {
    assert_borrowed_eq(escape_script_content(clean), clean, "escape_script_content clean");
    let mut buf = String::new();
    write_escaped_script_content(clean, &mut buf);
    assert_eq!(buf, clean);
  }

  // HTML5 script data escaped (`<!--`) and close-tag (`</script`, case-insensitive) breakout payloads.
  for (input, expected) in [
    ("</script>", r"<\/script>"),
    ("</SCRIPT></ScRiPt>", r"<\/SCRIPT><\/ScRiPt>"),
    ("<!--", r"<\!--"),
    ("<!---->", r"<\!---->"),
    (r#"const x = "<!--<script>";"#, r#"const x = "<\!--<script>";"#),
    (r#"const x = "<!--<script>alert(1)</script>";"#, r#"const x = "<\!--<script>alert(1)<\/script>";"#),
    (r#"const x = "<!--</SCRIPT><<!--<</script>";"#, r#"const x = "<\!--<\/SCRIPT><<\!--<<\/script>";"#),
  ] {
    let esc = escape_script_content(input);
    assert!(matches!(esc, Cow::Owned(_)), "expected owned allocation for {input:?}");
    assert_esc(escape_script_content, write_escaped_script_content, input, expected);
    assert!(!esc.contains("<!--"), "unescaped <!-- remained in {esc:?}");
    assert!(!esc.to_ascii_lowercase().contains("</script"), "unescaped </script remained in {esc:?}");
  }
}

#[test]
fn foreign_annotation_xml_entities_and_unquoted_lt_head_scan() {
  // `&plus;` named entity must decode to `+`.
  assert_eq!(decode_entities_strict("application&sol;xhtml&plus;xml").as_deref(), Some("application/xhtml+xml"));

  // Entity-encoded `encoding` attribute values on MathML `<annotation-xml>` must enter HTML integration point,
  // so `</head>` inside it closes `<head>` in HTML namespace.
  for enc in [
    "&#116;ext/html", "&#x74;ext/html", "&#X54;ext/html", "&#000000000000000000000000000116;ext/html", "text&sol;html", "application&sol;xhtml&plus;xml", "&#97;pplication&#47;xhtml&#43;xml",
    "&#116;ext&#47;html",
  ] {
    let doc = format!("<head><math><annotation-xml encoding=\"{enc}\"></head></annotation-xml></math></head>");
    assert_eq!(find_head_close(&doc), Some(doc.find("</head>").expect("inner </head>")), "entity-encoded annotation-xml encoding={enc:?} must enter HTML integration point");
  }

  // Unquoted `<` inside attribute value on `<annotation-xml>` or foreign `<font>` is part of the value,
  // not a tag boundary, and must still recognize foreign integration / breakout attributes.
  let unquoted_lt = "<head><math><annotation-xml encoding=<text/html></head></annotation-xml></math></head>";
  assert_eq!(find_head_close(unquoted_lt), Some(unquoted_lt.rfind("</head>").expect("outer </head>")), "unquoted `<text/html` is not `text/html` and must stay in foreign MathML");
  let unquoted_lt_prior = "<head><math><annotation-xml data-x=<y encoding=text/html></head></annotation-xml></math></head>";
  assert_eq!(
    find_head_close(unquoted_lt_prior),
    Some(unquoted_lt_prior.find("</head>").expect("inner </head>")),
    "unquoted `<` in preceding attribute must not prevent encoding=text/html from entering HTML integration point"
  );
  let foreign_font_lt = "<head><svg><font data-x=<y color=red></head></font></svg></head>";
  assert_eq!(find_head_close(foreign_font_lt), Some(foreign_font_lt.find("</head>").expect("inner </head>")), "unquoted `<` in preceding attribute on foreign <font> must not hide color=red breakout");
}

#[test]
fn css_sanitizer_blocks_images_level_4_external_fetch_functions() {
  for dangerous in [
    "background: src(\"https://evil.example/leak.png\")", "background: SRC( 'https://evil.example/leak.png' )", "background: \\73 rc(\"https://evil.example/leak.png\")",
    "background: s/**/rc(\"https://evil.example/leak.png\")", "background: image(\"https://evil.example/a.png\", red)", "background: IMAGE (\"https://evil.example/a.png\")",
    "background: im\\61 ge(\"https://evil.example/a.png\")", "background: im/**/age(\"https://evil.example/a.png\")", "background: cross-fade(url(a.png), red)",
    "background: cross-fade(\"https://evil.example/a.png\", red)", "background: CROSS-FADE (\"https://evil.example/a.png\", white)",
    "background: -webkit-cross-fade(\"https://evil.example/a.png\", white)", "background: cr\\6f ss-fade(\"https://evil.example/a.png\", white)",
    "background: cross-/**/fade(\"https://evil.example/a.png\", white)", "div { content: \"/*\"; background: src(\"https://evil.example/a.png\"); content: \"*/\"; }",
    "div { content: \"/*\"; background: image(\"https://evil.example/a.png\"); content: \"*/\"; }",
    "div { content: \"/*\"; background: cross-fade(\"https://evil.example/a.png\", red); content: \"*/\"; }",
  ] {
    assert!(!is_safe_css(dangerous), "is_safe_css must reject: {dangerous:?}");
    assert_eq!(sanitize_style_attr(dangerous), None, "sanitize_style_attr must reject: {dangerous:?}");
    assert!(!is_safe_head_element(&HeadElement::Style(dangerous.to_owned())), "HeadElement::Style must reject: {dangerous:?}");
  }

  // Benign CSS containing `image` or `src` identifiers without function call syntax must still be allowed.
  for benign in [
    "image-rendering: pixelated; background-image: none; color: red;", "background-image: linear-gradient(to right, #111, #333); width: calc(100% - 2px);",
    "img { image-orientation: from-image; object-fit: cover; }", "@font-face { font-family: 'Inter'; src: local('Inter'); }", "div { --my-image: none; --src-color: #fff; color: var(--src-color); }",
  ] {
    assert!(is_safe_css(benign), "is_safe_css must allow benign CSS: {benign:?}");
    assert_eq!(sanitize_style_attr(benign), Some(benign), "sanitize_style_attr must preserve benign CSS: {benign:?}");
    assert!(is_safe_head_element(&HeadElement::Style(benign.to_owned())), "HeadElement::Style must allow benign CSS: {benign:?}");
  }
}

#[test]
fn scan_clean_html_chunk_enforces_html5_tag_and_attr_state() {
  // Malformed end tags and unquoted quote bytes must be rejected so callers fall back to Html5Scanner.
  for bad in [r#"</div "></template>""#, r#"<div "></template>""#, r#"<div a=b"></template>""#, r#"<div =""#, r#"<div a<b="x">"#, r#"<div /="x">"#, r#"</div '>"#] {
    let mut st = CleanHtmlScanState::default();
    assert!(!scan_clean_html_chunk(bad, &mut st), "must reject malformed chunk: {bad:?}");
  }

  // Split end tag across chunks: valid whitespace before `>` succeeds; non-whitespace fails.
  let mut end_ok = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk("</div", &mut end_ok));
  assert!(end_ok.in_unquoted_tag());
  assert!(scan_clean_html_chunk(" >", &mut end_ok));
  assert!(end_ok.is_root_data());

  let mut end_bad = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk("</div", &mut end_bad));
  assert!(!scan_clean_html_chunk(r#" "></template>""#, &mut end_bad));

  let mut split_tmpl = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk("</tem", &mut split_tmpl));
  assert!(!scan_clean_html_chunk("plate>", &mut split_tmpl));

  // Split static chunks around `=` preserve BeforeAttrValue so a following quoted value succeeds.
  let mut split_eq = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk("<div a=", &mut split_eq));
  assert!(split_eq.in_unquoted_tag());
  assert!(scan_clean_html_chunk(r#""val">"#, &mut split_eq));
  assert!(split_eq.is_root_data());

  // Inside a quoted attribute value, in_unquoted_tag() is false.
  let mut in_quote = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk(r#"<div class=""#, &mut in_quote));
  assert!(!in_quote.in_unquoted_tag());
  assert!(!in_quote.is_root_data());
  assert!(scan_clean_html_chunk(r#"foo">ok</div>"#, &mut in_quote));
  assert!(in_quote.is_root_data());

  // Valid static HTML with quoted attributes, self-closing tags, and doctype remains clean.
  let mut ok = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk(r#"<!doctype html><div class="a" data-x='b'><img src="/x.png"/><span>hi</span></div>"#, &mut ok));
  assert!(ok.is_root_data());
}

#[test]
fn rfc8288_preconnect_and_dns_prefetch_origin_validation_and_wasm_boundary() {
  for (href, rel, co, expected) in [
    ("https://cdn.example.com", "preconnect", None, Some("<https://cdn.example.com>; rel=preconnect")),
    ("https://cdn.example.com:8443", "PRECONNECT", Some("anonymous"), Some("<https://cdn.example.com:8443>; rel=preconnect; crossorigin=anonymous")),
    ("https://cdn.example.com", "preconnect", Some(""), Some("<https://cdn.example.com>; rel=preconnect; crossorigin")),
    ("https://cdn.example.com", "preconnect", Some("USE-CREDENTIALS"), Some("<https://cdn.example.com>; rel=preconnect; crossorigin=use-credentials")),
    ("https://[::1]:8443", "preconnect", None, Some("<https://[::1]:8443>; rel=preconnect")),
    ("https://cdn.example.com", "dns-prefetch", None, Some("<https://cdn.example.com>; rel=dns-prefetch")),
    ("https://cdn.example.com", "DNS-PREFETCH", Some("anonymous"), Some("<https://cdn.example.com>; rel=dns-prefetch")),
    (" https://cdn.example.com ", "dns-prefetch", None, Some("<https://cdn.example.com>; rel=dns-prefetch")),
  ] {
    assert_eq!(format_link_header(href, rel, None, co).as_deref(), expected, "failed for ({href:?}, {rel:?}, {co:?})");
  }

  for bad_origin in [
    "http://cdn.example.com", "HTTPS://cdn.example.com", "//cdn.example.com", "/same-origin", "https://", "https://user@cdn.example.com", "https://user:pass@cdn.example.com",
    "https://cdn.example.com/", "https://cdn.example.com/path", "https://cdn.example.com?q=1", "https://cdn.example.com#frag", "https://cdn.example.com:0", "https://cdn.example.com:0443",
    "https://cdn.example.com:65536", "https://cdn.example.com:", "https://.example.com", "https://example.com.", "https://a..b.com", "https://-bad.example.com", "https://bad-.example.com",
    "https://[]", "https://[::1]extra", "https://cdn.example.com\r\nX-Injected: 1", "https://cdn.example.com>; rel=evil", "https://cdn.example.com, <https://evil.com>",
    "https://cdn.example.com; crossorigin=anonymous",
  ] {
    for rel in ["preconnect", "dns-prefetch"] {
      assert_eq!(format_link_header(bad_origin, rel, None, None), None, "{rel} must reject {bad_origin:?}");
    }
  }
  assert_eq!(format_link_header("https://cdn.example.com", "preconnect", None, Some("invalid")), None);

  // Untrusted WASM HeadElement fragments must keep blocking cross-origin preconnect & dns-prefetch URLs.
  for rel in ["preconnect", "dns-prefetch"] {
    let cross = HeadElement::Link { rel: rel.into(), href: "https://cdn.example.com".into() };
    assert_eq!(cross.to_link_header(), None, "WASM HeadElement::to_link_header must block cross-origin {rel}");
    assert!(!is_safe_head_element(&cross), "WASM is_safe_head_element must block cross-origin {rel}");
    assert_eq!(render_head_elements(&[cross]), "");
  }
}

#[test]
fn escape_script_json_swar_short_and_boundary_cases() {
  // Short clean strings (< 64 bytes) borrow without allocating, including non-LS/PS 0xE2 UTF-8 (em-dash, curly quotes).
  for clean in ["", "{}", r#"{"id":123,"ok":true}"#, "hello — “world”!", r#"{"user":{"id":12345,"name":"Alice — Smith","ok":true}}"#] {
    assert!(clean.len() < 64);
    assert!(matches!(escape_script_json(clean), Cow::Borrowed(s) if s == clean), "expected borrowed for {clean:?}");
  }
  // Short dirty strings (< 64 bytes) escape &, <, >, U+2028, U+2029 across 8-byte SWAR and tail boundaries.
  assert_eq!(escape_script_json("a<b"), r"a\u003cb");
  assert_eq!(escape_script_json("01234567>"), r"01234567\u003e");
  assert_eq!(escape_script_json("hello — \u{2028} end"), r"hello — \u2028 end");
  assert_eq!(escape_script_json("0123456\u{2029}"), r"0123456\u2029");
  assert_eq!(escape_script_json(r#"{"a":"x&y<z>w"}"#), r#"{"a":"x\u0026y\u003cz\u003ew"}"#);
}

#[test]
fn scan_clean_html_chunk_swar_boundaries_unquoted_attrs_and_template_close() {
  // Valid HTML with long tag names, closing-tag whitespace, quoted & unquoted attributes, and self-closing tags.
  let valid_samples = [
    r#"<custom-element-name class="alpha-beta-gamma" data-long-attribute-name=unquoted_value_1234567890/path?x=1 disabled></custom-element-name   	
 >"#,
    r#"<!doctype html><div data-a=1234567890123456 data-b="quoted" data-c='single' flag><span id=s0123456789>ok</span></div>"#,
    r#"<input type=text name=user_0123456789 value=https://example.com/a/b/c?d=1&e=2 />"#,
  ];
  for html in valid_samples {
    let mut whole = CleanHtmlScanState::default();
    assert!(scan_clean_html_chunk(html, &mut whole), "whole chunk must be clean: {html:?}");
    assert!(whole.is_root_data());

    // Verify chunk-boundary splits across offsets 0..=16 (and around tag/attr boundaries).
    for split in 0..=16.min(html.len()) {
      if !html.is_char_boundary(split) {
        continue;
      }
      let (left, right) = html.split_at(split);
      let mut st = CleanHtmlScanState::default();
      let ok_left = scan_clean_html_chunk(left, &mut st);
      // Splitting right after `<` or mid-tag-name is conservatively rejected by CleanHtmlScanState;
      // otherwise the two-chunk scan must stay clean and return to root data.
      if ok_left && !left.ends_with('<') && !left.ends_with("</") {
        let mid_tag = left.rfind('<').is_some_and(|lt| !left[lt..].contains(['>', ' ', '\t', '\n', '\r', '\x0C', '/']));
        if !mid_tag {
          assert!(scan_clean_html_chunk(right, &mut st), "split at {split} failed for {html:?}");
          assert!(st.is_root_data(), "split at {split} did not return to root data");
        }
      }
    }
  }

  // Closing-tag whitespace > 8 bytes (exercises SWAR all_ascii_ws) and split across chunks.
  let long_ws_close = "<div>ok</div            \t\r\n\x0C>";
  let mut st = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk(long_ws_close, &mut st) && st.is_root_data());
  let mut split_st = CleanHtmlScanState::default();
  assert!(scan_clean_html_chunk("<div>ok</div        ", &mut split_st));
  assert!(scan_clean_html_chunk("    \t\n>", &mut split_st) && split_st.is_root_data());

  // Malformed unquoted attributes, stray quotes, nested `<`, invalid closing whitespace, and </template>.
  for bad in [
    r#"<div data-val=abc"def>x</div>"#, r#"<div data-val=0123456789'bad>x</div>"#, r#"<div data-val=0123456789<bad>x</div>"#, r#"<div data-long-attr"name=1>x</div>"#,
    r#"<div data-long-attr'name=1>x</div>"#, r#"<div data-long-attr<name=1>x</div>"#, r#"<div>x</div            bad>"#, r#"<div>x</div            bad"#, r#"<div></template></div>"#,
    r#"<div></TeMpLaTe   ></div>"#, r#"<template><div>x</div></template>"#,
  ] {
    let mut st = CleanHtmlScanState::default();
    assert!(!scan_clean_html_chunk(bad, &mut st), "must reject malformed/special HTML: {bad:?}");
  }

  // Split </template> across chunks must still be rejected.
  let mut v = CleanHtmlValidator::default();
  v.feed_chunk("<div></temp");
  v.feed_chunk("late></div>");
  assert!(!v.is_clean());
}

#[test]
fn is_safe_css_swar_fast_path_comment_memchr_and_attack_vectors() {
  // Clean CSS exercising SWAR word boundaries, `/` division, safe `-` identifiers, and comments.
  for safe in [
    "", "color: #111;", "grid-column: 1 / 2; aspect-ratio: 16/9;", "foo-moz-binding: none; my-url(1); xdata: 1; xjavascript: 1;",
    "/* header comment with ** stars * and / slashes */ .card { color: #222; /* inline */ background: #fff; }", "/* ** */ .a { padding: 4px 8px; } /* end */",
    ".grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; }",
  ] {
    assert!(is_safe_css(safe), "expected safe CSS: {safe:?}");
  }

  // Offset sweep 0..=16 for blocked primitives on SWAR word boundaries.
  for pad_len in 0..=16 {
    let pad = " ".repeat(pad_len);
    for attack in [
      "url(https://evil.test/x)", "URL (https://evil.test/x)", "url\t\n\x0C(x)", "src(https://evil.test/x)", "image(a.png)", "image-set(a.png 1x)", "-webkit-image-set(a.png 1x)", "cross-fade(a, b)",
      "-webkit-cross-fade(a, b)", "expression(alert(1))", "data:text/html,1", "DATA :text/html,1", "javascript:alert(1)", "vbscript:msgbox(1)", "behavior:x", "@import 'x.css'", "@IMPORT",
      "@charset 'utf-8'", "-moz-binding: none", "-MOZ-BINDING", "color: red;\0", "/* \0 */", "/* a*\0*/", "/* unclosed", "/* unclosed *",
    ] {
      let css = format!("{pad}{attack}");
      assert!(!is_safe_css(&css), "must reject offset={pad_len} CSS: {css:?}");
    }
  }

  // Comment-split and backslash-escaped attacks must still fall back and be rejected.
  for bypass in [
    "background: u/**/rl(https://evil.test)", "background: url/**/(https://evil.test)", "background: url /**/ (https://evil.test)", "width: ex/**/pression(alert(1))", "@im/**/port 'x.css';",
    "@char/**/set 'utf-8';", "-moz-/**/binding: none;", "background: java/**/script:alert(1);", r"background: \75rl(https://evil.test)", r"background: u\72 l(https://evil.test)",
    r"background: \6a avascript:alert(1)", r"@\69mport 'x.css';", "content: \"unclosed", "content: \"multi\nline\"",
  ] {
    assert!(!is_safe_css(bypass), "must reject CSS bypass: {bypass:?}");
  }
}

#[test]
fn is_safe_css_swar_le_lane_offsets_and_first_mask_offset() {
  // Verify first_mask_offset maps little-endian byte lanes 0..8 strictly from lowest index.
  for lane in 0..8usize {
    let mut nul_buf = *b"aaaaaaaa";
    nul_buf[lane] = 0;
    assert_eq!(first_mask_offset(has_zero_byte(u64::from_le_bytes(nul_buf))), lane);

    let mut text_buf = *b"aaaaaaaa";
    text_buf[lane] = b'<';
    assert_eq!(first_mask_offset(swar_text_mask(u64::from_le_bytes(text_buf))), lane);

    let mut attr_buf = *b"aaaaaaaa";
    attr_buf[lane] = b'"';
    assert_eq!(first_mask_offset(swar_attr_mask(u64::from_le_bytes(attr_buf))), lane);

    // When multiple lanes are set, first_mask_offset must always return the lowest index.
    for hi in (lane + 1)..8 {
      let mut multi = *b"aaaaaaaa";
      multi[lane] = 0;
      multi[hi] = 0;
      let mut m = has_zero_byte(u64::from_le_bytes(multi));
      assert_eq!(first_mask_offset(m), lane);
      m &= !(0x80u64 << (lane * 8));
      assert_eq!(first_mask_offset(m), hi);
      m &= !(0x80u64 << (hi * 8));
      assert_eq!(m, 0);
    }
  }

  // Test dangerous CSS tokens at every byte offset 0..8 inside 8-byte SWAR chunks.
  for off in 0..8usize {
    let pad = " ".repeat(off);
    let tail = "        ";
    for attack in ["url(x)", "expression(1)", "@import 'a'", "\"unclosed", "'unclosed", "a\"b\nc\"", r"\75rl(x)", "/* unclosed", "u/**/rl(x)", "\0"] {
      let css = format!("{pad}{attack}{tail}");
      assert!(!is_safe_css(&css), "must reject offset={off} CSS: {css:?}");
    }

    // Multiple special bytes within one 8-byte chunk must be visited from lowest to highest lane:
    // benign `/` or `-` before a dangerous construct, and a skippable comment jump before a dangerous token.
    assert!(!is_safe_css(&format!("{pad}1/2;url(x){tail}")), "must reject / + url( at offset={off}");
    assert!(!is_safe_css(&format!("{pad}a-b;url(x){tail}")), "must reject - + url( at offset={off}");
    assert!(!is_safe_css(&format!("{pad}/*a*/url(x){tail}")), "must reject comment jump + url( at offset={off}");
    assert!(!is_safe_css(&format!("{pad}/*a*/\"bad{tail}")), "must reject comment jump + unclosed quote at offset={off}");
    assert!(is_safe_css(&format!("{pad}/*a*/color:red;{tail}")), "must allow comment jump + safe CSS at offset={off}");
  }

  // Scalar tail loop (< 8 bytes) continues to reject dangerous tokens and accept safe ones.
  for short_bad in ["url(x)", "@import", "\"a", "'a", "/*a", "a\0b", r"\75rl("] {
    assert!(short_bad.len() < 8);
    assert!(!is_safe_css(short_bad), "short tail must reject {short_bad:?}");
  }
  assert!(is_safe_css("a:1;"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn write_js_escaped_string_swar_simd_offsets_and_utf8_boundaries() {
  use cordis_ssr::{DeferredPayload, defer_payload};

  let extract_js_literal = |html: &str| -> String {
    let start = html.find("window.$cordisD(\"k\",").expect("deferred call") + "window.$cordisD(\"k\",".len();
    let end = html[start..].find(")</script>").expect("deferred end") + start;
    html[start..end].to_owned()
  };

  let render_deferred = |payload: String| async move {
    let page = body_doc([defer_payload("k", async move { DeferredPayload::Json(payload) })]);
    let chunks = collect_stream(page, Some(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled))).await;
    extract_js_literal(&chunks.concat())
  };

  // Exhaustive control bytes 0x00..=0x1F, quotes, backslash, HTML delimiters, single quote, and non-LS/PS 0xE2.
  let mut all = String::new();
  for b in 0u8..=0x1F {
    all.push(b as char);
  }
  all.push_str(r#"'"\<>&&—…€→"#);
  all.push('\u{2028}');
  all.push('\u{2029}');
  let lit = render_deferred(all.clone()).await;
  assert!(lit.starts_with('"') && lit.ends_with('"'));
  assert!(!lit.contains('<') && !lit.contains('>') && !lit.contains('&') && !lit.contains('\u{2028}') && !lit.contains('\u{2029}'));
  assert!(lit.contains(r"\n") && lit.contains(r"\r") && lit.contains(r"\t") && lit.contains(r"\u0000") && lit.contains(r"\u001f"));
  assert!(lit.contains(r"\u003c") && lit.contains(r"\u003e") && lit.contains(r"\u0026") && lit.contains(r"\u2028") && lit.contains(r"\u2029"));
  assert!(lit.contains("'") && lit.contains("—…€→"));
  let parsed: String = serde_json::from_str(&lit).expect("valid JSON string literal");
  assert_eq!(parsed, all);

  // Clean string with non-LS/PS 0xE2 and single quotes at offsets 0..=16 (exercises 16-byte SIMD + 8-byte SWAR + tail).
  for pad in 0..=16 {
    let clean_e2 = format!("{}'—…€→{}", "a".repeat(pad), "b".repeat(24));
    let got = render_deferred(clean_e2.clone()).await;
    assert_eq!(got, format!("\"{clean_e2}\""), "clean 0xE2 mismatch at offset {pad}");
  }

  // U+2028 / U+2029 and escapable ASCII straddling 8-byte and 16-byte boundaries (offsets 0..=17).
  for pos in 0..=17 {
    for (ch, esc) in [('\u{2028}', r"\u2028"), ('\u{2029}', r"\u2029"), ('<', r"\u003c"), ('&', r"\u0026"), ('"', r#"\""#), ('\\', r"\\"), ('\x07', r"\u0007")] {
      let input = format!("{}{ch}{}", "z".repeat(pos), "y".repeat(20));
      let got = render_deferred(input).await;
      assert_eq!(got, format!("\"{}{esc}{}\"", "z".repeat(pos), "y".repeat(20)), "boundary mismatch for {ch:?} at offset {pos}");
    }
  }
}

#[test]
fn html_escape_16_to_127_dirty_and_clean_all_lengths_and_positions() {
  for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 111, 112, 126, 127, 128, 129, 140] {
    let clean = "a".repeat(len);
    assert_eq!(find_text_escape(clean.as_bytes()), None, "clean text len={len}");
    assert_eq!(find_attr_escape(clean.as_bytes()), None, "clean attr len={len}");
    assert!(matches!(escape_text(&clean), Cow::Borrowed(s) if s == clean));
    assert!(matches!(escape_attr(&clean), Cow::Borrowed(s) if s == clean));
    if len == 0 {
      continue;
    }
    let mut positions = vec![0, len / 2, len - 1];
    for p in [7, 8, 15, 16, 31, 32, 63, 64, 111, 126] {
      if p < len {
        positions.push(p);
      }
    }
    positions.sort_unstable();
    positions.dedup();
    for pos in positions {
      for (ch, esc) in [('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;")] {
        let mut s = "x".repeat(len);
        s.replace_range(pos..=pos, &ch.to_string());
        assert_eq!(find_text_escape(s.as_bytes()), Some(pos), "text len={len} pos={pos} ch={ch}");
        assert_eq!(find_attr_escape(s.as_bytes()), Some(pos), "attr len={len} pos={pos} ch={ch}");
        let expected = format!("{}{esc}{}", "x".repeat(pos), "x".repeat(len - pos - 1));
        assert_eq!(escape_text(&s).as_ref(), expected);
        assert_eq!(escape_attr(&s).as_ref(), expected);
      }
      for (ch, esc) in [('"', "&quot;"), ('\'', "&#39;")] {
        let mut s = "x".repeat(len);
        s.replace_range(pos..=pos, &ch.to_string());
        assert_eq!(find_text_escape(s.as_bytes()), None, "quote must be clean in text len={len} pos={pos}");
        assert_eq!(find_attr_escape(s.as_bytes()), Some(pos), "quote must be dirty in attr len={len} pos={pos}");
        let expected = format!("{}{esc}{}", "x".repeat(pos), "x".repeat(len - pos - 1));
        assert_eq!(escape_attr(&s).as_ref(), expected);
      }
    }
    if len >= 20 {
      let multi = format!("{}<\"'&>{}", "a".repeat(len - 20), "b".repeat(15));
      let mut out = String::new();
      write_escaped_attr(&multi, &mut out);
      assert_eq!(out, format!("{}&lt;&quot;&#39;&amp;&gt;{}", "a".repeat(len - 20), "b".repeat(15)));
    }
  }
}

#[test]
fn css_sanitizer_swar_chunk_offsets_and_le_first_mask_offset() {
  // Verify first_mask_offset against u64::from_le_bytes across all 8 byte lanes.
  for off in 0..8usize {
    let mut bytes = *b"aaaaaaaa";
    bytes[off] = 0;
    let mask = has_zero_byte(u64::from_le_bytes(bytes));
    assert_ne!(mask, 0, "expected non-zero mask at lane {off}");
    assert_eq!(first_mask_offset(mask), off, "first_mask_offset mismatch for single lane {off}");

    let mut lt_word = *b"abcdefgh";
    lt_word[off] = b'<';
    assert_eq!(first_mask_offset(swar_text_mask(u64::from_le_bytes(lt_word))), off, "text lane={off}");

    let mut quote_word = *b"abcdefgh";
    quote_word[off] = b'"';
    assert_eq!(first_mask_offset(swar_attr_mask(u64::from_le_bytes(quote_word))), off, "attr lane={off}");
  }

  // Multiple matching lanes in one LE-loaded word must be visited strictly in ascending order 0..8.
  let multi_bytes = [0u8, b'a', 0, b'b', b'c', 0, b'd', 0];
  let mut m = has_zero_byte(u64::from_le_bytes(multi_bytes));
  let mut visited = Vec::new();
  while m != 0 {
    let off = first_mask_offset(m);
    visited.push(off);
    m &= !(0x80u64 << (off * 8));
  }
  assert_eq!(visited, vec![0, 2, 5, 7]);

  let mut attr_mask = swar_attr_mask(u64::from_le_bytes(*b"a<b\"c'd&"));
  let mut attr_visited = Vec::new();
  while attr_mask != 0 {
    let off = first_mask_offset(attr_mask);
    attr_visited.push(off);
    attr_mask &= !(0x80u64 << (off * 8));
  }
  assert_eq!(attr_visited, vec![1, 3, 5, 7]);

  // Test dangerous CSS tokens at every byte offset 0..8 inside both the first and second 8-byte SWAR chunks.
  let tokens =
    ["url(x)", "expression(1)", "@import 'a';", "content:\"unclosed", "content:'unclosed", "content:\"a\nb\"", "content:'a\nb'", r"\75rl(x)", "/* unclosed", "a/**/url(x)", "u/**/rl(x)", "a\0b"];
  for base in [0usize, 8] {
    for off in 0..8usize {
      let pad = " ".repeat(base + off);
      for tok in tokens {
        let css = format!("{pad}{tok};color:red;");
        assert!(css.len() >= 8, "test input must exercise 8-byte SWAR loop: {css:?}");
        assert!(!is_safe_css(&css), "is_safe_css must reject {tok:?} at offset {}", base + off);
      }
      // Safe CSS with quotes, comments, and separators at every alignment must still be accepted.
      let safe_quote = format!("{pad}content:\"ok\";color:red;");
      assert!(is_safe_css(&safe_quote), "is_safe_css must accept safe quoted CSS at offset {}", base + off);
      let safe_comment = format!("{pad}/* ok */color:red;");
      assert!(is_safe_css(&safe_comment), "is_safe_css must accept safe comment CSS at offset {}", base + off);
    }
  }

  // Multiple special bytes within a single 8-byte chunk: comment jump or fallback at an earlier lane
  // must be processed before later lanes in the same chunk.
  for off in 0..8usize {
    let pad = " ".repeat(off);
    // Safe comment containing `url(` inside it: comment jump at `/*` must skip past `url(`.
    assert!(is_safe_css(&format!("{pad}/*url(*/color:red;")), "comment jump failed at offset {off}");
    // Safe comment jump followed by a dangerous token after the comment must still be rejected.
    assert!(!is_safe_css(&format!("{pad}/*ok*/url(x)")), "post-comment url( at offset {off}");
    // Unclosed quote before safe comment in same chunk: fallback must catch the unclosed string.
    assert!(!is_safe_css(&format!("{pad}\"/*x*/color:red;")), "quote fallback missed at offset {off}");
    // Backslash escape before safe comment in same chunk: fallback must decode `\75rl(`.
    assert!(!is_safe_css(&format!(r"{pad}\75rl(x)/*ok*/")), "backslash fallback missed at offset {off}");
    // Special byte (`-`, `:`) before a dangerous token or fallback trigger in the same 8-byte chunk.
    assert!(!is_safe_css(&format!("{pad}a:b;\"bad")), "same-chunk quote fallback at offset {off}");
    assert!(!is_safe_css(&format!("{pad}a-b;url(x)")), "same-chunk dash then url( at offset {off}");
  }

  // Short inputs (< 8 bytes) handled by the scalar tail loop.
  for short_bad in ["url(a)", "@import", "a\0", "/*", "\"x", "'x", r"\0"] {
    assert!(short_bad.len() < 8);
    assert!(!is_safe_css(short_bad), "short tail must reject {short_bad:?}");
  }
  for short_ok in ["", "a:1;", "/*a*/", "a-b:1"] {
    assert!(short_ok.len() < 8);
    assert!(is_safe_css(short_ok), "short tail must allow {short_ok:?}");
  }
}
