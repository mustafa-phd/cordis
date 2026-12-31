use std::collections::HashMap;

use cordis_ssr::{NoncePolicy, RenderOptions, h, render_to_string as ssr_render_to_string};
use cordis_template::{RenderContext, TemplateValue, render_stream, render_to_string, render_to_string_async};
use futures_util::{FutureExt, StreamExt};

use super::{compile, props, render_empty, render_ok};

fn ssr_sync(node: cordis_ssr::Html) -> String {
  ssr_render_to_string(node).now_or_never().expect("sync ssr render")
}

fn ssr_attr_html(tag: &'static str, attr: &str, val: &str) -> String {
  ssr_sync(h(tag).attr(attr.to_owned(), val.to_owned()))
}

fn escape_static_attr_for_source(val: &str) -> String {
  let mut out = String::with_capacity(val.len());
  for ch in val.chars() {
    match ch {
      '&' => out.push_str("&amp;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&#39;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '{' => out.push_str("&#123;"),
      '}' => out.push_str("&#125;"),
      c => out.push(c),
    }
  }
  out
}

/// Preserves `&` so HTML character references reach the template compiler directly.
fn escape_static_entity_attr_for_source(val: &str) -> String {
  let mut out = String::with_capacity(val.len());
  for ch in val.chars() {
    match ch {
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&#39;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '{' => out.push_str("&#123;"),
      '}' => out.push_str("&#125;"),
      c => out.push(c),
    }
  }
  out
}

async fn render_all_modes(src: &str, p: &HashMap<String, TemplateValue>) -> (String, String, String) {
  let tpl = compile(src);
  let ctx = RenderContext::new();
  let sync = render_to_string(&tpl, p, &ctx).unwrap();
  let async_buf = render_to_string_async(&tpl, p, &ctx).await.unwrap();
  let mut stream = render_stream(&tpl, p, &ctx).unwrap();
  let mut streamed = String::new();
  while let Some(chunk) = stream.next().await {
    streamed.push_str(&chunk.unwrap());
  }
  (sync, async_buf, streamed)
}

#[tokio::test]
async fn static_and_dynamic_url_srcset_css_parity_against_cordis_ssr() {
  // 1. URL attributes across schemes, control chars, protocol-relative, and entities.
  let url_cases = [
    "https://example.com/path?a=1&b=2#frag", "http://localhost:8080/ok", "mailto:user@example.com", "/local/path?x=1", "#anchor", "javascript:alert(1)", "JaVaScRiPt:alert(1)",
    "  \t\n javascript:alert(1)", "java\tscript:alert(1)", "java\nscript:alert(1)", "vbscript:msgbox(1)", "data:text/html,<script>alert(1)</script>", "//evil.example/a.js", "/\\evil.example/a.js",
    "\\/evil.example/a.js", "",
  ];
  for attr in ["href", "src", "action", "formaction", "poster", "cite", "data"] {
    let tag = if attr == "src" || attr == "poster" { "video" } else { "a" };
    for val in url_cases {
      let expected = ssr_attr_html(tag, attr, val);
      let dyn_src = format!("<{tag} {attr}=\"{{v}}\"></{tag}>");
      let (sync, async_buf, streamed) = render_all_modes(&dyn_src, &props([("v", TemplateValue::String(val.into()))])).await;
      assert_eq!(sync, expected, "dynamic URL sync parity mismatch for <{tag} {attr}={val:?}>");
      assert_eq!(async_buf, expected, "dynamic URL async parity mismatch for <{tag} {attr}={val:?}>");
      assert_eq!(streamed, expected, "dynamic URL stream parity mismatch for <{tag} {attr}={val:?}>");

      let static_src = format!("<{tag} {attr}=\"{}\"></{tag}>", escape_static_attr_for_source(val));
      let static_out = render_empty(&static_src);
      assert_eq!(static_out, expected, "static URL parity mismatch for <{tag} {attr}={val:?}>");
    }
  }

  // 1b. Entity-obfuscated static URL attributes reaching the template compiler directly (unescaped `&`).
  let entity_url_cases: &[(&str, &str)] = &[
    ("&#106;avascript:alert(1)", "javascript:alert(1)"),
    ("&#x6A;avascript&colon;alert(1)", "javascript:alert(1)"),
    ("&#0000106;avascript&#58;alert(1)", "javascript:alert(1)"),
    ("java&#x09;script:alert(1)", "java\tscript:alert(1)"),
    ("&#x2f;&#x2f;evil.example/x.js", "//evil.example/x.js"),
    ("&#x64;ata:text/html,<script>alert(1)</script>", "data:text/html,<script>alert(1)</script>"),
    ("https://example.com/a?x=1&amp;y=2", "https://example.com/a?x=1&y=2"),
  ];
  for attr in ["href", "src", "action", "formaction"] {
    let tag = if attr == "src" { "video" } else { "a" };
    for &(raw_entity_val, decoded_val) in entity_url_cases {
      let expected = ssr_attr_html(tag, attr, decoded_val);
      let static_src = format!("<{tag} {attr}=\"{}\"></{tag}>", escape_static_entity_attr_for_source(raw_entity_val));
      let (sync, async_buf, streamed) = render_all_modes(&static_src, &HashMap::new()).await;
      assert_eq!(sync, expected, "entity-obfuscated static URL sync mismatch for <{tag} {attr}={raw_entity_val:?}>");
      assert_eq!(async_buf, expected, "entity-obfuscated static URL async mismatch for <{tag} {attr}={raw_entity_val:?}>");
      assert_eq!(streamed, expected, "entity-obfuscated static URL stream mismatch for <{tag} {attr}={raw_entity_val:?}>");
    }
  }

  // 2. srcset & imagesrcset attributes.
  let srcset_cases = [
    "https://cdn.example/a.png 1x, https://cdn.example/b.png 2x", "javascript:alert(1) 1x, /safe.png 2x", "//evil.example/x.png 480w, /ok.png 960w",
    "data:image/svg+xml,<svg/> 1x, https://cdn.example/ok.webp 2x", "  /a.png 1x ,  vbscript:foo 2x  ", "",
  ];
  for attr in ["srcset", "imagesrcset"] {
    for val in srcset_cases {
      let expected = ssr_attr_html("div", attr, val);
      let dyn_src = format!("<div {attr}=\"{{v}}\"></div>");
      let (sync, async_buf, streamed) = render_all_modes(&dyn_src, &props([("v", TemplateValue::String(val.into()))])).await;
      assert_eq!(sync, expected, "dynamic {attr} sync parity mismatch for {val:?}");
      assert_eq!(async_buf, expected, "dynamic {attr} async parity mismatch for {val:?}");
      assert_eq!(streamed, expected, "dynamic {attr} stream parity mismatch for {val:?}");

      let static_src = format!("<div {attr}=\"{}\"></div>", escape_static_attr_for_source(val));
      assert_eq!(render_empty(&static_src), expected, "static {attr} parity mismatch for {val:?}");
    }
  }

  // 3. CSS style attributes (safe, escaped, expression, url(), @import, </style>).
  let style_cases = [
    "color: red; font-size: 14px", "margin: 0 auto; display: flex", "background: url(javascript:alert(1))", "background: url(https://evil.example/t.png)", "width: expression(alert(1))",
    "behavior: url(xss.htc)", "-moz-binding: url(xss.xml#x)", "@import 'https://evil.example/x.css'", "background: \\75\\72\\6c(https://evil.example/x.png)",
    "color: red; </style><script>alert(1)</script>", "content: \"a < b & c\"", "",
  ];
  for val in style_cases {
    let ssr_out = ssr_attr_html("div", "style", val);
    // cordis-ssr omits rejected/empty `style` attributes; cordis-template emits `style=""` for rejected/empty values and matches cordis-ssr byte-for-byte for safe values.
    let expected = if ssr_out == "<div></div>" { "<div style=\"\"></div>".to_owned() } else { ssr_out };
    let (sync, async_buf, streamed) = render_all_modes(r#"<div style="{v}"></div>"#, &props([("v", TemplateValue::String(val.into()))])).await;
    assert_eq!(sync, expected, "dynamic style sync parity mismatch for {val:?}");
    assert_eq!(async_buf, expected, "dynamic style async parity mismatch for {val:?}");
    assert_eq!(streamed, expected, "dynamic style stream parity mismatch for {val:?}");

    let static_src = format!("<div style=\"{}\"></div>", escape_static_attr_for_source(val));
    assert_eq!(render_empty(&static_src), expected, "static style parity mismatch for {val:?}");
  }
}

#[tokio::test]
async fn static_and_dynamic_blocked_invalid_and_dom_clobbering_attr_parity() {
  // Blocked attributes (event handlers, srcdoc, data-cordis-*) must be stripped identically to cordis-ssr.
  let blocked_attrs = ["onclick", "ONERROR", "onmouseover", "srcdoc", "SRCDOC", "data-cordis-slot", "data-cordis-s", "DATA-CORDIS-X"];
  for attr in blocked_attrs {
    let expected = ssr_attr_html("div", attr, "alert(1)");
    assert_eq!(expected, "<div></div>", "expected cordis-ssr to strip `{attr}`");
    let dyn_src = format!("<div {attr}=\"{{v}}\"></div>");
    let (sync, async_buf, streamed) = render_all_modes(&dyn_src, &props([("v", TemplateValue::String("alert(1)".into()))])).await;
    assert_eq!(sync, expected, "dynamic blocked attr `{attr}` sync mismatch");
    assert_eq!(async_buf, expected, "dynamic blocked attr `{attr}` async mismatch");
    assert_eq!(streamed, expected, "dynamic blocked attr `{attr}` stream mismatch");

    let static_src = format!("<div {attr}=\"alert(1)\"></div>");
    assert_eq!(render_empty(&static_src), expected, "static blocked attr `{attr}` mismatch");
  }

  // DOM-clobbering id / name values (static, dynamic, and entity-obfuscated static).
  let id_cases = ["constructor", "__proto__", "location", "document", "window", "cordis", "cordis-hook", "$cordis", "  constructor  ", "safe-id-1", "hero_banner"];
  for attr in ["id", "name"] {
    for val in id_cases {
      let expected = ssr_attr_html("div", attr, val);
      let dyn_src = format!("<div {attr}=\"{{v}}\"></div>");
      let (sync, async_buf, streamed) = render_all_modes(&dyn_src, &props([("v", TemplateValue::String(val.into()))])).await;
      assert_eq!(sync, expected, "dynamic {attr}={val:?} sync parity mismatch");
      assert_eq!(async_buf, expected, "dynamic {attr}={val:?} async parity mismatch");
      assert_eq!(streamed, expected, "dynamic {attr}={val:?} stream parity mismatch");

      let static_src = format!("<div {attr}=\"{}\"></div>", escape_static_attr_for_source(val));
      assert_eq!(render_empty(&static_src), expected, "static {attr}={val:?} parity mismatch");
    }
  }

  // Entity-obfuscated static DOM-clobbering id / name values reaching the template compiler directly.
  let entity_id_cases: &[(&str, &str)] = &[
    ("&#x63;onstructor", "constructor"),
    ("&#99;onstructor", "constructor"),
    ("&#x5f;&#x5f;proto&#x5f;&#x5f;", "__proto__"),
    ("&#x6c;ocation", "location"),
    ("&#x63;ordis-slot", "cordis-slot"),
    ("safe&#45;id&#95;1", "safe-id_1"),
  ];
  for attr in ["id", "name"] {
    for &(raw_entity_val, decoded_val) in entity_id_cases {
      let expected = ssr_attr_html("div", attr, decoded_val);
      let static_src = format!("<div {attr}=\"{}\"></div>", escape_static_entity_attr_for_source(raw_entity_val));
      let (sync, async_buf, streamed) = render_all_modes(&static_src, &HashMap::new()).await;
      assert_eq!(sync, expected, "entity-obfuscated static {attr}={raw_entity_val:?} sync mismatch");
      assert_eq!(async_buf, expected, "entity-obfuscated static {attr}={raw_entity_val:?} async mismatch");
      assert_eq!(streamed, expected, "entity-obfuscated static {attr}={raw_entity_val:?} stream mismatch");
    }
  }
}

#[test]
fn foreign_ns_comments_cdata_rcdata_parity_against_cordis_ssr() {
  // Foreign namespaces (SVG/MathML), integration points, comments, CDATA, and RCDATA with CSP nonce parity.
  let nonce = "parityNonce123456";
  let opts = RenderOptions::default().with_nonce(nonce).with_nonce_policy(NoncePolicy::PerRequest);
  let ctx = RenderContext::new().with_options(opts.clone());

  // Inert contexts (comments, CDATA, RCDATA) must NOT receive a nonce in either crate.
  let inert_nonce_cases = [
    "<!-- <script>alert(1)</script> --><p>ok</p>", "<!--><p>ok</p>", "<!---><p>ok</p>", "<!-- comment --!><p>ok</p>", "<title><script>alert(1)</script></title>",
    "<textarea><script>alert(1)</script></textarea>", "<svg><![CDATA[<script>alert(1)</script>]]></svg>",
  ];
  for snippet in inert_nonce_cases {
    let tpl_out = render_ok(snippet, &HashMap::new(), &ctx);
    let ssr_out = cordis_ssr::render_to_string_with_options(cordis_ssr::raw(snippet), &opts).now_or_never().expect("sync ssr").unwrap();
    assert_eq!(tpl_out, ssr_out, "inert nonce/foreign-ns parity mismatch for `{snippet}`");
    assert!(!tpl_out.contains("nonce="), "unexpected nonce injection in inert context `{snippet}` -> `{tpl_out}`");
  }

  // HTML integration points, foreign breakouts, and foreign <style> elements MUST inject the CSP nonce identically across cordis-template and cordis-ssr.
  let active_nonce_cases: Vec<(&str, cordis_ssr::Html)> = vec![
    ("<svg><foreignObject><script>console.log(1)</script></foreignObject></svg>", h("svg").child(h("foreignObject").child(h("script").child(cordis_ssr::raw("console.log(1)"))))),
    ("<math><mtext><script>console.log(1)</script></mtext></math>", h("math").child(h("mtext").child(h("script").child(cordis_ssr::raw("console.log(1)"))))),
    (
      "<math><annotation-xml encoding=\"text/html\"><script>console.log(1)</script></annotation-xml></math>",
      h("math").child(h("annotation-xml").attr("encoding", "text/html").child(h("script").child(cordis_ssr::raw("console.log(1)")))),
    ),
    ("<svg><font color=\"red\"><script>console.log(1)</script></font></svg>", h("svg").child(h("font").attr("color", "red").child(h("script").child(cordis_ssr::raw("console.log(1)"))))),
    ("<svg><p><script>console.log(1)</script></p></svg>", h("svg").child(h("p").child(h("script").child(cordis_ssr::raw("console.log(1)"))))),
    ("<svg><style>circle{fill:red}</style></svg>", h("svg").child(h("style").child(cordis_ssr::raw("circle{fill:red}")))),
    ("<math><style>mi{color:blue}</style></math>", h("math").child(h("style").child(cordis_ssr::raw("mi{color:blue}")))),
  ];
  for (snippet, ssr_node) in active_nonce_cases {
    let tpl_out = render_ok(snippet, &HashMap::new(), &ctx);
    let ssr_out = cordis_ssr::render_to_string_with_options(ssr_node, &opts).now_or_never().expect("sync ssr").unwrap();
    assert_eq!(tpl_out, ssr_out, "integration-point/breakout nonce parity mismatch for `{snippet}`");
    assert!(tpl_out.contains(&format!("nonce=\"{nonce}\"")), "expected nonce injection for `{snippet}` -> `{tpl_out}`");
  }

  // Dynamic interpolation inside HTML integration points must escape identically to cordis-ssr,
  // while RCDATA (<title>, <textarea>) treats braces as literal text.
  let payload = "<img src=x onerror=alert(1)>&\"'";
  let p = props([("v", TemplateValue::String(payload.into()))]);
  assert_eq!(render_ok("<svg><foreignObject><p>{v}</p></foreignObject></svg>", &p, &RenderContext::new()), ssr_sync(h("svg").child(h("foreignObject").child(h("p").text(payload)))));
  assert_eq!(render_ok("<math><mtext><span>{v}</span></mtext></math>", &p, &RenderContext::new()), ssr_sync(h("math").child(h("mtext").child(h("span").text(payload)))));
  assert_eq!(render_ok("<title>{v}</title>", &p, &RenderContext::new()), ssr_sync(h("title").text("{v}")));
  assert_eq!(render_ok("<textarea>{v}</textarea>", &p, &RenderContext::new()), ssr_sync(h("textarea").text("{v}")));
}

#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
  fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
    &slice[(self.next_u64() as usize) % slice.len()]
  }
}

#[tokio::test]
async fn seeded_splitmix64_cross_crate_sanitization_parity() {
  const SEED: u64 = 0x5EED_C0DE_2026_55A1;
  const CASES: usize = 512;

  let mut rng = SplitMix64(SEED);
  let tags = ["div", "svg", "math", "script", "style"];
  let attrs = ["href", "src", "action", "srcset", "imagesrcset", "style", "id", "name", "class", "title", "data-info", "aria-label", "onclick", "srcdoc", "data-cordis-x"];
  let prefixes = ["", " ", "\t", "\n", "https://example.com/", "http://a.test/", "javascript:", "JaVa\tScRiPt:", "vbscript:", "data:text/html,", "//evil.example/", "/\\", "/safe/", "#"];
  let middles = [
    "ok", "alert(1)", "a&b<c>d\"e'f", "color:red;font-weight:700", "background:url(https://evil.example/x)", "width:expression(1)", "\\75\\72\\6c(x)", "constructor", "__proto__", "location",
    "cordis-1", "hero-1", "</style><script>", "a.png 1x, javascript:x 2x", "https://cdn.test/a.png 1x, //evil.test/b.png 2x",
  ];
  let suffixes = ["", " ", " 2x", "; color: blue", "?q=1&k=2", "#top", "\r\n"];

  for idx in 0..CASES {
    let tag = *rng.pick(&tags);
    let attr = *rng.pick(&attrs);
    let mut val = String::new();
    val.push_str(rng.pick(&prefixes));
    val.push_str(rng.pick(&middles));
    val.push_str(rng.pick(&suffixes));
    // Occasionally test empty or pure-middle values for exact DOM-clobbering & CSS matches.
    if idx % 7 == 0 {
      val = (*rng.pick(&middles)).to_owned();
    } else if idx % 19 == 0 {
      val.clear();
    }

    let ssr_out = ssr_attr_html(tag, attr, &val);
    let empty_tag = format!("<{tag}></{tag}>");
    let expected = if attr == "style" && ssr_out == empty_tag { format!("<{tag} style=\"\"></{tag}>") } else { ssr_out };

    let dyn_src = format!("<{tag} {attr}=\"{{v}}\"></{tag}>");
    let (dyn_sync, dyn_async, dyn_stream) = render_all_modes(&dyn_src, &props([("v", TemplateValue::String(val.clone()))])).await;
    assert_eq!(dyn_sync, expected, "SplitMix64 dynamic sync parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={dyn_sync:?} vs ssr={expected:?}");
    assert_eq!(dyn_async, expected, "SplitMix64 dynamic async parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={dyn_async:?} vs ssr={expected:?}");
    assert_eq!(dyn_stream, expected, "SplitMix64 dynamic stream parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={dyn_stream:?} vs ssr={expected:?}");

    let static_src = format!("<{tag} {attr}=\"{}\"></{tag}>", escape_static_attr_for_source(&val));
    let (static_sync, static_async, static_stream) = render_all_modes(&static_src, &HashMap::new()).await;
    assert_eq!(static_sync, expected, "SplitMix64 static sync parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={static_sync:?} vs ssr={expected:?}");
    assert_eq!(
      static_async, expected,
      "SplitMix64 static async parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={static_async:?} vs ssr={expected:?}"
    );
    assert_eq!(
      static_stream, expected,
      "SplitMix64 static stream parity mismatch (seed=0x{SEED:016x}, index={idx}, tag={tag}, attr={attr:?}, val={val:?}): template={static_stream:?} vs ssr={expected:?}"
    );
  }
}
