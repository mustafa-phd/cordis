#![forbid(unsafe_code)]

use cordis_ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, is_html_limited_bot};

#[cfg(feature = "runtime")]
mod escape_and_sanitize;
#[cfg(feature = "runtime")]
mod html5_mxss_corpus;
#[cfg(feature = "runtime")]
mod render_and_streaming;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod render_equivalence;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod server_actions;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod server_islands;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod suspense_list;

#[cfg(feature = "runtime")]
use {
  cordis_ssr::{Html, document, h, render_to_string},
  futures_util::FutureExt,
  std::borrow::Cow,
};

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use {
  cordis_ssr::{ErrorMode, HtmlStream, NoncePolicy, RenderOptions, SsrError, StreamingMode, fragment, into_box_byte_stream, raw, render_stream, render_stream_with_options, suspense},
  futures_util::StreamExt,
  std::future::Future,
  std::sync::{Arc, Mutex},
  std::task::{Poll, Waker},
  std::time::Duration,
};

pub(crate) fn he_meta(name: &str, content: &str) -> HeadElement {
  HeadElement::Meta { name: name.into(), content: content.into() }
}

pub(crate) fn he_prop(property: &str, content: &str) -> HeadElement {
  HeadElement::PropertyMeta { property: property.into(), content: content.into() }
}

pub(crate) fn he_link(rel: &str, href: &str) -> HeadElement {
  HeadElement::Link { rel: rel.into(), href: href.into() }
}

pub(crate) fn he_charset(charset: &str) -> HeadElement {
  HeadElement::Charset(charset.into())
}

pub(crate) fn he_http_equiv(http_equiv: &str, content: &str) -> HeadElement {
  HeadElement::HttpEquiv { http_equiv: http_equiv.into(), content: content.into() }
}

pub(crate) fn he_preload(href: &str, as_type: &str, crossorigin: Option<&str>) -> HeadElement {
  HeadElement::Preload { href: href.into(), as_type: as_type.into(), crossorigin: crossorigin.map(Into::into) }
}

pub(crate) fn he_style(css: &str) -> HeadElement {
  HeadElement::Style(css.into())
}

#[cfg(feature = "runtime")]
pub(crate) fn expected_style_key(css: &str) -> String {
  cordis_integrity::blake3_hash(css.as_bytes()).to_hex()[..24].to_owned()
}

#[test]
fn nostd_data_types_byte_len_iterative_drop_and_postcard_round_trip() {
  for (el, expected) in [
    (he_meta("description", "hello"), 16),
    (he_link("canonical", "/docs"), 14),
    (he_style("body{color:red}"), 15),
    (he_prop("og:title", "Cordis"), 14),
    (he_charset("utf-8"), 5),
    (he_http_equiv("content-language", "en"), 18),
    (he_preload("/a.woff2", "font", None), 12),
    (he_preload("/a.woff2", "font", Some("anonymous")), 21),
    (HeadElement::StyleBlock { css: "body{margin:0}".into(), precedence: Some("base".into()), key: Some("k1".into()) }, 20),
    (HeadElement::Stylesheet { href: "/app.css".into(), precedence: Some("components".into()) }, 18),
  ] {
    assert_eq!(el.byte_len(), expected);
  }

  let mut deep = HtmlNode::from("leaf");
  for _ in 0..20_000 {
    deep = HtmlNode::element("div").attr("class", "n").child(deep);
  }
  drop(deep);

  let req = FragmentRequest { slot_id: 7, plugin: "docs".into(), fragment: "nav".into(), path: "/guide".into(), props: vec![1, 2, 3] };
  let req_bytes = postcard::to_allocvec(&req).expect("encode FragmentRequest");
  assert_eq!(postcard::from_bytes::<FragmentRequest>(&req_bytes).expect("decode FragmentRequest"), req);

  let res = FragmentResponse { slot_id: 7, head: vec![he_meta("description", "Guide")], body: FragmentBody::Nodes(vec![HtmlNode::element("p").child(String::from("hi"))]) };
  let res_bytes = postcard::to_allocvec(&res).expect("encode FragmentResponse");
  assert_eq!(postcard::from_bytes::<FragmentResponse>(&res_bytes).expect("decode FragmentResponse"), res);

  // Zero-regex crawler/bot UA classifier works in #![no_std] mode too
  for bot in [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "Twitterbot/1.0",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", "LinkedInBot/1.0 (compatible; Mozilla/5.0; Jakarta Commons-HttpClient/3.1 +http://www.linkedin.com)",
    "WhatsApp/2.23.20.0", "TelegramBot (like TwitterBot)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    "DuckDuckBot/1.0; (+http://duckduckgo.com/duckduckbot.html)", "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
  ] {
    assert!(is_html_limited_bot(bot), "expected bot UA: {bot}");
  }
  for browser in [
    "", "bot", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
  ] {
    assert!(!is_html_limited_bot(browser), "unexpected bot match for browser UA: {browser}");
  }
}

#[test]
fn is_html_limited_bot_matches_all_signatures_case_insensitively_and_rejects_non_bots() {
  const ALL_BOTS: &[&str] = &[
    "applebot", "adsbot-google", "adidxbot", "amazonbot", "anthropic-ai", "bingbot", "bingpreview", "baiduspider", "bytespider", "bitlybot", "bitrix link preview", "claudebot", "chatgpt-user",
    "chrome-lighthouse", "discordbot", "duckduckbot", "embedly", "exabot", "facebookexternalhit", "facebookcatalog", "facebot", "flipboard", "googlebot", "google-inspectiontool", "googleother",
    "googleweblight", "gptbot", "ia_archiver", "linkedinbot", "mediapartners-google", "meta-externalagent", "msnbot", "nuzzel", "oai-searchbot", "outbrain", "perplexitybot", "petalbot", "pinterest",
    "quora link preview", "qwantify", "redditbot", "rogerbot", "slackbot", "skypeuripreview", "slurp", "sogou", "seznambot", "showyoubot", "storebot-google", "twitterbot", "telegrambot", "tumblr",
    "vkshare", "whatsapp", "w3c_validator", "xing-contenttabreceiver", "yandex", "yeti",
  ];
  for &sig in ALL_BOTS {
    let upper = sig.to_ascii_uppercase();
    let mixed: String = sig.bytes().enumerate().map(|(i, b)| if i % 2 == 0 { b.to_ascii_uppercase() } else { b } as char).collect();
    for variant in [sig.to_owned(), upper, mixed.clone(), format!("Mozilla/5.0 (compatible; {mixed}/1.0)"), format!("prefix-{sig}"), format!("{sig}-suffix")] {
      assert!(is_html_limited_bot(&variant), "expected bot match for {sig:?} via {variant:?}");
    }
    let truncated = &sig[..sig.len() - 1];
    assert!(!is_html_limited_bot(truncated), "truncated signature must not match: {truncated:?}");
  }
  for non_bot in [
    "", "a", "ab", "abc", "yet", "googl", "facebook", "chrome-lighthous", "w\x13c_validator", "Safari/605.1.15", "AppleWebKit/537.36", "Chrome/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "curl/8.7.1", "PostmanRuntime/7.42.0",
    "python-requests/2.32.3",
  ] {
    assert!(!is_html_limited_bot(non_bot), "unexpected bot match for non-bot UA: {non_bot:?}");
  }
}

#[test]
fn http_validators_json_depth_and_template_value_bounds() {
  use std::collections::BTreeMap;

  use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue, is_valid_http_field_value, is_valid_http_token};

  assert_eq!(DEFAULT_MAX_JSON_DEPTH, 128);

  // Exhaustive ASCII 0x00..=0x7F byte boundary sweep + multi-byte/UTF-8 RFC 9110 checks
  assert!(!is_valid_http_token(""));
  assert!(is_valid_http_field_value(""));
  for b in 0u8..=0x7F {
    let ch = [b];
    let s = std::str::from_utf8(&ch).expect("valid ASCII");
    let exp_tok = b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
    assert_eq!(is_valid_http_token(s), exp_tok, "token 0x{b:02X}");
    let exp_fld = b == b'\t' || (0x20..=0x7E).contains(&b);
    assert_eq!(is_valid_http_field_value(s), exp_fld, "field 0x{b:02X}");
    assert_eq!(is_valid_http_field_value(&format!("a{s}b")), exp_fld, "embedded field 0x{b:02X}");
  }
  for ok in ["content-type", "X-Custom_1", "!#$%&'*+-.^_`|~09azAZ"] {
    assert!(is_valid_http_token(ok), "valid token: {ok:?}");
  }
  for bad in [" ", "a b", "a\tb", "a\r\nb", "a\0b", "a\x7Fb", "a:b", "a/b", "a(b)", "a;b", "a=b", "a\"b", "a\\b", "é", "x-héader", "\u{0080}", "x-🚀"] {
    assert!(!is_valid_http_token(bad), "invalid token: {bad:?}");
  }
  for ok in ["text/html; charset=utf-8", "a b", "a\tb", "\u{0080}", "\u{00A0}", "café", "日本語", "🚀"] {
    assert!(is_valid_http_field_value(ok), "valid field: {ok:?}");
  }
  for bad in ["a\0b", "a\x08b", "a\nb", "a\rb", "a\r\nX-Injected: 1", "a\x1Fb", "a\x7Fb"] {
    assert!(!is_valid_http_field_value(bad), "invalid field: {bad:?}");
  }

  // TemplateValue postcard round-trip, truthiness, type_name, Display, and bounded decode rejections
  let val = TemplateValue::from(BTreeMap::from([
    ("null".into(), TemplateValue::Null),
    ("flag".into(), TemplateValue::from(true)),
    ("false".into(), TemplateValue::from(false)),
    ("count".into(), TemplateValue::from(42i32)),
    ("min".into(), TemplateValue::from(i64::MIN)),
    ("max".into(), TemplateValue::from(i64::MAX)),
    ("ratio".into(), TemplateValue::from(-12.5f64)),
    ("empty_str".into(), TemplateValue::String(String::new())),
    ("utf8".into(), TemplateValue::from("café 🚀")),
    ("items".into(), TemplateValue::from(vec![TemplateValue::from("a"), TemplateValue::from(1i64)])),
  ]));

  let encoded = val.to_postcard().expect("encode TemplateValue");
  assert_eq!(TemplateValue::from_postcard(&encoded).expect("decode TemplateValue"), val);
  let mut with_trailing = encoded.clone();
  with_trailing.push(0x00);
  let oversized = vec![0u8; cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES + 1];
  for bad_bytes in [&[][..], &encoded[..1], &encoded[..encoded.len() - 1], &[0xFF, 0xFF, 0xFF]] {
    assert!(matches!(TemplateValue::from_postcard(bad_bytes), Err(cordis_integrity::codec::PostcardDecodeError::Postcard(_))));
  }
  assert!(matches!(TemplateValue::from_postcard(&with_trailing), Err(cordis_integrity::codec::PostcardDecodeError::TrailingBytes { count: 1 })));
  assert!(matches!(TemplateValue::from_postcard(&oversized), Err(cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. })));

  for (v, truthy, tname) in [
    (TemplateValue::Null, false, "null"),
    (TemplateValue::Bool(false), false, "bool"),
    (TemplateValue::Bool(true), true, "bool"),
    (TemplateValue::Int(0), false, "int"),
    (TemplateValue::Int(-1), true, "int"),
    (TemplateValue::Float(0.0), false, "float"),
    (TemplateValue::Float(f64::NAN), false, "float"),
    (TemplateValue::Float(0.5), true, "float"),
    (TemplateValue::String(String::new()), false, "string"),
    (TemplateValue::from("x"), true, "string"),
    (TemplateValue::List(Vec::new()), false, "list"),
    (TemplateValue::Map(BTreeMap::new()), false, "map"),
  ] {
    assert_eq!(v.is_truthy(), truthy);
    assert_eq!(v.type_name(), tname);
  }
  assert_eq!(val.type_name(), "map");
  assert_eq!((format!("{}", TemplateValue::Null), format!("{}", TemplateValue::Bool(true)), format!("{}", TemplateValue::Int(7))), (String::new(), "true".into(), "7".into()));

  // alloc_weight_capped: exact weights, limit boundaries, and early cutoff
  for (v, expected) in [
    (TemplateValue::Null, 1),
    (TemplateValue::Bool(true), 1),
    (TemplateValue::Int(42), 1),
    (TemplateValue::Float(1.5), 1),
    (TemplateValue::String(String::new()), 1),
    (TemplateValue::from("abcde"), 5),
    (TemplateValue::List(Vec::new()), 1),
    (TemplateValue::Map(BTreeMap::new()), 1),
  ] {
    assert_eq!(v.alloc_weight_capped(10), expected);
  }
  let sample_list = TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::from("hi"), TemplateValue::String(String::new())]);
  assert!(sample_list.alloc_weight_capped(5) == 5 && sample_list.alloc_weight_capped(4) > 4 && sample_list.alloc_weight_capped(3) > 3);
  let sample_map = TemplateValue::Map(BTreeMap::from([("k".into(), TemplateValue::Int(1)), (String::new(), TemplateValue::from("abc"))]));
  assert!(sample_map.alloc_weight_capped(7) == 7 && sample_map.alloc_weight_capped(6) > 6 && sample_map.alloc_weight_capped(4) > 4);
  for wide in [
    TemplateValue::List((0..2_000).map(TemplateValue::Int).collect()),
    TemplateValue::Map((0..500).map(|i| (format!("k{i}"), TemplateValue::Int(i))).collect()),
    TemplateValue::Map(BTreeMap::from([("x".repeat(512), TemplateValue::Null)])),
  ] {
    assert!(wide.alloc_weight_capped(16) > 16);
  }
  // alloc_weight_capped accounts for integer formatting expansion and control-char JSON expansion
  assert_eq!(TemplateValue::Int(i64::MIN).alloc_weight_capped(100), 20);
  assert_eq!(TemplateValue::Int(i64::MAX).alloc_weight_capped(100), 19);
  assert_eq!(TemplateValue::Int(-1000).alloc_weight_capped(100), 5);
  assert_eq!(TemplateValue::Int(100_000).alloc_weight_capped(100), 6);
  assert_eq!(TemplateValue::from("\x00\x01").alloc_weight_capped(100), 12);
  assert_eq!(TemplateValue::from("a\nb").alloc_weight_capped(100), 8);
  assert_eq!(TemplateValue::Map(BTreeMap::from([("\x00".into(), TemplateValue::Int(i64::MIN))])).alloc_weight_capped(100), 27);

  assert_eq!(DEFAULT_MAX_JSON_DEPTH, 128);
  let nested_sample = TemplateValue::Map(BTreeMap::from([
    ("a".into(), TemplateValue::List(vec![TemplateValue::Null, TemplateValue::Bool(false), TemplateValue::Int(-5), TemplateValue::Float(f64::NAN), TemplateValue::from("x\"\\y\n\x00")])),
    ("b".into(), TemplateValue::Float(1.5)),
  ]));
  assert_eq!(format!("{nested_sample}"), format!("{nested_sample:?}"));
  let sample_list_disp = TemplateValue::List(vec![TemplateValue::Int(1)]);
  assert_eq!(format!("{sample_list_disp}"), format!("{sample_list_disp:?}"));
  let (mut d_list, mut d_map) = (TemplateValue::Int(7), TemplateValue::Int(7));
  for _ in 0..(DEFAULT_MAX_JSON_DEPTH + 128) {
    d_list = TemplateValue::List(vec![d_list]);
    d_map = TemplateValue::Map(BTreeMap::from([("k".into(), d_map)]));
  }
  assert_eq!(format!("{d_list}"), format!("{}...{}", "List([".repeat(DEFAULT_MAX_JSON_DEPTH), "])".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert_eq!(format!("{d_map}"), format!("{}...{}", "Map({\"k\": ".repeat(DEFAULT_MAX_JSON_DEPTH), "})".repeat(DEFAULT_MAX_JSON_DEPTH)));
  #[cfg(feature = "json")]
  {
    assert_eq!(nested_sample.to_json_string(), r#"{"a":[null,false,-5,null,"x\"\\y\n\u0000"],"b":1.5}"#);
    assert_eq!(d_list.to_json_string(), format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
    assert_eq!(d_map.to_json_string(), format!("{}null{}", "{\"k\":".repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH)));
  }

  #[cfg(feature = "runtime")]
  {
    let hm = std::collections::HashMap::from([("alpha".to_owned(), TemplateValue::Int(7))]);
    let hm_bytes = postcard::to_allocvec(&hm).expect("encode map");
    assert_eq!(TemplateValue::from_postcard_map(&hm_bytes).expect("decode map"), hm);
    assert!(matches!(TemplateValue::from_postcard_map(&hm_bytes[..hm_bytes.len() - 1]), Err(cordis_integrity::codec::PostcardDecodeError::Postcard(_))));
    assert!(matches!(TemplateValue::from_postcard_map(&oversized), Err(cordis_integrity::codec::PostcardDecodeError::PayloadTooLarge { .. })));
  }

  #[cfg(feature = "json")]
  {
    for (v, expected) in [
      (TemplateValue::Float(f64::NAN), "null"),
      (TemplateValue::Float(f64::INFINITY), "null"),
      (TemplateValue::Float(f64::NEG_INFINITY), "null"),
      (TemplateValue::Float(1.5), "1.5"),
      (TemplateValue::List(vec![TemplateValue::Float(f64::NAN), TemplateValue::Float(f64::INFINITY), TemplateValue::Float(f64::NEG_INFINITY), TemplateValue::Float(-0.5)]), "[null,null,null,-0.5]"),
    ] {
      assert_eq!(v.to_json_string(), expected);
    }
    let (mut list_128, mut map_128, mut mixed_128) = (TemplateValue::Int(42), TemplateValue::Int(42), TemplateValue::Int(42));
    for i in 0..DEFAULT_MAX_JSON_DEPTH {
      list_128 = TemplateValue::List(vec![list_128]);
      map_128 = TemplateValue::Map(BTreeMap::from([("a".into(), map_128)]));
      mixed_128 = if i % 2 == 0 { TemplateValue::List(vec![mixed_128]) } else { TemplateValue::Map(BTreeMap::from([("m".into(), mixed_128)])) };
    }
    for (label, v128, v129) in [
      ("list", &list_128, TemplateValue::List(vec![list_128.clone()])),
      ("map", &map_128, TemplateValue::Map(BTreeMap::from([("a".into(), map_128.clone())]))),
      ("mixed", &mixed_128, TemplateValue::List(vec![mixed_128.clone()])),
    ] {
      let (j128, j129) = (v128.to_json_string(), v129.to_json_string());
      assert!(j128.contains("42") && !j128.contains("null"), "{label} depth 128: {j128}");
      assert!(j129.contains("null") && !j129.contains("42"), "{label} depth 129: {j129}");
    }

    // Exhaustive RFC 8259 control-byte escaping (0x00..=0x1F), quotes, backslashes, UTF-8, floats, and serde_json parity
    let mut all_ctrl = String::new();
    for b in 0u8..=0x1F {
      all_ctrl.push(b as char);
    }
    all_ctrl.push_str("\"\\café 日本語 🚀");
    let ctrl_json = TemplateValue::String(all_ctrl.clone()).to_json_string();
    let expected_ctrl = serde_json::to_string(&all_ctrl).expect("serde_json ctrl");
    assert_eq!(ctrl_json, expected_ctrl, "RFC 8259 control-byte escaping must match serde_json");
    assert_eq!(serde_json::from_str::<String>(&ctrl_json).expect("round-trip ctrl"), all_ctrl);

    let parity_val = TemplateValue::Map(BTreeMap::from([
      ("null".into(), TemplateValue::Null),
      ("t".into(), TemplateValue::Bool(true)),
      ("f".into(), TemplateValue::Bool(false)),
      ("int_min".into(), TemplateValue::Int(i64::MIN)),
      ("int_max".into(), TemplateValue::Int(i64::MAX)),
      ("zero_f".into(), TemplateValue::Float(0.0)),
      ("neg_zero_f".into(), TemplateValue::Float(-0.0)),
      ("whole_f".into(), TemplateValue::Float(42.0)),
      ("frac_f".into(), TemplateValue::Float(-12.5)),
      ("nan".into(), TemplateValue::Float(f64::NAN)),
      ("inf".into(), TemplateValue::Float(f64::INFINITY)),
      ("ninf".into(), TemplateValue::Float(f64::NEG_INFINITY)),
      ("esc\"key\\k\n\t\x08\x0c\r\x01".into(), TemplateValue::String(all_ctrl)),
      ("nested".into(), TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Map(BTreeMap::from([("k".into(), TemplateValue::from("v"))]))])),
    ]));
    let parity_json = parity_val.to_json_string();
    let parsed: serde_json::Value = serde_json::from_str(&parity_json).expect("valid RFC 8259 JSON");
    assert_eq!(parsed["null"], serde_json::Value::Null);
    assert_eq!(parsed["t"], serde_json::json!(true));
    assert_eq!(parsed["f"], serde_json::json!(false));
    assert_eq!(parsed["int_min"], serde_json::json!(i64::MIN));
    assert_eq!(parsed["int_max"], serde_json::json!(i64::MAX));
    assert_eq!(parsed["zero_f"].as_f64(), Some(0.0));
    assert_eq!(parsed["whole_f"].as_f64(), Some(42.0));
    assert_eq!(parsed["frac_f"].as_f64(), Some(-12.5));
    assert_eq!(parsed["nan"], serde_json::Value::Null);
    assert_eq!(parsed["inf"], serde_json::Value::Null);
    assert_eq!(parsed["ninf"], serde_json::Value::Null);
    assert_eq!(parsed["nested"][1]["k"], serde_json::json!("v"));
    assert_eq!(format!("{parity_val}"), format!("{parity_val:?}"));
  }
}

#[cfg(feature = "runtime")]
pub(crate) fn render_sync(html: Html) -> String {
  render_to_string(html).now_or_never().expect("synchronous tree must resolve immediately")
}

#[cfg(feature = "runtime")]
pub(crate) fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
  h("meta").attr("name", name).attr("content", content)
}

#[cfg(feature = "runtime")]
pub(crate) fn link(rel: impl Into<Cow<'static, str>>, href: impl Into<Cow<'static, str>>) -> Html {
  h("link").attr("rel", rel).attr("href", href)
}

#[cfg(feature = "runtime")]
pub(crate) fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
  link("stylesheet", href)
}

#[cfg(feature = "runtime")]
pub(crate) fn doc(head: impl IntoIterator<Item = impl Into<Html>>, body: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  document("en", h("head").children(head), h("body").children(body))
}

#[cfg(feature = "runtime")]
pub(crate) struct TestHeaderSink {
  pub(crate) status: u16,
  pub(crate) headers: Vec<(String, String)>,
}

#[cfg(feature = "runtime")]
impl Default for TestHeaderSink {
  fn default() -> Self {
    Self { status: 200, headers: Vec::new() }
  }
}

#[cfg(feature = "runtime")]
impl cordis_ssr::SsrHeaderSink for TestHeaderSink {
  fn set_status(&mut self, status: u16) {
    self.status = status;
  }
  fn has_header(&self, name: &str) -> bool {
    self.headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(name))
  }
  fn set_header(&mut self, name: &str, value: &str) {
    self.headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(name));
    self.headers.push((name.to_ascii_lowercase(), value.to_owned()));
  }
  fn append_header(&mut self, name: &str, value: &str) {
    self.headers.push((name.to_ascii_lowercase(), value.to_owned()));
  }
}

#[cfg(feature = "runtime")]
pub(crate) fn collect_headers_via(apply: impl FnOnce(&mut TestHeaderSink)) -> (u16, Vec<(String, String)>) {
  let mut sink = TestHeaderSink::default();
  apply(&mut sink);
  (sink.status, sink.headers)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn body_doc(body: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  doc(Vec::<Html>::new(), body)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<Mutex<(bool, Vec<Waker>)>>);

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Gate {
  pub(crate) fn new() -> Self {
    Self::default()
  }
  pub(crate) fn open(&self) {
    let mut g = self.0.lock().expect("gate lock");
    g.0 = true;
    for w in g.1.drain(..) {
      w.wake();
    }
  }
  pub(crate) fn wait(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
    let state = Arc::clone(&self.0);
    std::future::poll_fn(move |cx| {
      let mut g = state.lock().expect("gate lock");
      if g.0 {
        Poll::Ready(())
      } else {
        if !g.1.iter().any(|w| w.will_wake(cx.waker())) {
          g.1.push(cx.waker().clone());
        }
        Poll::Pending
      }
    })
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn make_gate() -> (impl FnOnce() + Send + 'static, impl Future<Output = ()> + Send + 'static) {
  let gate = Gate::new();
  let wait = gate.wait();
  (move || gate.open(), wait)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn opts(mode: StreamingMode, err: ErrorMode, boundary: Option<Duration>, render: Option<Duration>) -> RenderOptions {
  RenderOptions { streaming_mode: mode, error_mode: err, boundary_timeout: boundary, render_timeout: render, nonce_policy: NoncePolicy::Disabled, ..RenderOptions::default() }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn no_nonce_opts() -> RenderOptions {
  RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn in_order_opts(err: ErrorMode) -> RenderOptions {
  opts(StreamingMode::InOrder, err, None, None)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn next_ok(stream: &mut HtmlStream) -> String {
  stream.next().await.expect("chunk").expect("chunk ok")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn next_err(stream: &mut HtmlStream) -> SsrError {
  stream.next().await.expect("err item").expect_err("expected err")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn drain_stream(stream: &mut HtmlStream, out: &mut String) {
  while let Some(item) = stream.next().await {
    out.push_str(&item.expect("stream chunk ok"));
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn drain_to_string(mut stream: HtmlStream) -> String {
  let mut out = String::new();
  drain_stream(&mut stream, &mut out).await;
  out
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn collect_csp(ropts: &RenderOptions) -> Option<String> {
  collect_headers_via(|s| ropts.apply_response_headers_to(s)).1.into_iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn assert_contains_all(haystack: &str, needles: &[&str]) {
  for &n in needles {
    assert!(haystack.contains(n), "missing {n:?} in:\n{haystack}");
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn assert_not_contains_any(haystack: &str, needles: &[&str]) {
  for &n in needles {
    assert!(!haystack.contains(n), "unexpected {n:?} in:\n{haystack}");
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn collect_stream(html: Html, options: Option<RenderOptions>) -> Vec<String> {
  let mut stream = match options {
    Some(o) => render_stream_with_options(html, o),
    None => render_stream(html),
  };
  let mut chunks = Vec::new();
  while let Some(item) = stream.next().await {
    let chunk = item.expect("stream chunk ok");
    assert!(!chunk.is_empty(), "stream must not yield empty chunks");
    chunks.push(chunk);
  }
  chunks
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn collect_stream_str(html: Html, options: Option<RenderOptions>) -> String {
  collect_stream(html, options).await.concat()
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn collect_bytes(html: Html, options: RenderOptions) -> String {
  let mut stream = into_box_byte_stream(html, options, |e| e.to_string());
  let mut bytes = Vec::new();
  while let Some(item) = stream.next().await {
    let chunk = item.expect("byte chunk ok");
    assert!(!chunk.is_empty(), "byte stream must not yield empty chunks");
    bytes.extend_from_slice(&chunk);
  }
  String::from_utf8(bytes).expect("valid utf8")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn collect_slot(node: Html) -> String {
  let mut stream = render_stream(body_doc([suspense("loading", async move { node })]));
  let _shell = next_ok(&mut stream).await;
  let chunk = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  chunk
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn slot_template_body(chunk: &str) -> &str {
  chunk
    .strip_prefix("<template id=\"cordis-c-0\" data-cordis-c=\"0\">")
    .and_then(|s| s.strip_suffix("</template><script>$cordisRC(0)</script></body></html>"))
    .expect("valid suspense slot template wrapper")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn assert_slot_body(node: Html, expected: &str) {
  let chunk = collect_slot(node).await;
  assert_eq!(slot_template_body(&chunk), expected);
  assert!(chunk.ends_with("</template><script>$cordisRC(0)</script></body></html>"));
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn assert_slot_chunks(chunks: &[&str], expected: &str) {
  let chunk = collect_slot(fragment(chunks.iter().map(|s| raw((*s).to_owned())))).await;
  assert_eq!(slot_template_body(&chunk), expected, "failed for {chunks:?}");
  assert!(chunk.ends_with("</template><script>$cordisRC(0)</script></body></html>"));
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn assert_js_free_in_order_html(html: &str) {
  assert_not_contains_any(html, &["<script", "$cordisRC", "<template id=\"cordis-"]);
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) const JS_VM_HARNESS_PRELUDE: &str = r#"
const assert = require('node:assert/strict'), vm = require('node:vm');
const plain = (v) => JSON.parse(JSON.stringify(v));
class CustomEvent { constructor(type, init = {}) { this.type = type; this.bubbles = !!init.bubbles; this.detail = init.detail; } }
const makeRegistry = () => { const m = new Map(); return { map: m, api: { get: (n) => m.get(n), define: (n, c) => m.set(n, c) } }; };
const strictAtob = (s) => { if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw new Error('Invalid base64'); return Buffer.from(s, 'base64').toString('binary'); };
function createIslandEnv({ preIslands, readyState = 'loading', moduleLoader, origin = 'https://cordis.example' } = {}) {
  const runtimeSrc = process.env.CORDIS_RUNTIME_JS;
  assert.ok(runtimeSrc && runtimeSrc.includes("if (!customElements.get('cordis-island'))"));
  const { map: defs, api: customElements } = makeRegistry();
  const docListeners = new Map(), docEvents = [], ioCalls = [], idleCbs = [], mediaListeners = new Map(), activeTimers = new Map();
  let nextTimerId = 1;
  class FakeHTMLElement {
    constructor(attrs = {}, children = []) {
      this._attrs = Object.assign(Object.create(null), attrs);
      this.childNodes = children;
      this.parentNode = null;
      this.isConnected = false;
      this._ls = [];
      for (const ch of children) { if (ch && typeof ch === 'object') ch.parentNode = this; }
    }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
    addEventListener(type, fn, capture = false) {
      const cap = typeof capture === 'boolean' ? capture : !!(capture && capture.capture);
      if (!this._ls.some((l) => l.type === type && l.fn === fn && l.cap === cap)) this._ls.push({ type, fn, cap });
    }
    removeEventListener(type, fn, capture = false) {
      const cap = typeof capture === 'boolean' ? capture : !!(capture && capture.capture);
      const idx = this._ls.findIndex((l) => l.type === type && l.fn === fn && l.cap === cap);
      if (idx >= 0) this._ls.splice(idx, 1);
    }
    contains(node) {
      if (node === this) return true;
      for (const ch of this.childNodes) {
        if (ch === node || (ch && typeof ch.contains === 'function' && ch.contains(node))) return true;
      }
      return false;
    }
    dispatchEvent(ev) {
      if (!ev.target) ev.target = this;
      const path = [];
      for (let cur = this; cur; cur = cur.parentNode) path.push(cur);
      for (let i = path.length - 1; i >= 1; i--) {
        for (const l of path[i]._ls.slice()) if (l.type === ev.type && l.cap) l.fn.call(path[i], ev);
      }
      for (const l of this._ls.slice()) if (l.type === ev.type && l.cap) l.fn.call(this, ev);
      for (const l of this._ls.slice()) if (l.type === ev.type && !l.cap) l.fn.call(this, ev);
      if (ev.bubbles) {
        for (let i = 1; i < path.length; i++) {
          for (const l of path[i]._ls.slice()) if (l.type === ev.type && !l.cap) l.fn.call(path[i], ev);
        }
        sandbox.document.dispatchEvent(ev);
      }
      return true;
    }
  }
  class FakeIntersectionObserver {
    constructor(cb, opts) { Object.assign(this, { cb, opts, observed: [], disconnected: false }); ioCalls.push(this); }
    observe(el) { this.observed.push(el); }
    disconnect() { this.disconnected = true; }
    trigger(isIntersecting) { this.cb([{ isIntersecting }]); }
  }
  const sandbox = {
    HTMLElement: FakeHTMLElement, CustomEvent, Uint8Array, Set, Proxy, Object, URL, location: { origin }, atob: strictAtob, customElements, IntersectionObserver: FakeIntersectionObserver,
    document: {
      readyState, currentScript: { removed: false, remove() { this.removed = true; } },
      addEventListener(ev, fn, opts) { (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push({ fn, once: !!(opts && opts.once) }); },
      dispatch(ev) {
        for (const item of (docListeners.get(ev) || []).slice()) {
          if (item.once) { const arr = docListeners.get(ev), idx = arr.indexOf(item); if (idx >= 0) arr.splice(idx, 1); }
          item.fn();
        }
      },
      dispatchEvent(ev) { docEvents.push({ type: ev.type, bubbles: ev.bubbles, detail: ev.detail }); for (const item of (docListeners.get(ev.type) || []).slice()) item.fn(ev); return true; },
    },
    requestIdleCallback(cb, opts) { const id = nextTimerId++; activeTimers.set(id, cb); idleCbs.push({ id, cb, opts }); return id; },
    cancelIdleCallback(id) { activeTimers.delete(id); },
    matchMedia(q) {
      const entry = {
        matches: false, listeners: [],
        addEventListener(ev, fn) { if (ev === 'change') this.listeners.push(fn); },
        removeEventListener(ev, fn) { const idx = this.listeners.indexOf(fn); if (idx >= 0) this.listeners.splice(idx, 1); },
        fire(matches) { this.matches = matches; for (const fn of this.listeners.slice()) fn({ matches }); },
      };
      mediaListeners.set(q, entry);
      return entry;
    },
  };
  sandbox.window = sandbox;
  if (preIslands !== undefined) sandbox.$cordisIslands = preIslands;
  vm.createContext(sandbox);
  if (moduleLoader) {
    new vm.Script(runtimeSrc, {
      importModuleDynamically: async (specifier) => {
        const exportsObj = await moduleLoader(specifier), keys = Object.keys(exportsObj);
        const mod = new vm.SyntheticModule(keys, function () { for (const k of keys) this.setExport(k, exportsObj[k]); }, { context: sandbox });
        await mod.link(() => {}); await mod.evaluate(); return mod;
      },
    }).runInContext(sandbox);
  } else {
    vm.runInContext(runtimeSrc, sandbox);
  }
  const IslandCtor = defs.get('cordis-island');
  assert.ok(IslandCtor, 'cordis-island must be defined');
  assert.equal(sandbox.document.currentScript.removed, true);
  const mount = (attrs, children = []) => { const el = new IslandCtor(attrs, children); el.isConnected = true; el.connectedCallback(); return el; };
  const unmount = (el) => { el.isConnected = false; el.disconnectedCallback(); };
  return { sandbox, mount, unmount, ioCalls, idleCbs, activeTimers, mediaListeners, docEvents };
}
function createSwapVm(swapJs, opts = {}) {
  const headChildren = [], timers = new Map();
  let nextTimerId = 1;
  function makeEl(tag, attrs = {}, text = '') {
    const listeners = Object.create(null);
    return {
      nodeType: 1, tagName: tag.toUpperCase(), _attrs: { ...attrs }, textContent: text,
      parentNode: null, nextSibling: null, nextElementSibling: null, removed: false,
      sheet: null, disabled: false,
      hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); },
      getAttribute(k) { return this.hasAttribute(k) ? this._attrs[k] : null; },
      setAttribute(k, v) { this._attrs[k] = String(v); },
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
      removeEventListener(ev, fn) { const a = listeners[ev]; if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
      fire(ev) { for (const fn of (listeners[ev] || []).slice()) fn({ type: ev }); },
      remove() { this.removed = true; },
    };
  }
  function relink() {
    for (let i = 0; i < headChildren.length; i++) {
      headChildren[i].parentNode = head;
      headChildren[i].nextSibling = headChildren[i + 1] || null;
      headChildren[i].nextElementSibling = headChildren[i + 1] || null;
    }
  }
  function detachFromHead(el) {
    const idx = headChildren.indexOf(el);
    if (idx !== -1) headChildren.splice(idx, 1);
    el.parentNode = el.nextSibling = el.nextElementSibling = null;
    relink();
  }
  const head = {
    get firstElementChild() { return headChildren[0] || null; },
    appendChild(n) { headChildren.push(n); relink(); return n; },
    insertBefore(n, ref) {
      if (!ref) return this.appendChild(n);
      const idx = headChildren.indexOf(ref);
      if (idx === -1) throw new Error('DOMException: NotFoundError');
      headChildren.splice(idx, 0, n);
      relink();
      return n;
    },
  };
  function makeHeadTpl(nodes) {
    return {
      content: { get firstChild() { return nodes.find((n) => !n.removed && n.parentNode !== head) || null; } },
      removed: false,
      remove() { this.removed = true; },
    };
  }
  function makeSlotPair(id) {
    let replaced = false;
    const content = { querySelector() { return null; }, firstElementChild: null };
    const tpl = { content, removed: false, remove() { this.removed = true; } };
    const endComment = { nodeType: 8, nodeValue: '/cordis-s-' + id, nextSibling: null, remove() { this.removed = true; } };
    const marker = { nextSibling: endComment, replaceWith() { replaced = true; }, isReplaced() { return replaced; } };
    return { tpl, marker };
  }
  const byIdMap = new Map();
  class Document {}
  Object.defineProperties(Document.prototype, {
    head: { get() { return head; } },
    body: { get() { return opts.body ?? null; } },
    documentElement: { get() { return opts.documentElement ?? null; } },
    activeElement: { get() { return opts.activeElement ?? null; } },
    currentScript: { get() { return opts.currentScript ?? null; } },
  });
  Document.prototype.getElementById = (id) => byIdMap.get(id) || null;
  Document.prototype.createElement = (tag) => makeEl(tag);
  const sandbox = {
    console, Object, Document, document: new Document(),
    setTimeout: opts.manualTimers ? (fn, ms) => { const id = nextTimerId++; timers.set(id, { fn, ms }); return id; } : (fn) => fn(),
    clearTimeout: (id) => { timers.delete(id); },
    matchMedia: opts.matchMedia || ((q) => ({ matches: q !== 'print' })),
  };
  sandbox.window = sandbox;
  vm.runInNewContext(swapJs, sandbox);
  return { sandbox, head, headChildren, byIdMap, makeEl, makeHeadTpl, makeSlotPair, detachFromHead, timers };
}
"#;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn run_node_vm_with_args(extra_args: &[&str], js: &str, envs: &[(&str, &str)], label: &str) {
  let script = format!("{JS_VM_HARNESS_PRELUDE}\n{js}");
  let mut cmd = std::process::Command::new("node");
  cmd.args(extra_args).arg("-e").arg(&script);
  for &(k, v) in envs {
    cmd.env(k, v);
  }
  let out = cmd.output().expect("spawn node");
  assert!(out.status.success(), "{label} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn run_node_vm(js: &str, envs: &[(&str, &str)]) {
  run_node_vm_with_args(&[], js, envs, "node VM test");
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn run_node_vm_modules(js: &str, envs: &[(&str, &str)]) {
  run_node_vm_with_args(&["--experimental-vm-modules"], js, envs, "node VM modules test");
}

#[cfg(not(feature = "json"))]
#[test]
fn json_feature_disabled_omits_template_value_to_json_string() {
  trait JsonSymbolAbsentProbe {
    fn to_json_string(&self) -> &'static str;
  }
  impl JsonSymbolAbsentProbe for cordis_ssr::TemplateValue {
    fn to_json_string(&self) -> &'static str {
      "absent"
    }
  }
  let val = cordis_ssr::TemplateValue::Int(1);
  // Inherent methods shadow trait methods; this compiles and returns "absent" only when
  // `TemplateValue::to_json_string` is omitted under `--no-default-features` / default features.
  let probe: &'static str = val.to_json_string();
  assert_eq!(probe, "absent");
}

#[cfg(feature = "json")]
#[test]
fn json_feature_enabled_exposes_template_value_to_json_string() {
  let json: String = cordis_ssr::TemplateValue::Int(1).to_json_string();
  assert_eq!(json, "1");
}
