#[cfg(feature = "runtime")]
use std::borrow::Cow;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use std::future::Future;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use std::sync::{Arc, Mutex};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use std::task::{Poll, Waker};

#[cfg(feature = "runtime")]
use futures_util::FutureExt;

use cordis_ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};
#[cfg(feature = "runtime")]
use cordis_ssr::{Html, document, h, render_to_string};

#[cfg(feature = "runtime")]
mod escape_and_sanitize;
#[cfg(feature = "runtime")]
mod render_and_streaming;

#[test]
fn nostd_data_types_byte_len_iterative_drop_and_postcard_round_trip() {
  assert_eq!(HeadElement::Meta { name: "description".into(), content: "hello".into() }.byte_len(), 16);
  assert_eq!(HeadElement::Link { rel: "canonical".into(), href: "/docs".into() }.byte_len(), 14);
  assert_eq!(HeadElement::Style("body{color:red}".into()).byte_len(), 15);
  assert_eq!(HeadElement::PropertyMeta { property: "og:title".into(), content: "Cordis".into() }.byte_len(), 14);
  assert_eq!(HeadElement::Charset("utf-8".into()).byte_len(), 5);
  assert_eq!(HeadElement::HttpEquiv { http_equiv: "content-language".into(), content: "en".into() }.byte_len(), 18);
  assert_eq!(HeadElement::Preload { href: "/a.woff2".into(), as_type: "font".into(), crossorigin: None }.byte_len(), 12);
  assert_eq!(HeadElement::Preload { href: "/a.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) }.byte_len(), 21);

  let mut deep = HtmlNode::from("leaf");
  for _ in 0..20_000 {
    deep = HtmlNode::element("div").attr("class", "n").child(deep);
  }
  drop(deep);

  let req = FragmentRequest { slot_id: 7, plugin: "docs".into(), fragment: "nav".into(), path: "/guide".into(), props: vec![1, 2, 3] };
  let req_bytes = postcard::to_allocvec(&req).expect("encode FragmentRequest");
  assert_eq!(postcard::from_bytes::<FragmentRequest>(&req_bytes).expect("decode FragmentRequest"), req);

  let res = FragmentResponse {
    slot_id: 7,
    head: vec![HeadElement::Meta { name: "description".into(), content: "Guide".into() }],
    body: FragmentBody::Nodes(vec![HtmlNode::element("p").child(String::from("hi"))]),
  };
  let res_bytes = postcard::to_allocvec(&res).expect("encode FragmentResponse");
  assert_eq!(postcard::from_bytes::<FragmentResponse>(&res_bytes).expect("decode FragmentResponse"), res);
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
  let oversized = vec![0u8; 2 * 1024 * 1024];
  for bad_bytes in [&[][..], &encoded[..1], &encoded[..encoded.len() - 1], &[0xFF, 0xFF, 0xFF], &with_trailing, &oversized] {
    assert!(TemplateValue::from_postcard(bad_bytes).is_err());
  }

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

  #[cfg(feature = "runtime")]
  {
    let hm = std::collections::HashMap::from([("alpha".to_owned(), TemplateValue::Int(7))]);
    let hm_bytes = postcard::to_allocvec(&hm).expect("encode map");
    assert_eq!(TemplateValue::from_postcard_map(&hm_bytes).expect("decode map"), hm);
    assert!(TemplateValue::from_postcard_map(&hm_bytes[..hm_bytes.len() - 1]).is_err());
    assert!(TemplateValue::from_postcard_map(&oversized).is_err());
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
  }
}

#[cfg(feature = "runtime")]
fn render_sync(html: Html) -> String {
  render_to_string(html).now_or_never().expect("synchronous tree must resolve immediately")
}

#[cfg(feature = "runtime")]
fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
  h("meta").attr("name", name).attr("content", content)
}

#[cfg(feature = "runtime")]
fn link(rel: impl Into<Cow<'static, str>>, href: impl Into<Cow<'static, str>>) -> Html {
  h("link").attr("rel", rel).attr("href", href)
}

#[cfg(feature = "runtime")]
fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
  link("stylesheet", href)
}

#[cfg(feature = "runtime")]
fn doc(head: impl IntoIterator<Item = impl Into<Html>>, body: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  document("en", h("head").children(head), h("body").children(body))
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Clone, Default)]
struct Gate(Arc<Mutex<(bool, Vec<Waker>)>>);

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Gate {
  fn new() -> Self {
    Self::default()
  }
  fn open(&self) {
    let mut g = self.0.lock().expect("gate lock");
    g.0 = true;
    for w in g.1.drain(..) {
      w.wake();
    }
  }
  fn wait(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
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
fn make_gate() -> (impl FnOnce() + Send + 'static, impl Future<Output = ()> + Send + 'static) {
  let gate = Gate::new();
  let wait = gate.wait();
  (move || gate.open(), wait)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn opts(mode: cordis_ssr::StreamingMode, err: cordis_ssr::ErrorMode, boundary: Option<std::time::Duration>, render: Option<std::time::Duration>) -> cordis_ssr::RenderOptions {
  cordis_ssr::RenderOptions {
    streaming_mode: mode,
    error_mode: err,
    boundary_timeout: boundary,
    render_timeout: render,
    nonce_policy: cordis_ssr::NoncePolicy::Disabled,
    ..cordis_ssr::RenderOptions::default()
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn in_order_opts(err: cordis_ssr::ErrorMode) -> cordis_ssr::RenderOptions {
  opts(cordis_ssr::StreamingMode::InOrder, err, None, None)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn next_ok(stream: &mut cordis_ssr::HtmlStream) -> String {
  use futures_util::StreamExt;
  stream.next().await.expect("chunk").expect("chunk ok")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn next_err(stream: &mut cordis_ssr::HtmlStream) -> cordis_ssr::SsrError {
  use futures_util::StreamExt;
  stream.next().await.expect("err item").expect_err("expected err")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn drain_stream(stream: &mut cordis_ssr::HtmlStream, out: &mut String) {
  use futures_util::StreamExt;
  while let Some(item) = stream.next().await {
    out.push_str(&item.expect("stream chunk ok"));
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn collect_stream(html: Html, options: Option<cordis_ssr::RenderOptions>) -> Vec<String> {
  use futures_util::StreamExt;
  let mut stream = match options {
    Some(o) => cordis_ssr::render_stream_with_options(html, o),
    None => cordis_ssr::render_stream(html),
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
async fn collect_stream_str(html: Html, options: Option<cordis_ssr::RenderOptions>) -> String {
  collect_stream(html, options).await.concat()
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn collect_bytes(html: Html, options: cordis_ssr::RenderOptions) -> String {
  use futures_util::StreamExt;
  let mut stream = cordis_ssr::into_box_byte_stream(html, options, |e| e.to_string());
  let mut bytes = Vec::new();
  while let Some(item) = stream.next().await {
    let chunk = item.expect("byte chunk ok");
    assert!(!chunk.is_empty(), "byte stream must not yield empty chunks");
    bytes.extend_from_slice(&chunk);
  }
  String::from_utf8(bytes).expect("valid utf8")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
async fn collect_slot(node: Html) -> String {
  use futures_util::StreamExt;
  let page = doc(Vec::<Html>::new(), [cordis_ssr::suspense("loading", async move { node })]);
  let mut stream = cordis_ssr::render_stream(page);
  let _shell = next_ok(&mut stream).await;
  let chunk = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  chunk
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn slot_template_body(chunk: &str) -> &str {
  chunk
    .strip_prefix("<template id=\"cordis-c-0\" data-cordis-c=\"0\">")
    .and_then(|s| s.strip_suffix("</template><script>$cordisRC(0)</script></body></html>"))
    .expect("valid suspense slot template wrapper")
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn assert_js_free_in_order_html(html: &str) {
  for forbidden in ["<script", "$cordisRC", "<template id=\"cordis-"] {
    assert!(!html.contains(forbidden), "unexpected {forbidden} in {html}");
  }
}
