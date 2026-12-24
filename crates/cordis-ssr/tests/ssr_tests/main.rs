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

  // RFC 9110 HTTP token validation
  for valid in ["content-type", "X-Custom_1", "a!#$%&'*+-.^_`|~09"] {
    assert!(is_valid_http_token(valid), "expected valid token: {valid:?}");
  }
  for invalid in ["", " ", "a b", "a\tb", "a\r\nb", "a\0b", "a:b", "a/b", "a(b)", "a;b", "a=b", "héader"] {
    assert!(!is_valid_http_token(invalid), "expected invalid token: {invalid:?}");
  }

  // RFC 9110 HTTP field-value validation
  for valid in ["", "text/html; charset=utf-8", "a\tb", "café", "\u{00A0}"] {
    assert!(is_valid_http_field_value(valid), "expected valid field value: {valid:?}");
  }
  for invalid in ["a\0b", "a\x08b", "a\nb", "a\rb", "a\r\nb", "a\x1Fb", "a\x7Fb"] {
    assert!(!is_valid_http_field_value(invalid), "expected invalid field value: {invalid:?}");
  }

  // TemplateValue postcard round-trip, truthiness, type_name, Display, and bounds
  let mut map = BTreeMap::new();
  map.insert("flag".into(), TemplateValue::from(true));
  map.insert("count".into(), TemplateValue::from(42i32));
  map.insert("big".into(), TemplateValue::from(99i64));
  map.insert("ratio".into(), TemplateValue::from(1.5f64));
  map.insert("label".into(), TemplateValue::from("hello"));
  map.insert("empty".into(), TemplateValue::Null);
  map.insert("items".into(), TemplateValue::from(vec![TemplateValue::from("a"), TemplateValue::from(1i64)]));
  let val = TemplateValue::from(map);

  let encoded = val.to_postcard().expect("encode TemplateValue");
  assert_eq!(TemplateValue::from_postcard(&encoded).expect("decode TemplateValue"), val);
  assert!(TemplateValue::from_postcard(&[0xFF, 0xFF, 0xFF]).is_err());

  // Oversized postcard payload rejected by bounded decoder
  let huge_raw = vec![0u8; 2 * 1024 * 1024];
  assert!(TemplateValue::from_postcard(&huge_raw).is_err());

  assert!(!TemplateValue::Null.is_truthy());
  assert!(!TemplateValue::Bool(false).is_truthy());
  assert!(TemplateValue::Bool(true).is_truthy());
  assert!(!TemplateValue::Int(0).is_truthy());
  assert!(TemplateValue::Int(-1).is_truthy());
  assert!(!TemplateValue::Float(0.0).is_truthy());
  assert!(!TemplateValue::Float(f64::NAN).is_truthy());
  assert!(TemplateValue::Float(0.5).is_truthy());
  assert!(!TemplateValue::String(String::new()).is_truthy());
  assert!(TemplateValue::from("x").is_truthy());
  assert!(!TemplateValue::List(Vec::new()).is_truthy());
  assert!(!TemplateValue::Map(BTreeMap::new()).is_truthy());
  assert_eq!(TemplateValue::Null.type_name(), "null");
  assert_eq!(TemplateValue::from("x").type_name(), "string");
  assert_eq!(val.type_name(), "map");
  assert_eq!(format!("{}", TemplateValue::Null), "");
  assert_eq!(format!("{}", TemplateValue::Bool(true)), "true");
  assert_eq!(format!("{}", TemplateValue::Int(7)), "7");

  // alloc_weight_capped exact weights and cap short-circuit
  assert_eq!(TemplateValue::Null.alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::String(String::new()).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::from("abcdef").alloc_weight_capped(10), 6);
  let wide = TemplateValue::List((0..50).map(TemplateValue::Int).collect());
  assert!(wide.alloc_weight_capped(10) > 10);
  let wide_map = TemplateValue::Map((0..20).map(|i| (format!("key_{i}"), TemplateValue::Int(i))).collect());
  assert!(wide_map.alloc_weight_capped(10) > 10);

  #[cfg(feature = "runtime")]
  {
    let mut hm = std::collections::HashMap::new();
    hm.insert("k".to_owned(), TemplateValue::from("v"));
    let hm_bytes = postcard::to_allocvec(&hm).expect("encode map");
    assert_eq!(TemplateValue::from_postcard_map(&hm_bytes).expect("decode map"), hm);
    assert!(TemplateValue::from_postcard_map(&huge_raw).is_err());
  }

  #[cfg(feature = "json")]
  {
    // Non-finite floats serialize to null; finite floats serialize normally
    assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
    assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
    assert_eq!(TemplateValue::Float(f64::NEG_INFINITY).to_json_string(), "null");
    assert_eq!(TemplateValue::Float(1.5).to_json_string(), "1.5");

    // Depth 128 nested list preserves leaf; depth 129 truncates inner list to null
    let mut d128 = TemplateValue::Int(1);
    for _ in 0..DEFAULT_MAX_JSON_DEPTH {
      d128 = TemplateValue::List(vec![d128]);
    }
    let json_128 = d128.to_json_string();
    assert!(json_128.contains('1') && !json_128.contains("null"), "depth 128 must preserve leaf: {json_128}");

    let mut d129 = TemplateValue::Int(1);
    for _ in 0..=DEFAULT_MAX_JSON_DEPTH {
      d129 = TemplateValue::List(vec![d129]);
    }
    let json_129 = d129.to_json_string();
    assert!(json_129.contains("null") && !json_129.contains('1'), "depth 129 must truncate to null: {json_129}");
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
