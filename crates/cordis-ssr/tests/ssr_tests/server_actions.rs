use cordis_ssr::{
  ActionError, ActionOutcome, ActionPayload, ActionRegistry, ActionResponse, FormData, Html, NoncePolicy, RenderOptions, RevealOrder, ServerIslandCipherRing, ServerIslandKey, ServerIslandKeyRing,
  action_form, action_form_with_csrf, action_url, decrypt_server_island_payload_at, decrypt_server_island_props, encrypt_server_island_props, h, is_valid_action_name, render_stream_with_options,
  render_to_string, suspense, suspense_list,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

#[test]
fn action_name_and_url_validation() {
  assert!(is_valid_action_name("create_todo"));
  assert!(is_valid_action_name("auth.login-v2"));
  assert!(!is_valid_action_name(""));
  assert!(!is_valid_action_name(".hidden"));
  assert!(!is_valid_action_name("a..b"));
  assert!(!is_valid_action_name("a/b"));
  assert!(!is_valid_action_name("a b"));

  assert_eq!(action_url("/_actions", "create_todo").unwrap(), "/_actions/create_todo");
  assert_eq!(action_url("/_actions/", "create_todo").unwrap(), "/_actions/create_todo");
  assert_eq!(action_url("/", "create_todo").unwrap(), "/create_todo");
  let err = action_url("https://evil.test", "create_todo").unwrap_err();
  assert!(err.to_string().contains("base") || err.to_string().contains("relative") || err.to_string().contains("origin") || err.to_string().contains("/"), "unexpected error: {err}");
  let err = action_url("/_actions", "../escape").unwrap_err();
  assert!(err.to_string().contains("action") || err.to_string().contains("name") || err.to_string().contains("invalid"), "unexpected error: {err}");
}

#[test]
fn form_data_parsing_decodes_percent_and_plus() {
  let parsed = FormData::parse(b"title=Hello+World%21&tag=rust&tag=ssr&empty=&bare");
  assert_eq!(parsed.get("title"), Some("Hello World!"));
  assert_eq!(parsed.get_all("tag").collect::<Vec<_>>(), vec!["rust", "ssr"]);
  assert_eq!(parsed.get("empty"), Some(""));
  assert_eq!(parsed.get("bare"), Some(""));
  assert_eq!(parsed.get("missing"), None);
  assert_eq!(parsed.len(), 5);
}

#[tokio::test]
async fn action_form_helpers_render_progressive_enhancement_markup() {
  let basic = render_to_string(action_form("save_note", h("button").attr("type", "submit").text("Save"))).await;
  assert!(basic.contains(r#"<form method="post" action="/_actions/save_note" data-action="save_note">"#));

  let with_csrf = render_to_string(action_form_with_csrf("save_note", "_csrf", "tok&<1>", h("button").text("Go"))).await;
  assert!(with_csrf.contains(r#"<input type="hidden" name="_csrf" value="tok&amp;&lt;1&gt;">"#));
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct TodoInput {
  title: String,
  done: bool,
}

#[tokio::test]
async fn action_registry_dispatches_form_postcard_and_errors() {
  let reg = ActionRegistry::new()
    .register_form("create_todo", |form| async move {
      let title = form.get("title").unwrap_or("").trim().to_owned();
      if title.is_empty() {
        return Err(ActionError::validation("title required", vec![("title".into(), "must not be empty".into())]));
      }
      ActionResponse::redirect(format!("/todos?created={title}"))
    })
    .unwrap()
    .register_postcard::<TodoInput, _, _, _>("toggle_todo", |input| async move { Ok(ActionResponse::html(h("p").text(format!("{}:{}", input.title, input.done)))) })
    .unwrap();

  assert!(reg.contains("create_todo"));
  assert!(reg.contains("toggle_todo"));
  assert_eq!(reg.len(), 2);

  // Valid form dispatch -> 303 redirect
  let res = reg.dispatch("create_todo", ActionPayload::Form(FormData::parse(b"title=Ship+it"))).await.unwrap();
  match res.outcome {
    ActionOutcome::Redirect { location, status } => {
      assert_eq!(status, 303);
      assert_eq!(location, "/todos?created=Ship it");
    }
    _ => panic!("expected redirect"),
  }

  // Invalid form -> 422 validation error with fields
  let err = reg.dispatch("create_todo", ActionPayload::Form(FormData::parse(b"title=+"))).await.err().unwrap();
  assert_eq!(err.status, 422);
  assert_eq!(err.code.as_deref(), Some("VALIDATION_ERROR"));
  assert_eq!(err.fields, vec![("title".into(), "must not be empty".into())]);

  // Postcard dispatch -> HTML outcome
  let bytes = postcard::to_allocvec(&TodoInput { title: "task".into(), done: true }).unwrap();
  let res = reg.dispatch("toggle_todo", ActionPayload::Postcard(&bytes)).await.unwrap();
  match res.outcome {
    ActionOutcome::Html(html) => assert_eq!(render_to_string(html).await, "<p>task:true</p>"),
    _ => panic!("expected html"),
  }

  // Unknown action -> 404
  let nf = reg.dispatch("missing", ActionPayload::Bytes(b"")).await.err().unwrap();
  assert_eq!(nf.status, 404);

  // CRLF redirect injection rejected
  let crlf_err = ActionOutcome::redirect("/ok\r\nSet-Cookie: evil=1").err().expect("CRLF redirect must fail");
  assert!(
    crlf_err.to_string().to_ascii_lowercase().contains("control")
      || crlf_err.to_string().to_ascii_lowercase().contains("header")
      || crlf_err.to_string().to_ascii_lowercase().contains("redirect")
      || crlf_err.to_string().to_ascii_lowercase().contains("crlf")
      || crlf_err.to_string().to_ascii_lowercase().contains("newline"),
    "unexpected error: {crlf_err}"
  );
}

#[cfg(feature = "json")]
#[tokio::test]
async fn action_registry_dispatches_json_payloads() {
  let reg = ActionRegistry::new().register_json::<TodoInput, _, _, _>("add_json", |input| async move { ActionResponse::json(&input) }).unwrap();
  let raw = serde_json::to_vec(&TodoInput { title: "hi".into(), done: false }).unwrap();
  let res = reg.dispatch("add_json", ActionPayload::Json(&raw)).await.unwrap();
  match res.outcome {
    ActionOutcome::Data(b) => {
      let decoded: TodoInput = serde_json::from_slice(&b).unwrap();
      assert_eq!(decoded, TodoInput { title: "hi".into(), done: false });
    }
    _ => panic!("expected data"),
  }
}

#[test]
fn server_island_cipher_ring_matches_wire_format_and_rotates_keys() {
  let k1 = ServerIslandKey::from_bytes([0x11; 32]);
  let k2 = ServerIslandKey::from_bytes([0x22; 32]);
  let ring_v1 = ServerIslandKeyRing::new(k1.clone());
  let ring_v2 = ServerIslandKeyRing::new(k2.clone()).with_fallback(k1.clone());

  let cipher_v1 = ServerIslandCipherRing::from_key_ring(&ring_v1);
  let cipher_v2 = ServerIslandCipherRing::from_key_ring(&ring_v2);

  let payload = b"hello server island props payload";
  let tok_from_ring = cipher_v1.encrypt_props("card", payload).unwrap();
  let tok_from_fn = encrypt_server_island_props(&k1, "card", payload).unwrap();

  // Cross-verify cipher ring <-> standalone functions
  assert_eq!(decrypt_server_island_props(&ring_v1, "card", &tok_from_ring, 4096).unwrap(), payload);
  assert_eq!(cipher_v1.decrypt_payload_at("card", &tok_from_fn, 4096, 1_700_000_000).unwrap().0, payload);

  // Rotation: v2 decrypts v1 token via fallback, and v2 tokens fail under v1
  assert_eq!(cipher_v2.decrypt_payload_at("card", &tok_from_ring, 4096, 1_700_000_000).unwrap().0, payload);
  let tok_v2 = cipher_v2.encrypt_props("card", payload).unwrap();
  let dec_err = cipher_v1.decrypt_payload_at("card", &tok_v2, 4096, 1_700_000_000).unwrap_err();
  assert!(matches!(dec_err, cordis_ssr::SsrError::Codec(_)), "expected Codec error on wrong key, got: {dec_err:?}");
  assert_eq!(decrypt_server_island_payload_at(&ring_v2, "card", &tok_v2, 4096, 1_700_000_000).unwrap().0, payload);
}

struct Gate {
  ready: AtomicBool,
  waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl Gate {
  fn new() -> Arc<Self> {
    Arc::new(Self { ready: AtomicBool::new(false), waker: std::sync::Mutex::new(None) })
  }
  fn open(&self) {
    self.ready.store(true, Ordering::Release);
    if let Some(w) = self.waker.lock().unwrap().take() {
      w.wake();
    }
  }
}

struct GateFut(Arc<Gate>, usize);

impl Future for GateFut {
  type Output = Html;
  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if self.0.ready.load(Ordering::Acquire) {
      Poll::Ready(h("li").text(format!("item-{}", self.1)))
    } else {
      *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
      if self.0.ready.load(Ordering::Acquire) { Poll::Ready(h("li").text(format!("item-{}", self.1))) } else { Poll::Pending }
    }
  }
}

#[tokio::test]
async fn suspense_list_large_reverse_resolution_preserves_exact_forwards_order() {
  let n = 64usize;
  let gates: Vec<Arc<Gate>> = (0..n).map(|_| Gate::new()).collect();
  let items: Vec<Html> = gates.iter().enumerate().map(|(i, g)| suspense(h("span").text("..."), GateFut(Arc::clone(g), i))).collect();
  let page = h("ul").child(suspense_list(RevealOrder::Forwards, None, items));

  let driver = tokio::spawn(async move {
    tokio::task::yield_now().await;
    for g in gates.into_iter().rev() {
      g.open();
      tokio::task::yield_now().await;
    }
  });

  let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
  let mut stream = render_stream_with_options(page, opts);
  let mut full = String::new();
  while let Some(chunk) = stream.next().await {
    full.push_str(&chunk.unwrap());
  }
  driver.await.unwrap();

  let mut prev_pos = 0usize;
  for i in 0..n {
    let needle = format!("<li>item-{i}</li>");
    let pos = full.find(&needle).unwrap_or_else(|| panic!("missing {needle}"));
    assert!(pos >= prev_pos, "item-{i} emitted out of Forwards order");
    prev_pos = pos;
  }
}

#[tokio::test]
async fn action_form_data_cap_redirect_hardening_dynamic_limits_and_opaque_decode_errors() {
  use cordis_ssr::DEFAULT_MAX_FORM_FIELDS;

  // 1. FormData::try_parse enforces field-count cap; FormData::parse caps and uses indexed O(1) lookup (>8 fields).
  let over_cap_body = (0..=DEFAULT_MAX_FORM_FIELDS).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("&");
  let cap_err = FormData::try_parse(over_cap_body.as_bytes(), DEFAULT_MAX_FORM_FIELDS).unwrap_err();
  assert_eq!(cap_err.status, 400);
  assert_eq!(cap_err.code.as_deref(), Some("BAD_REQUEST"));
  assert!(cap_err.message.contains("too many form fields"));

  let capped = FormData::parse(over_cap_body.as_bytes());
  assert_eq!(capped.len(), DEFAULT_MAX_FORM_FIELDS);
  assert_eq!(capped.get("k0"), Some("v0"));
  assert_eq!(capped.get(&format!("k{}", DEFAULT_MAX_FORM_FIELDS - 1)), Some(format!("v{}", DEFAULT_MAX_FORM_FIELDS - 1).as_str()));
  assert_eq!(capped.get(&format!("k{DEFAULT_MAX_FORM_FIELDS}")), None);

  let dup_body = (0..20).map(|i| format!("f{i}=val{i}")).chain(["f3=second".to_owned()]).collect::<Vec<_>>().join("&");
  let form = FormData::try_parse(dup_body.as_bytes(), DEFAULT_MAX_FORM_FIELDS).unwrap();
  assert_eq!(form.get("f3"), Some("val3"));
  assert_eq!(form.get_all("f3").collect::<Vec<_>>(), vec!["val3", "second"]);
  assert_eq!(form.get("f19"), Some("val19"));
  assert_eq!(form.get("missing"), None);
  assert!(form.byte_len() > 0);

  // 2. ActionOutcome::redirect_with_status rejects unsafe schemes, protocol-relative, backslash, and CRLF locations.
  for bad_loc in ["javascript:alert(1)", "data:text/html,<h1>x</h1>", "vbscript:msgbox(1)", "//evil.example/steal", "/\\evil.example", "/ok\r\nX-Inject: 1"] {
    let err = match ActionOutcome::redirect_with_status(307, bad_loc) {
      Err(e) => e,
      Ok(_) => panic!("unsafe redirect {bad_loc:?} must be rejected"),
    };
    assert_eq!(err.status, 400);
    assert_eq!(err.code.as_deref(), Some("BAD_REQUEST"));
    assert!(err.message.contains("redirect"));
  }
  for safe_loc in ["/dashboard?tab=1", "https://example.com/callback"] {
    match ActionOutcome::redirect_with_status(302, safe_loc) {
      Ok(ActionOutcome::Redirect { location, status }) => {
        assert_eq!(location, safe_loc);
        assert_eq!(status, 302);
      }
      _ => panic!("expected Ok(ActionOutcome::Redirect) for {safe_loc}"),
    }
  }

  // 3. ActionRegistry::dispatch enforces max_body_bytes dynamically on Form, JSON, and Postcard
  //    (even when with_max_body_bytes is called AFTER register_postcard).
  #[derive(serde::Serialize, serde::Deserialize)]
  struct Payload {
    msg: String,
  }

  let reg = ActionRegistry::new()
    .register_form("form_act", |f| async move { Ok(ActionResponse::data(f.get("a").unwrap_or("").as_bytes().to_vec())) })
    .unwrap()
    .register_json::<Payload, _, _, _>("json_act", |p| async move { Ok(ActionResponse::data(p.msg.into_bytes())) })
    .unwrap()
    .register_postcard::<Payload, _, _, _>("pc_act", |p| async move { Ok(ActionResponse::data(p.msg.into_bytes())) })
    .unwrap()
    .with_max_body_bytes(32);

  let big_form = FormData::parse(format!("a={}", "x".repeat(64)).as_bytes());
  let Err(err_form) = reg.dispatch("form_act", ActionPayload::Form(big_form)).await else {
    panic!("expected form 413");
  };
  assert_eq!((err_form.status, err_form.code.as_deref()), (413, Some("PAYLOAD_TOO_LARGE")));

  let big_json = format!(r#"{{"msg":"{}"}}"#, "y".repeat(64));
  let Err(err_json) = reg.dispatch("json_act", ActionPayload::Json(big_json.as_bytes())).await else {
    panic!("expected json 413");
  };
  assert_eq!((err_json.status, err_json.code.as_deref()), (413, Some("PAYLOAD_TOO_LARGE")));

  let big_pc = postcard::to_allocvec(&Payload { msg: "z".repeat(64) }).unwrap();
  let Err(err_pc) = reg.dispatch("pc_act", ActionPayload::Postcard(&big_pc)).await else {
    panic!("expected postcard 413");
  };
  assert_eq!((err_pc.status, err_pc.code.as_deref()), (413, Some("PAYLOAD_TOO_LARGE")));

  // Small valid payloads still succeed.
  let small_pc = postcard::to_allocvec(&Payload { msg: "ok".into() }).unwrap();
  assert!(reg.dispatch("json_act", ActionPayload::Json(br#"{"msg":"ok"}"#)).await.is_ok());
  assert!(reg.dispatch("pc_act", ActionPayload::Postcard(&small_pc)).await.is_ok());

  // 4. Decode errors are opaque and do not leak internal serde_json/postcard parser details.
  let Err(bad_json) = reg.dispatch("json_act", ActionPayload::Json(b"{not-valid")).await else {
    panic!("expected invalid json 400");
  };
  assert_eq!(bad_json.status, 400);
  assert_eq!(bad_json.message, "invalid JSON action payload");

  let Err(bad_pc) = reg.dispatch("pc_act", ActionPayload::Postcard(&[0xff, 0xff, 0xff])).await else {
    panic!("expected invalid postcard 400");
  };
  assert_eq!(bad_pc.status, 400);
  assert_eq!(bad_pc.message, "invalid postcard action payload");
}
