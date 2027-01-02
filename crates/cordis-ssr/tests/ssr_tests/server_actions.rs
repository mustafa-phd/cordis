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
  assert!(action_url("https://evil.test", "create_todo").is_err());
  assert!(action_url("/_actions", "../escape").is_err());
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
  assert!(ActionOutcome::redirect("/ok\r\nSet-Cookie: evil=1").is_err());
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
  assert!(cipher_v1.decrypt_payload_at("card", &tok_v2, 4096, 1_700_000_000).is_err());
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
