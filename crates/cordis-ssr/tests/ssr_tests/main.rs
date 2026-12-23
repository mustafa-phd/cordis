use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use futures_util::FutureExt;

use cordis_ssr::{Html, render_to_string};

mod escape_and_sanitize;
mod head_meta_and_codec;
mod islands;
#[cfg(not(target_arch = "wasm32"))]
mod streaming;

fn render_sync(html: Html) -> String {
  render_to_string(html).now_or_never().expect("synchronous tree must resolve immediately")
}

#[derive(Clone, Default)]
struct Gate {
  state: Arc<Mutex<(bool, Vec<Waker>)>>,
}

impl Gate {
  fn new() -> Self {
    Self::default()
  }

  fn open(&self) {
    let mut guard = self.state.lock().expect("gate lock");
    guard.0 = true;
    for waker in guard.1.drain(..) {
      waker.wake();
    }
  }

  fn wait(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
    let state = Arc::clone(&self.state);
    std::future::poll_fn(move |cx| {
      let mut guard = state.lock().expect("gate lock");
      if guard.0 {
        Poll::Ready(())
      } else {
        if !guard.1.iter().any(|w| w.will_wake(cx.waker())) {
          guard.1.push(cx.waker().clone());
        }
        Poll::Pending
      }
    })
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn make_gate() -> (impl FnOnce() + Send + 'static, impl Future<Output = ()> + Send + 'static) {
  let gate = Gate::new();
  let wait = gate.wait();
  (move || gate.open(), wait)
}

#[cfg(not(target_arch = "wasm32"))]
fn opts(mode: cordis_ssr::StreamingMode, err: cordis_ssr::ErrorMode, boundary: Option<std::time::Duration>, render: Option<std::time::Duration>) -> cordis_ssr::RenderOptions {
  cordis_ssr::RenderOptions { streaming_mode: mode, error_mode: err, boundary_timeout: boundary, render_timeout: render, ..cordis_ssr::RenderOptions::default() }
}

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
async fn collect_slot(node: Html) -> String {
  use futures_util::StreamExt;
  let page = cordis_ssr::document("en", cordis_ssr::h("head"), cordis_ssr::h("body").child(cordis_ssr::suspense("loading", async move { node })));
  let mut stream = cordis_ssr::render_stream(page);
  let _shell = stream.next().await.expect("shell").expect("shell ok");
  let chunk = stream.next().await.expect("slot").expect("slot ok");
  assert!(stream.next().await.is_none());
  chunk
}

#[cfg(not(target_arch = "wasm32"))]
fn assert_js_free_in_order_html(html: &str) {
  assert!(!html.contains("<script"), "unexpected <script> in {html}");
  assert!(!html.contains("$cordisRC"), "unexpected $cordisRC in {html}");
  assert!(!html.contains("<template id=\"cordis-"), "unexpected cordis <template> in {html}");
}
