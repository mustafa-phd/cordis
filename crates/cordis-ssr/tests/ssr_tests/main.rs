use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::task::{Poll, Waker};

use futures_util::FutureExt;

use cordis_ssr::{Html, document, h, render_to_string};

mod escape_and_sanitize;
mod render_and_streaming;

fn render_sync(html: Html) -> String {
  render_to_string(html).now_or_never().expect("synchronous tree must resolve immediately")
}

fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
  h("meta").attr("name", name).attr("content", content)
}

fn link(rel: impl Into<Cow<'static, str>>, href: impl Into<Cow<'static, str>>) -> Html {
  h("link").attr("rel", rel).attr("href", href)
}

fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
  link("stylesheet", href)
}

fn doc(head: impl IntoIterator<Item = impl Into<Html>>, body: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  document("en", h("head").children(head), h("body").children(body))
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
struct Gate(Arc<Mutex<(bool, Vec<Waker>)>>);

#[cfg(not(target_arch = "wasm32"))]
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
fn in_order_opts(err: cordis_ssr::ErrorMode) -> cordis_ssr::RenderOptions {
  opts(cordis_ssr::StreamingMode::InOrder, err, None, None)
}

#[cfg(not(target_arch = "wasm32"))]
async fn next_ok(stream: &mut cordis_ssr::HtmlStream) -> String {
  use futures_util::StreamExt;
  stream.next().await.expect("chunk").expect("chunk ok")
}

#[cfg(not(target_arch = "wasm32"))]
async fn next_err(stream: &mut cordis_ssr::HtmlStream) -> cordis_ssr::SsrError {
  use futures_util::StreamExt;
  stream.next().await.expect("err item").expect_err("expected err")
}

#[cfg(not(target_arch = "wasm32"))]
async fn drain_stream(stream: &mut cordis_ssr::HtmlStream, out: &mut String) {
  use futures_util::StreamExt;
  while let Some(item) = stream.next().await {
    out.push_str(&item.expect("stream chunk ok"));
  }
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
async fn collect_stream_str(html: Html, options: Option<cordis_ssr::RenderOptions>) -> String {
  collect_stream(html, options).await.concat()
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
  let page = doc(Vec::<Html>::new(), [cordis_ssr::suspense("loading", async move { node })]);
  let mut stream = cordis_ssr::render_stream(page);
  let _shell = next_ok(&mut stream).await;
  let chunk = next_ok(&mut stream).await;
  assert!(stream.next().await.is_none());
  chunk
}

#[cfg(not(target_arch = "wasm32"))]
fn slot_template_body(chunk: &str) -> &str {
  chunk
    .strip_prefix("<template id=\"cordis-c-0\" data-cordis-c=\"0\">")
    .and_then(|s| s.strip_suffix("</template><script>$cordisRC(0)</script></body></html>"))
    .expect("valid suspense slot template wrapper")
}

#[cfg(not(target_arch = "wasm32"))]
fn assert_js_free_in_order_html(html: &str) {
  for forbidden in ["<script", "$cordisRC", "<template id=\"cordis-"] {
    assert!(!html.contains(forbidden), "unexpected {forbidden} in {html}");
  }
}
