use std::borrow::Cow;

use cordis_ssr::*;

use super::render_sync;
#[cfg(not(target_arch = "wasm32"))]
use super::{collect_stream, make_gate};

const RUNTIME_MARKER: &str = "customElements.define('cordis-island'";

fn make_island(name: &'static str, directive: Option<ClientDirective>) -> Html {
  Html::Island(Cow::Borrowed(name), vec![1, 2, 3], directive, Box::new(h("span").text(name)))
}

#[test]
fn island_runtime_contract_and_all_five_directives() {
  let page = document(
    "en",
    h("head").child(h("title").text("Islands")),
    h("body")
      .child(make_island("LoadIsland", Some(ClientDirective::Load)))
      .child(make_island("IdleIsland", Some(ClientDirective::Idle)))
      .child(make_island("VisibleIsland", Some(ClientDirective::Visible)))
      .child(make_island("MediaIsland", Some(ClientDirective::Media(Cow::Borrowed("(min-width: 768px)")))))
      .child(make_island("OnlyIsland", Some(ClientDirective::Only(Some(Cow::Borrowed("wasm"))))))
      .child(make_island("OnlyNoHint", Some(ClientDirective::Only(None))))
      .child(make_island("DefaultIsland", None)),
  );

  let html = render_sync(page);

  // Runtime emitted exactly once and positioned before </body></html>.
  assert_eq!(html.matches(RUNTIME_MARKER).count(), 1);
  let script_pos = html.find(RUNTIME_MARKER).expect("island runtime");
  let close_pos = html.find("</body></html>").expect("closing tail");
  assert!(script_pos < close_pos);

  // Directive attribute parity for all five ClientDirective variants.
  for attr_fragment in [
    "data-cordis-island=\"LoadIsland\" data-cordis-client=\"load\"", "data-cordis-island=\"IdleIsland\" data-cordis-client=\"idle\"",
    "data-cordis-island=\"VisibleIsland\" data-cordis-client=\"visible\"", "data-cordis-island=\"MediaIsland\" data-cordis-client=\"media\" data-cordis-media=\"(min-width: 768px)\"",
    "data-cordis-island=\"OnlyIsland\" data-cordis-client=\"only\" data-cordis-only=\"wasm\"", "data-cordis-island=\"OnlyNoHint\" data-cordis-client=\"only\" data-cordis-props=",
    "data-cordis-island=\"DefaultIsland\" data-cordis-props=",
  ] {
    assert!(html.contains(attr_fragment), "missing attribute fragment: {attr_fragment}");
  }

  // Runtime JS contract checks (duplicate guard, self-removal, O(1) registry, base64, all directives, cleanup).
  for needle in [
    "if(!customElements.get('cordis-island'))", "document.currentScript&&document.currentScript.remove()", "window.$cordisIslands", "atob(", "new Uint8Array(", "requestIdleCallback",
    "cancelIdleCallback", "setTimeout", "clearTimeout", "IntersectionObserver", "disconnect()", "matchMedia", "removeEventListener", "disconnectedCallback()", "data-cordis-island",
    "data-cordis-client", "data-cordis-media", "data-cordis-only", "data-cordis-props",
  ] {
    assert!(html.contains(needle), "missing runtime contract piece: {needle}");
  }
}

#[test]
fn static_page_omits_island_runtime_completely() {
  let page = document("en", h("head").child(h("title").text("Static")), h("body").child(h("p").text("No islands here")));
  let html = render_sync(page);
  assert_eq!(html, "<!doctype html><html lang=\"en\"><head><title>Static</title></head><body><p>No islands here</p></body></html>");
  assert!(!html.contains("<script"));
  assert!(!html.contains(RUNTIME_MARKER));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn island_runtime_emitted_once_with_escaped_csp_nonce_across_all_modes() {
  let make_page =
    || document("en", h("head").child(h("title").text("Nonce")), h("body").child(make_island("First", Some(ClientDirective::Load))).child(make_island("Second", Some(ClientDirective::Visible))));
  let nonce = "n\"1<2>&'3";
  let expected_open = "<script nonce=\"n&quot;1&lt;2&gt;&amp;&#39;3\">if(!customElements.get('cordis-island'))";

  // Sync / buffered render_to_string_with_options
  let sync_html = render_to_string_with_options(make_page(), &RenderOptions::new().with_nonce(nonce)).await.expect("sync ok");
  assert_eq!(sync_html.matches(RUNTIME_MARKER).count(), 1);
  assert!(sync_html.contains(expected_open));

  // InOrder stream (sync fast path & async path)
  let mut io_opts = RenderOptions::new().with_nonce(nonce);
  io_opts.streaming_mode = StreamingMode::InOrder;
  let io_sync = collect_stream(make_page(), Some(io_opts.clone())).await.concat();
  assert_eq!(io_sync, sync_html);

  let make_async_page = || {
    document(
      "en",
      h("head").child(h("title").text("Async Nonce")),
      h("body").child(make_island("First", Some(ClientDirective::Load))).child(suspense("loading", async { make_island("Second", Some(ClientDirective::Idle)) })),
    )
  };
  let io_async = collect_stream(make_async_page(), Some(io_opts)).await.concat();
  assert_eq!(io_async.matches(RUNTIME_MARKER).count(), 1);
  assert!(io_async.contains(expected_open));

  // OutOfOrder stream (without and with Suspense)
  let ooo_opts = RenderOptions::new().with_nonce(nonce);
  let ooo_no_suspense = collect_stream(make_page(), Some(ooo_opts.clone())).await.concat();
  assert_eq!(ooo_no_suspense, sync_html);

  let ooo_with_suspense_chunks = collect_stream(make_async_page(), Some(ooo_opts)).await;
  assert_eq!(ooo_with_suspense_chunks.len(), 2);
  // Emitted once in the shell (since shell has First), NOT duplicated in the Suspense chunk (which has Second).
  assert_eq!(ooo_with_suspense_chunks[0].matches(RUNTIME_MARKER).count(), 1);
  assert!(ooo_with_suspense_chunks[0].contains(expected_open));
  assert_eq!(ooo_with_suspense_chunks[1].matches(RUNTIME_MARKER).count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn streamed_suspense_only_island_emits_runtime_once() {
  let (open_second, wait_second) = make_gate();
  let make_page = |wait: bool| {
    let wait_second = wait_second;
    document(
      "en",
      h("head").child(h("title").text("Streamed")),
      h("body").child(h("p").text("Static shell")).child(suspense("loading-1", async { make_island("StreamedA", Some(ClientDirective::Load)) })).child(suspense("loading-2", async move {
        if wait {
          wait_second.await;
        }
        make_island("StreamedB", Some(ClientDirective::Media(Cow::Borrowed("(max-width: 600px)"))))
      })),
    )
  };

  // OutOfOrder: shell has NO island runtime; first resolved Suspense chunk emits it right before $cordisRC; second does NOT duplicate it.
  let mut stream = render_stream_with_options(make_page(true), RenderOptions::new().with_nonce("tok-42"));
  use futures_util::StreamExt;
  let shell = stream.next().await.expect("shell").expect("shell ok");
  assert_eq!(shell.matches(RUNTIME_MARKER).count(), 0, "shell without islands must not emit island runtime");
  assert!(shell.contains("window.$cordisRC="));

  let chunk1 = stream.next().await.expect("chunk1").expect("chunk1 ok");
  assert_eq!(chunk1.matches(RUNTIME_MARKER).count(), 1);
  let rt_pos = chunk1.find("<script nonce=\"tok-42\">if(!customElements.get('cordis-island'))").expect("island runtime with nonce");
  let swap_pos = chunk1.find("<script nonce=\"tok-42\">$cordisRC(0)</script>").expect("swap call");
  assert!(rt_pos < swap_pos, "island runtime should precede $cordisRC so connectedCallback fires on swap");

  open_second();
  let chunk2 = stream.next().await.expect("chunk2").expect("chunk2 ok");
  assert_eq!(chunk2.matches(RUNTIME_MARKER).count(), 0, "second streamed island must not duplicate runtime");
  assert!(chunk2.contains("data-cordis-island=\"StreamedB\""));
  assert!(stream.next().await.is_none());

  // InOrder: runtime emitted once across streamed Suspense boundaries.
  let mut io_opts = RenderOptions::new().with_nonce("tok-io");
  io_opts.streaming_mode = StreamingMode::InOrder;
  let io_page = document(
    "en",
    h("head").child(h("title").text("InOrder Streamed")),
    h("body")
      .child(h("p").text("Prefix"))
      .child(suspense("loading-1", async { make_island("IoA", Some(ClientDirective::Idle)) }))
      .child(suspense("loading-2", async { make_island("IoB", Some(ClientDirective::Only(Some(Cow::Borrowed("js"))))) })),
  );
  let io_html = collect_stream(io_page, Some(io_opts)).await.concat();
  assert_eq!(io_html.matches(RUNTIME_MARKER).count(), 1);
  assert!(io_html.contains("<script nonce=\"tok-io\">if(!customElements.get('cordis-island'))"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn static_streaming_pages_with_suspense_omit_island_runtime() {
  let make_static_suspense =
    || document("en", h("head").child(h("title").text("No Islands")), h("body").child(h("p").text("Header")).child(suspense("loading", async { h("section").text("Loaded") })));

  let ooo = collect_stream(make_static_suspense(), Some(RenderOptions::new())).await.concat();
  assert!(!ooo.contains(RUNTIME_MARKER));

  let mut io_opts = RenderOptions::new();
  io_opts.streaming_mode = StreamingMode::InOrder;
  let io = collect_stream(make_static_suspense(), Some(io_opts)).await.concat();
  assert!(!io.contains("<script"));
  assert!(!io.contains(RUNTIME_MARKER));
}
