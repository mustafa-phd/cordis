use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use futures_util::StreamExt;

use super::{Gate, assert_js_free_in_order_html, collect_bytes, collect_slot, collect_stream, make_gate, opts, render_sync};
use cordis_ssr::*;

#[tokio::test]
async fn out_of_order_suspense_streams_fast_before_slow_and_nested() {
  let (open_slow, wait_slow) = make_gate();
  let page = document(
    "en",
    h("head"),
    h("body")
      .child(suspense(h("span").text("loading slow..."), async move {
        wait_slow.await;
        h("p").text("SLOW_CONTENT")
      }))
      .child(suspense(h("span").text("loading fast..."), async { h("p").text("FAST_CONTENT") })),
  );

  let mut stream = render_stream(page);
  let c0 = stream.next().await.expect("shell").expect("chunk");
  let c1 = stream.next().await.expect("fast").expect("chunk");
  open_slow();
  let c2 = stream.next().await.expect("slow").expect("chunk");
  assert!(stream.next().await.is_none());

  assert!(c0.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"));
  assert!(c0.contains("<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"));
  assert!(!c0.contains("<div id=\"cordis-s-") && !c0.ends_with("</body></html>") && c0.ends_with("</script>"));
  for needle in [
    "<script>window.$cordisRC=", "document.getElementById('cordis-c-'+i)", "document.getElementById('cordis-s-'+i)", "s.replaceWith(t.content)", "t.remove()", "preventScroll:true",
    "e.setAttribute('tabindex','-1')", "document.currentScript.remove()",
  ] {
    assert!(c0.contains(needle), "missing {needle}");
  }
  assert!(!c0.contains("document.querySelector"));
  assert!(c1.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_CONTENT</p></template>") && c1.contains("<script>$cordisRC(1)</script>"));
  assert!(c2.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_CONTENT</p></template>") && c2.contains("<script>$cordisRC(0)</script>") && c2.ends_with("</body></html>"));

  // Nested suspense in stream and buffered string
  let (open_inner, wait_inner) = make_gate();
  let stream_tree = h("main").child(suspense("outer-fallback", async move {
    h("section").child("outer-ready:").child(suspense("inner-fallback", async move {
      wait_inner.await;
      h("b").text("inner-ready")
    }))
  }));
  let mut ns = render_stream(stream_tree);
  let n0 = ns.next().await.unwrap().unwrap();
  let n1 = ns.next().await.unwrap().unwrap();
  open_inner();
  let n2 = ns.next().await.unwrap().unwrap();
  assert!(ns.next().await.is_none());
  assert!(n0.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>outer-fallback<!--/cordis-s-0-->"));
  assert!(
    n1.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">")
      && n1.contains("outer-ready:")
      && n1.contains("<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template>inner-fallback<!--/cordis-s-1-->")
  );
  assert!(n2.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner-ready</b></template>"));

  let string_tree = h("main").child(suspense("outer-fallback", async {
    h("section").child("outer-ready:").child(suspense("inner-fallback", async {
      tokio::task::yield_now().await;
      h("b").text("inner-ready")
    }))
  }));
  let full = render_to_string(string_tree).await;
  assert_eq!(full, "<main><section>outer-ready:<b>inner-ready</b></section></main>");
  assert!(!full.contains("cordis-s-"));
}

#[tokio::test]
async fn sibling_and_nested_suspense_strict_order_and_depth_40() {
  let (open_f1, wait_f1) = make_gate();
  let tree = h("div")
    .child(suspense("f1", async move {
      wait_f1.await;
      h("span").text("first")
    }))
    .child("-")
    .child(suspense("f2", async move {
      h("span").child("second:").child(suspense("f2b", async move {
        open_f1();
        h("em").text("nested")
      }))
    }));
  assert_eq!(render_to_string(tree).await, "<div><span>first</span>-<span>second:<em>nested</em></span></div>");

  let (open_err, wait_err) = make_gate();
  let ordered_strict = h("div")
    .child(try_suspense("a", async move {
      wait_err.await;
      Err::<Html, _>("first-in-tree")
    }))
    .child(try_suspense("b", async move {
      open_err();
      Err::<Html, _>("second-in-tree")
    }));
  assert_eq!(render_to_string_with_options(ordered_strict, &RenderOptions::new().with_error_mode(ErrorMode::Strict)).await.unwrap_err(), SsrError::Deferred("first-in-tree".to_owned()));

  // Depth-40 nested suspense wave order
  const DEPTH: usize = 40;
  fn build_nested(depth: usize) -> Html {
    if depth == 0 {
      return fragment([Html::Head(vec![h("meta").attr("name", "depth").attr("content", "40")]), h("em").text("leaf")]);
    }
    fragment([Html::Text(format!("[open-{depth}]").into()), suspense(format!("fb-{depth}"), async move { build_nested(depth - 1) }), Html::Text(format!("[close-{depth}]").into())])
  }
  let mut expected = String::from("<!doctype html><html lang=\"en\"><head><title>Deep</title><meta name=\"depth\" content=\"40\"></head><body>");
  for d in (1..=DEPTH).rev() {
    expected.push_str(&format!("[open-{d}]"));
  }
  expected.push_str("<em>leaf</em>");
  for d in 1..=DEPTH {
    expected.push_str(&format!("[close-{d}]"));
  }
  expected.push_str("</body></html>");
  assert_eq!(render_to_string(document("en", h("head").child(h("title").text("Deep")), h("body").child(build_nested(DEPTH)))).await, expected);
}

#[tokio::test]
async fn error_boundary_and_timeout_modes_for_buffered_and_out_of_order() {
  let make_failing = || h("div").child(try_suspense("loading...", async { Err::<Html, _>("db timeout") })).child(suspense("loading ok...", async { h("span").text("OK") }));

  let joined = collect_stream(make_failing(), Some(RenderOptions::new().with_error_mode(ErrorMode::Fallback))).await.concat();
  assert!(joined.contains(FALLBACK) && joined.contains("<span>OK</span>"));
  assert_eq!(render_to_string(make_failing()).await, format!("<div>{FALLBACK}<span>OK</span></div>"));
  assert_eq!(render_to_string_with_options(make_failing(), &RenderOptions::new().with_error_mode(ErrorMode::Strict)).await, Err(SsrError::Deferred("db timeout".to_owned())));

  let strict_doc = document("en", h("head"), h("body").child(try_suspense("wait-fail", async { Err::<Html, _>("boom") })).child(suspense("wait-slow", async { std::future::pending::<Html>().await })));
  let mut strict_stream = render_stream_with_options(strict_doc, RenderOptions::new().with_error_mode(ErrorMode::Strict));
  assert!(!strict_stream.next().await.unwrap().unwrap().ends_with("</body></html>"));
  let terminal = strict_stream.next().await.unwrap().unwrap();
  assert!(
    terminal.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">")
      && terminal.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\">")
      && terminal.contains(FALLBACK)
      && terminal.ends_with("</body></html>")
  );
  assert_eq!(strict_stream.next().await.unwrap().unwrap_err(), SsrError::Deferred("boom".to_owned()));
  assert!(strict_stream.next().await.is_none());

  // Stalled suspense timeouts in buffered & out-of-order streaming modes
  let make_stalled = || document("en", h("head"), h("body").child(suspense("loading...", async { std::future::pending::<Html>().await })));
  let buffered_fb =
    render_to_string_with_options(make_stalled(), &opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)))).await.expect("fb ok");
  assert!(buffered_fb.contains(FALLBACK));
  assert!(matches!(
    render_to_string_with_options(make_stalled(), &opts(StreamingMode::OutOfOrder, ErrorMode::Strict, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)))).await,
    Err(SsrError::Timeout(_))
  ));

  let fb_joined = collect_stream(make_stalled(), Some(opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_secs(10)), Some(Duration::from_millis(30))))).await.concat();
  assert!(fb_joined.contains(FALLBACK) && fb_joined.ends_with("</body></html>"));

  let mut stream_strict = render_stream_with_options(make_stalled(), opts(StreamingMode::OutOfOrder, ErrorMode::Strict, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))));
  let _shell = stream_strict.next().await.unwrap().unwrap();
  let terminal = stream_strict.next().await.unwrap().unwrap();
  assert!(terminal.contains(FALLBACK) && terminal.ends_with("</body></html>"));
  assert!(matches!(stream_strict.next().await.unwrap().unwrap_err(), SsrError::Timeout(_)));
  assert!(stream_strict.next().await.is_none());
}

#[tokio::test]
async fn accessible_runtime_csp_nonce_byte_stream_html5_markers_and_64_wave_stress() {
  // Accessible live region & focus preservation runtime contract
  let page = fragment([
    h("section").child(suspense(h("button").text("Cancel loading"), async { h("a").attr("href", "/details").text("View details") })),
    h("section").child(try_suspense(h("p").text("Fetching report..."), async { Err::<Html, _>("upstream unavailable") })),
  ]);
  let chunks = collect_stream(page, None).await;
  assert_eq!(chunks.len(), 3);
  assert!(chunks[0].contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><button>Cancel loading</button><!--/cordis-s-0-->"));
  assert!(chunks[0].contains("<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><p>Fetching report...</p><!--/cordis-s-1-->"));
  assert!(!chunks[0].contains("<div id=\"cordis-s-") && !chunks[0].contains("document.querySelector"));
  for needle in [
    "document.getElementById('cordis-c-'+i)", "document.getElementById('cordis-s-'+i)", "n.nodeType===8&&n.nodeValue===end", "s.replaceWith(t.content)", "t.remove()", "aria-live','polite'",
    "role','status'", "a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])",
    "e.focus({preventScroll:true})", "e.setAttribute('tabindex','-1')",
  ] {
    assert!(chunks[0].contains(needle), "missing runtime contract: {needle}");
  }
  let tail = chunks[1..].concat();
  assert!(tail.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><a href=\"/details\">View details</a></template>"));
  assert!(tail.contains(&format!("<template id=\"cordis-c-1\" data-cordis-c=\"1\">{FALLBACK}</template>")) && tail.contains("<section role=\"alert\">"));

  // CSP nonce on all swap scripts
  let nonce_chunks = collect_stream(h("div").child(suspense("wait", async { h("p").text("done") })), Some(RenderOptions::new().with_nonce("abc\"123"))).await;
  assert_eq!(nonce_chunks.len(), 2);
  assert!(nonce_chunks[0].contains("<script nonce=\"abc&quot;123\">window.$cordisRC=") && nonce_chunks[0].ends_with("</script>"));
  assert!(nonce_chunks[1].contains("<script nonce=\"abc&quot;123\">$cordisRC(0)</script>"));
  assert!(!nonce_chunks.concat().contains("<@/script>"));

  // BoxByteStream compatibility & static omits runtime
  let byte_html = collect_bytes(h("div").child(suspense("wait", async { h("em").text("hi") })), RenderOptions::new()).await;
  assert!(byte_html.contains("<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>wait<!--/cordis-s-0-->") && byte_html.contains("<em>hi</em>"));
  assert_eq!(collect_stream(h("p").text("static only"), None).await, vec!["<p>static only</p>"]);

  // HTML5 table/list/p/grid markers
  let html5_page = h("main")
    .child(h("table").child(h("tbody").child(suspense(h("tr").child(h("td").text("loading row")), async { h("tr").child(h("td").text("ready row")) }))))
    .child(h("ul").child(suspense(h("li").text("loading item"), async { h("li").text("ready item") })))
    .child(h("p").child(suspense(h("span").text("..."), async { h("strong").text("inline") })))
    .child(h("div").attr("class", "grid").child(suspense(h("article").text("card skeleton"), async { h("article").text("card ready") })));
  let shell = &collect_stream(html5_page, None).await[0];
  assert!(shell.contains("<tbody><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><tr><td>loading row</td></tr><!--/cordis-s-0--></tbody>"));
  assert!(shell.contains("<ul><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><li>loading item</li><!--/cordis-s-1--></ul>"));
  assert!(shell.contains("<p><template id=\"cordis-s-2\" data-cordis-s=\"2\"></template><span>...</span><!--/cordis-s-2--></p>"));
  assert!(shell.contains("<div class=\"grid\"><template id=\"cordis-s-3\" data-cordis-s=\"3\"></template><article>card skeleton</article><!--/cordis-s-3--></div>"));
  assert!(!shell.contains("<div id=\"cordis-s-"));

  // 64 boundaries across 7 deterministic waves
  let wave_gates: Vec<Gate> = (0..7).map(|_| Gate::new()).collect();
  let mut wave_counts = [0usize; 7];
  let mut container = h("div");
  for idx in 0..64u64 {
    let wave = ((64 - idx) % 7) as usize;
    wave_counts[wave] += 1;
    let wait_wave = wave_gates[wave].wait();
    container = container.child(try_suspense(format!("f-{idx}"), async move {
      wait_wave.await;
      if idx % 11 == 0 { Err::<Html, _>(format!("boom-{idx}")) } else { Ok(h("span").text(format!("ok-{idx}"))) }
    }));
  }
  let mut many_chunks = Vec::new();
  let mut many_stream = render_stream(container);
  many_chunks.push(many_stream.next().await.unwrap().unwrap());
  for (wave, &count) in wave_counts.iter().enumerate() {
    wave_gates[wave].open();
    for _ in 0..count {
      many_chunks.push(many_stream.next().await.unwrap().unwrap());
    }
  }
  assert!(many_stream.next().await.is_none());
  let joined = many_chunks.concat();
  for idx in 0..64u64 {
    if idx % 11 == 0 {
      assert!(joined.contains(FALLBACK));
    } else {
      assert!(joined.contains(&format!("<span>ok-{idx}</span>")));
    }
  }
}

#[tokio::test]
async fn in_order_prefix_document_order_nested_and_byte_stream() {
  assert_eq!(RenderOptions::default().streaming_mode, StreamingMode::OutOfOrder);

  // Static prefix flushes immediately before boundary resolves
  let (open, wait) = make_gate();
  let page = document(
    "en",
    h("head").child(h("title").text("InOrder Prefix")),
    h("body")
      .child(h("header").text("Static Header"))
      .child(suspense(h("span").text("never-shown-loading"), async move {
        wait.await;
        h("main").text("Async Body")
      }))
      .child(h("footer").text("Static Footer")),
  );
  let mut o = RenderOptions::new().with_nonce("ignored-in-order-nonce");
  o.streaming_mode = StreamingMode::InOrder;
  let mut stream = render_stream_with_options(page, o);
  let prefix = stream.next().await.unwrap().unwrap();
  assert_eq!(prefix, "<!doctype html><html lang=\"en\"><head><title>InOrder Prefix</title></head><body><header>Static Header</header>");
  assert!(!prefix.contains("never-shown-loading"));
  open();
  let mut rest = Vec::new();
  while let Some(item) = stream.next().await {
    rest.push(item.unwrap());
  }
  let full = format!("{prefix}{}", rest.concat());
  assert_eq!(
    full,
    "<!doctype html><html lang=\"en\"><head><title>InOrder Prefix</title></head><body><header>Static Header</header><main>Async Body</main><footer>Static Footer</footer></body></html>"
  );
  assert_js_free_in_order_html(&full);

  // Out-of-order sibling completion (2-sibling doc + 3-sibling reverse 3->2->1) emits document order
  let (open_first, wait_first) = make_gate();
  let (open_second, wait_second) = make_gate();
  open_second();
  let two_sib = document(
    "en",
    h("head"),
    h("body")
      .child(suspense("fb-1", async move {
        wait_first.await;
        h("p").text("FIRST")
      }))
      .child(suspense("fb-2", async move {
        wait_second.await;
        h("p").text("SECOND")
      })),
  );
  let mut s2 = render_stream_with_options(two_sib, opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None));
  let c0 = s2.next().await.unwrap().unwrap();
  assert_eq!(c0, "<!doctype html><html lang=\"en\"><head></head><body>");
  open_first();
  let mut chunks2 = vec![c0];
  while let Some(item) = s2.next().await {
    chunks2.push(item.unwrap());
  }
  let full2 = chunks2.concat();
  assert_eq!(full2, "<!doctype html><html lang=\"en\"><head></head><body><p>FIRST</p><p>SECOND</p></body></html>");
  assert_js_free_in_order_html(&full2);

  let (open_1, wait_1) = make_gate();
  let (open_2, wait_2) = make_gate();
  let (open_3, wait_3) = make_gate();
  let three_sib = h("div")
    .child(suspense("fb-1", async move {
      wait_1.await;
      h("p").text("one")
    }))
    .child("-")
    .child(suspense("fb-2", async move {
      wait_2.await;
      h("p").text("two")
    }))
    .child("-")
    .child(suspense("fb-3", async move {
      wait_3.await;
      h("p").text("three")
    }));
  let mut s3 = render_stream_with_options(three_sib, opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None));
  assert_eq!(s3.next().await.unwrap().unwrap(), "<div>");
  open_3();
  open_2();
  open_1();
  let mut chunks3 = vec!["<div>".to_owned()];
  while let Some(item) = s3.next().await {
    chunks3.push(item.unwrap());
  }
  let full3 = chunks3.concat();
  assert_eq!(full3, "<div><p>one</p>-<p>two</p>-<p>three</p></div>");
  assert_js_free_in_order_html(&full3);

  // Nested suspense in string stream and BoxByteStream
  let make_nested = || {
    let inner_gate = Gate::new();
    let wait_inner = inner_gate.wait();
    let tree = h("main").child(suspense("outer-fb", async move {
      h("section").child("outer:").child(suspense("inner-fb", async move {
        wait_inner.await;
        h("strong").text("inner")
      }))
    }));
    (inner_gate, tree)
  };
  let expected = "<main><section>outer:<strong>inner</strong></section></main>";
  let io = opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None);

  let (str_gate, str_tree) = make_nested();
  let mut str_stream = render_stream_with_options(str_tree, io.clone());
  let mut str_chunks = vec![str_stream.next().await.unwrap().unwrap(), str_stream.next().await.unwrap().unwrap()];
  str_gate.open();
  while let Some(item) = str_stream.next().await {
    let chunk = item.unwrap();
    assert!(!chunk.is_empty());
    str_chunks.push(chunk);
  }
  assert_eq!(str_chunks, vec!["<main>", "<section>outer:", "<strong>inner</strong></section></main>"]);
  assert_js_free_in_order_html(&str_chunks.concat());

  let (boxed_gate, boxed_tree) = make_nested();
  let mut boxed: BoxByteStream<String> = into_box_byte_stream(boxed_tree, io, |e| e.to_string());
  let mut boxed_bytes = Vec::new();
  boxed_bytes.extend_from_slice(&boxed.next().await.unwrap().unwrap());
  boxed_bytes.extend_from_slice(&boxed.next().await.unwrap().unwrap());
  boxed_gate.open();
  while let Some(item) = boxed.next().await {
    boxed_bytes.extend_from_slice(&item.unwrap());
  }
  let boxed_full = String::from_utf8(boxed_bytes).expect("valid utf8");
  assert_eq!(boxed_full, expected);
  assert_js_free_in_order_html(&boxed_full);
}

#[tokio::test]
async fn in_order_concurrent_siblings_nested_siblings_and_deferred_head() {
  // Sibling boundaries polled concurrently (would deadlock if serialized)
  let (mark_second_polled, wait_second_polled) = make_gate();
  let (mark_first_done, wait_first_done) = make_gate();
  let conc_page = document(
    "en",
    h("head").child(h("title").text("Concurrent InOrder")),
    h("body")
      .child(h("header").text("Prefix"))
      .child(suspense("fb-1", async move {
        wait_second_polled.await;
        mark_first_done();
        h("section").text("FIRST")
      }))
      .child(h("span").text("|"))
      .child(suspense("fb-2", async move {
        mark_second_polled();
        wait_first_done.await;
        h("section").text("SECOND")
      }))
      .child(h("footer").text("Suffix")),
  );
  let mut stream = render_stream_with_options(conc_page, opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_secs(2)), Some(Duration::from_secs(2))));
  let prefix = stream.next().await.unwrap().unwrap();
  assert_eq!(prefix, "<!doctype html><html lang=\"en\"><head><title>Concurrent InOrder</title></head><body><header>Prefix</header>");
  let mut chunks = vec![prefix];
  while let Some(item) = stream.next().await {
    chunks.push(item.unwrap());
  }
  let full = chunks.concat();
  assert_eq!(
    full,
    "<!doctype html><html lang=\"en\"><head><title>Concurrent InOrder</title></head><body><header>Prefix</header><section>FIRST</section><span>|</span><section>SECOND</section><footer>Suffix</footer></body></html>"
  );
  assert_js_free_in_order_html(&full);

  // Nested suspense inside concurrent siblings preserves document order
  let (mark_s2_polled, wait_s2_polled) = make_gate();
  let (mark_s1_inner_polled, wait_s1_inner_polled) = make_gate();
  let (mark_s2_inner_done, wait_s2_inner_done) = make_gate();
  let nested_sib = h("main")
    .child(suspense("fb-s1", async move {
      wait_s2_polled.await;
      h("div").child("s1:").child(suspense("fb-s1-inner", async move {
        mark_s1_inner_polled();
        wait_s2_inner_done.await;
        h("b").text("s1-inner")
      }))
    }))
    .child(suspense("fb-s2", async move {
      mark_s2_polled();
      h("div").child("s2:").child(suspense("fb-s2-inner", async move {
        wait_s1_inner_polled.await;
        mark_s2_inner_done();
        h("i").text("s2-inner")
      }))
    }));
  let nested_full = collect_stream(nested_sib, Some(opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_secs(2)), Some(Duration::from_secs(2))))).await.concat();
  assert_eq!(nested_full, "<main><div>s1:<b>s1-inner</b></div><div>s2:<i>s2-inner</i></div></main>");
  assert_js_free_in_order_html(&nested_full);

  // Deferred head after head flushed in InOrder produces no scripts
  let deferred_head_page = document(
    "en",
    h("head").child(h("title").text("Shell Title")),
    h("body").child(Html::Head(vec![h("meta").attr("name", "description").attr("content", "sync-hoisted")])).child(suspense("loading", async {
      fragment([Html::Head(vec![h("title").text("Late Deferred Title"), h("meta").attr("name", "robots").attr("content", "noindex")]), h("article").text("Deferred Content")])
    })),
  );
  let dh_full = collect_stream(deferred_head_page, Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat();
  assert!(dh_full.starts_with("<!doctype html><html lang=\"en\"><head><title>Shell Title</title><meta name=\"description\" content=\"sync-hoisted\"></head><body>"));
  assert!(dh_full.ends_with("<article>Deferred Content</article></body></html>") && !dh_full.contains("Late Deferred Title"));
  assert_js_free_in_order_html(&dh_full);
}

#[tokio::test]
async fn in_order_errors_strict_order_timeouts_and_head_suspense() {
  // ErrorMode::Fallback and ErrorMode::Strict (including document-order error propagation)
  let fb_page = h("div").child(try_suspense("loading-1", async { Err::<Html, _>("primary down") })).child(suspense("loading-3", async { h("span").text("recovered") }));
  let fb_full = collect_stream(fb_page, Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat();
  assert_eq!(fb_full, format!("<div>{FALLBACK}<span>recovered</span></div>"));
  assert_js_free_in_order_html(&fb_full);

  let strict_page = h("div").child(h("p").text("before")).child(try_suspense("loading", async { Err::<Html, _>("strict boom") })).child(h("p").text("after"));
  let mut strict_stream = render_stream_with_options(strict_page, opts(StreamingMode::InOrder, ErrorMode::Strict, None, None));
  assert_eq!(strict_stream.next().await.unwrap().unwrap(), "<div><p>before</p>");
  assert_eq!(strict_stream.next().await.unwrap().unwrap_err(), SsrError::Deferred("strict boom".to_owned()));
  assert!(strict_stream.next().await.is_none());

  let (open_first, wait_first) = make_gate();
  let ordered_err = h("div")
    .child(h("p").text("lead"))
    .child(try_suspense("fb-1", async move {
      wait_first.await;
      Err::<Html, _>("first-error")
    }))
    .child(try_suspense("fb-2", async move {
      open_first();
      Err::<Html, _>("second-error")
    }));
  let mut err_stream = render_stream_with_options(ordered_err, opts(StreamingMode::InOrder, ErrorMode::Strict, None, None));
  assert_eq!(err_stream.next().await.unwrap().unwrap(), "<div><p>lead</p>");
  assert_eq!(err_stream.next().await.unwrap().unwrap_err(), SsrError::Deferred("first-error".to_owned()));
  assert!(err_stream.next().await.is_none());

  // Boundary timeout & cumulative render_timeout
  let stalled_pair = h("div").child(suspense("loading-stalled", async { std::future::pending::<Html>().await })).child(suspense("loading-ok", async { h("span").text("still-ok") }));
  let bt_full = collect_stream(stalled_pair, Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))))).await.concat();
  assert_eq!(bt_full, format!("<div>{FALLBACK}<span>still-ok</span></div>"));
  assert_js_free_in_order_html(&bt_full);

  let mut strict_to = render_stream_with_options(
    h("div").child(suspense("loading", async { std::future::pending::<Html>().await })),
    opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))),
  );
  assert_eq!(strict_to.next().await.unwrap().unwrap(), "<div>");
  assert!(matches!(strict_to.next().await.unwrap().unwrap_err(), SsrError::Timeout(_)));
  assert!(strict_to.next().await.is_none());

  let make_seq = || document("en", h("head"), h("body").child(suspense("f1", async { fragment([h("p").text("b1"), suspense("f2", async { std::future::pending::<Html>().await })]) })));
  let mut seq_strict = render_stream_with_options(make_seq(), opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_secs(10)), Some(Duration::from_millis(15))));
  let mut strict_out = String::new();
  let mut got_timeout = false;
  while let Some(item) = seq_strict.next().await {
    match item {
      Ok(chunk) => strict_out.push_str(&chunk),
      Err(SsrError::Timeout(_)) => {
        got_timeout = true;
        break;
      }
      Err(other) => panic!("unexpected error: {other:?}"),
    }
  }
  assert!(strict_out.contains("<p>b1</p>") && got_timeout);

  let seq_fb = collect_stream(make_seq(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, Some(Duration::from_secs(10)), Some(Duration::from_millis(15))))).await.concat();
  assert!(seq_fb.contains("<p>b1</p>") && seq_fb.contains(FALLBACK) && seq_fb.ends_with("</body></html>"));
  assert_js_free_in_order_html(&seq_fb);

  // Head suspense resolution, errors, and timeouts in InOrder and render_to_string
  let make_head_suspense = || {
    document(
      "en",
      h("head").child(h("meta").attr("charset", "utf-8")).child(suspense(h("title").text("Loading..."), async { h("title").text("Resolved Head Title") })),
      h("body")
        .child(Html::Head(vec![suspense(h("meta").attr("name", "description").attr("content", "loading-desc"), async { h("meta").attr("name", "description").attr("content", "resolved-desc") })]))
        .child(h("main").text("Body")),
    )
  };
  let expected_head = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Resolved Head Title</title><meta name=\"description\" content=\"resolved-desc\"></head><body><main>Body</main></body></html>";
  let buffered = render_to_string_with_options(make_head_suspense(), &RenderOptions::default()).await.expect("buffered head ok");
  assert_eq!(buffered, expected_head);
  assert_eq!(collect_stream(make_head_suspense(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat(), expected_head);

  let make_failing_head = || {
    document(
      "en",
      h("head").child(try_suspense_with_fallback(h("title").text("wait"), Some(h("title").text("Fallback Title")), async { Err::<Html, _>("head-boom") })),
      h("body").child(h("p").text("ok")),
    )
  };
  assert_eq!(
    render_to_string_with_options(make_failing_head(), &RenderOptions::new().with_error_mode(ErrorMode::Fallback)).await.expect("fb head ok"),
    "<!doctype html><html lang=\"en\"><head><title>Fallback Title</title></head><body><p>ok</p></body></html>"
  );
  let strict_io = opts(StreamingMode::InOrder, ErrorMode::Strict, None, None);
  assert_eq!(render_to_string_with_options(make_failing_head(), &strict_io).await.unwrap_err(), SsrError::Deferred("head-boom".to_owned()));
  let mut shs = render_stream_with_options(make_failing_head(), strict_io);
  assert_eq!(shs.next().await.unwrap().unwrap_err(), SsrError::Deferred("head-boom".to_owned()));
  assert!(shs.next().await.is_none());

  let make_stalled_head = || document("en", h("head").child(suspense(h("title").text("wait"), async { std::future::pending::<Html>().await })), h("body").child(h("p").text("body")));
  let to_io = opts(StreamingMode::InOrder, ErrorMode::Strict, Some(Duration::from_millis(20)), None);
  assert!(matches!(render_to_string_with_options(make_stalled_head(), &to_io).await, Err(SsrError::Timeout(_))));
  let mut ths = render_stream_with_options(make_stalled_head(), to_io);
  assert!(matches!(ths.next().await.unwrap().unwrap_err(), SsrError::Timeout(_)));
  assert!(ths.next().await.is_none());
}

#[tokio::test]
async fn custom_and_per_boundary_error_fallbacks_across_modes() {
  // Default fallback & Debug formatting
  let default_opts = RenderOptions::default();
  assert!(default_opts.error_fallback.is_none() && format!("{default_opts:?}").contains("error_fallback: None"));
  let custom_opts = RenderOptions::new().with_error_fallback(|_| "<p>custom</p>".to_owned());
  assert!(custom_opts.clone().error_fallback.is_some() && format!("{custom_opts:?}").contains("error_fallback: Some("));

  let make_failing = || h("div").child(try_suspense("wait", async { Err::<Html, _>("fail") }));
  assert!(collect_stream(make_failing(), Some(RenderOptions::default())).await.concat().contains(FALLBACK));
  assert_eq!(collect_stream(make_failing(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat(), format!("<div>{FALLBACK}</div>"));
  assert_eq!(render_to_string_with_options(make_failing(), &RenderOptions::default()).await.expect("ok"), format!("<div>{FALLBACK}</div>"));

  // Custom error_fallback across OutOfOrder, InOrder, and buffered
  let make_page = || {
    h("div")
      .child(try_suspense("wait-def", async { Err::<Html, _>("db <down>") }))
      .child(suspense("wait-to", async { std::future::pending::<Html>().await }))
      .child(suspense("wait-ok", async { h("span").text("OK") }))
  };
  let make_opts = |mode: StreamingMode, seen: Arc<Mutex<Vec<String>>>| {
    opts(mode, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))).with_error_fallback(move |err| {
      seen.lock().expect("seen lock").push(err.to_string());
      match err {
        SsrError::Deferred(msg) => format!("<div data-err=\"deferred\">{}</div>", escape_text(msg)),
        SsrError::Timeout(_) => "<div data-err=\"timeout\">Timed out</div>".to_owned(),
        SsrError::Codec(_) => "<div data-err=\"codec\">Codec</div>".to_owned(),
      }
    })
  };

  let ooo_seen = Arc::new(Mutex::new(Vec::new()));
  let ooo_html = collect_stream(make_page(), Some(make_opts(StreamingMode::OutOfOrder, Arc::clone(&ooo_seen)))).await.concat();
  assert!(
    ooo_html.contains("<div data-err=\"deferred\">db &lt;down&gt;</div>")
      && ooo_html.contains("<div data-err=\"timeout\">Timed out</div>")
      && ooo_html.contains("<span>OK</span>")
      && !ooo_html.contains(FALLBACK)
  );
  let ooo_errs = ooo_seen.lock().unwrap().clone();
  assert_eq!(ooo_errs.len(), 2);
  assert!(ooo_errs.iter().any(|e| e == "deferred: db <down>") && ooo_errs.iter().any(|e| e.starts_with("timeout: boundary")));

  let io_seen = Arc::new(Mutex::new(Vec::new()));
  let io_html = collect_stream(make_page(), Some(make_opts(StreamingMode::InOrder, Arc::clone(&io_seen)))).await.concat();
  assert_eq!(io_html, "<div><div data-err=\"deferred\">db &lt;down&gt;</div><div data-err=\"timeout\">Timed out</div><span>OK</span></div>");
  assert_js_free_in_order_html(&io_html);
  let io_errs = io_seen.lock().unwrap().clone();
  assert_eq!(io_errs.len(), 2);
  assert_eq!(io_errs[0], "deferred: db <down>");
  assert!(io_errs[1].starts_with("timeout: boundary"));

  let buf_seen = Arc::new(Mutex::new(Vec::new()));
  let buf_html = render_to_string_with_options(make_page(), &make_opts(StreamingMode::OutOfOrder, Arc::clone(&buf_seen))).await.expect("buf ok");
  assert_eq!(buf_html, "<div><div data-err=\"deferred\">db &lt;down&gt;</div><div data-err=\"timeout\">Timed out</div><span>OK</span></div>");
  let buf_errs = buf_seen.lock().unwrap().clone();
  assert_eq!(buf_errs.len(), 2);
  assert_eq!(buf_errs[0], "deferred: db <down>");
  assert!(buf_errs[1].starts_with("timeout: boundary"));

  // Custom error_fallback escapes </template> in OutOfOrder mode
  let xss_chunks = collect_stream(
    h("div").child(try_suspense("wait", async { Err::<Html, _>("xss") })),
    Some(RenderOptions::new().with_error_fallback(|_| "<p>oops</template><script>alert(1)</script></p>".to_owned())),
  )
  .await;
  assert_eq!(xss_chunks.len(), 2);
  assert_eq!(xss_chunks[1], "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>oops&lt;/template><script>alert(1)</script></p></template><script>$cordisRC(0)</script>");

  // Strict mode aborts without invoking error_fallback
  let calls = Arc::new(AtomicUsize::new(0));
  let make_strict_opts = |mode: StreamingMode| {
    let calls = Arc::clone(&calls);
    opts(mode, ErrorMode::Strict, None, None).with_error_fallback(move |_| {
      calls.fetch_add(1, Ordering::SeqCst);
      "<p>must-not-run</p>".to_owned()
    })
  };
  let make_boom = || h("div").child(try_suspense("wait", async { Err::<Html, _>("boom") }));
  let mut ooo_s = render_stream_with_options(make_boom(), make_strict_opts(StreamingMode::OutOfOrder));
  let _shell = ooo_s.next().await.unwrap().unwrap();
  let terminal = ooo_s.next().await.unwrap().unwrap();
  assert!(terminal.contains(FALLBACK) && !terminal.contains("must-not-run"));
  assert_eq!(ooo_s.next().await.unwrap().unwrap_err(), SsrError::Deferred("boom".to_owned()));
  assert!(ooo_s.next().await.is_none());

  let mut io_s = render_stream_with_options(make_boom(), make_strict_opts(StreamingMode::InOrder));
  assert_eq!(io_s.next().await.unwrap().unwrap(), "<div>");
  assert_eq!(io_s.next().await.unwrap().unwrap_err(), SsrError::Deferred("boom".to_owned()));
  assert!(io_s.next().await.is_none());
  assert_eq!(render_to_string_with_options(make_boom(), &make_strict_opts(StreamingMode::OutOfOrder)).await.unwrap_err(), SsrError::Deferred("boom".to_owned()));
  assert_eq!(calls.load(Ordering::SeqCst), 0);

  // Per-boundary error fallback precedence, escaping, and strict mode
  let make_pb_page = || {
    h("div")
      .child(try_suspense_with_fallback("loading-local", Some(raw("<p>local-err</template></p>")), async { Err::<Html, _>("local-fail") }))
      .child(try_suspense_with_fallback("loading-timeout", Some(h("em").text("local-timeout")), async { std::future::pending::<Result<Html, SsrError>>().await }))
      .child(try_suspense("loading-global", async { Err::<Html, _>("global-fail") }))
  };
  let global_calls = Arc::new(AtomicUsize::new(0));
  let gc = Arc::clone(&global_calls);
  let pb_ooo = collect_stream(
    make_pb_page(),
    Some(opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))).with_error_fallback(move |_| {
      gc.fetch_add(1, Ordering::SeqCst);
      "<span>global-fb</span>".to_owned()
    })),
  )
  .await
  .concat();
  assert!(
    pb_ooo.contains("loading-local")
      && pb_ooo.contains("<p>local-err&lt;/template></p>")
      && pb_ooo.contains("<em>local-timeout</em>")
      && pb_ooo.contains("<span>global-fb</span>")
      && !pb_ooo.contains(FALLBACK)
  );
  assert_eq!(global_calls.load(Ordering::SeqCst), 1);

  let io_calls = Arc::new(AtomicUsize::new(0));
  let ic = Arc::clone(&io_calls);
  let pb_io = collect_stream(
    make_pb_page(),
    Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5))).with_error_fallback(move |_| {
      ic.fetch_add(1, Ordering::SeqCst);
      "<span>global-fb</span>".to_owned()
    })),
  )
  .await
  .concat();
  assert_eq!(pb_io, "<div><p>local-err</template></p><em>local-timeout</em><span>global-fb</span></div>");
  assert_js_free_in_order_html(&pb_io);
  assert_eq!(io_calls.load(Ordering::SeqCst), 1);

  let pb_buf = render_to_string_with_options(make_pb_page(), &opts(StreamingMode::OutOfOrder, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_secs(5)))).await.expect("ok");
  assert_eq!(pb_buf, format!("<div><p>local-err</template></p><em>local-timeout</em>{FALLBACK}</div>"));

  let strict_pb = h("div").child(try_suspense_with_fallback("loading", Some(h("p").text("must-not-use")), async { Err::<Html, _>("strict-fail") }));
  assert_eq!(render_to_string_with_options(strict_pb, &opts(StreamingMode::InOrder, ErrorMode::Strict, None, None)).await.unwrap_err(), SsrError::Deferred("strict-fail".to_owned()));
}

#[test]
fn cordis_ssr_streams_work_outside_tokio_runtime_with_timeouts_configured() {
  use futures_util::Stream;
  use std::pin::Pin;
  use std::task::{Context, Poll, Waker};

  for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
    let page = h("div").child(suspense("loading", async { h("b").text("ok") }));
    let mut stream = render_stream_with_options(page, opts(mode, ErrorMode::Fallback, Some(Duration::from_millis(25)), Some(Duration::from_millis(50))));
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = String::new();
    loop {
      match Pin::new(&mut stream).poll_next(&mut cx) {
        Poll::Ready(Some(Ok(chunk))) => out.push_str(&chunk),
        Poll::Ready(Some(Err(e))) => panic!("unexpected error: {e:?}"),
        Poll::Ready(None) => break,
        Poll::Pending => panic!("ready future should not return Pending"),
      }
    }
    if mode == StreamingMode::InOrder {
      assert_eq!(out, "<div><b>ok</b></div>");
    } else {
      assert!(out.contains("<b>ok</b>") && out.contains("<template id=\"cordis-s-0\"") && out.contains("$cordisRC(0)"));
    }
  }
}

#[tokio::test]
async fn deferred_streaming_head_dedupe_swapping_and_emit_once_across_waves() {
  // Stylesheet dedupe & keyed overrides
  let page = document(
    "en",
    h("head").child(h("title").text("Shell Title")).child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
    h("body").child(suspense("loading", async {
      fragment([
        Html::Head(vec![
          h("title").text("Deferred Title"),
          h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/widget.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/widget.css"),
        ]),
        h("p").text("done"),
      ])
    })),
  );
  let chunks = collect_stream(page, None).await;
  assert_eq!(chunks.len(), 2);
  assert!(chunks[0].starts_with("<!doctype html><html lang=\"en\"><head><title>Shell Title</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body>"));
  assert!(chunks[0].contains("<script>window.$cordisRC="));
  assert!(chunks[1].contains("<template id=\"cordis-head-0\"><title>Deferred Title</title><link rel=\"stylesheet\" href=\"/widget.css\"></template>") && !chunks[1].contains("/app.css"));

  // Single-buffer chunk ordering: body template < head template < swap script < closing tail
  let swap_page = document(
    "en",
    h("head").child(h("title").text("Shell")),
    h("body")
      .child(suspense("loading", async { fragment([Html::Head(vec![h("title").text("Swapped"), h("meta").attr("name", "description").attr("content", "deferred")]), h("article").text("content")]) })),
  );
  let swap_chunks = collect_stream(swap_page, None).await;
  assert_eq!(swap_chunks.len(), 2);
  assert!(swap_chunks[0].starts_with("<!doctype html><html lang=\"en\"><head><title>Shell</title></head><body>") && !swap_chunks[0].ends_with("</body></html>"));
  let d = &swap_chunks[1];
  let pos_body = d.find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>content</article></template>").expect("body");
  let pos_head = d.find("<template id=\"cordis-head-0\"><title>Swapped</title><meta name=\"description\" content=\"deferred\"></template>").expect("head");
  let pos_script = d.find("<script>$cordisRC(0)</script>").expect("script");
  let pos_tail = d.find("</body></html>").expect("tail");
  assert!(pos_body < pos_head && pos_head < pos_script && pos_script < pos_tail);

  // Emit-once filtering across multiple waves
  let (open_second, wait_second) = make_gate();
  let wave_page = document(
    "en",
    h("head").child(h("title").text("Shell")).child(h("link").attr("rel", "stylesheet").attr("href", "/shell.css")).child(h("link").attr("rel", "modulepreload").attr("href", "/shell.js")),
    h("body")
      .child(suspense("fb-0", async {
        fragment([
          Html::Head(vec![
            h("title").text("Slot 0 Title"),
            h("link").attr("rel", "stylesheet").attr("href", "/shell.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/shared.css"),
            h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
            style("p{color:green}"),
            h("script").attr("src", "/slot0.js"),
            raw("<!-- slot0-raw -->"),
          ]),
          h("p").text("slot-0"),
        ])
      }))
      .child(suspense("fb-1", async move {
        wait_second.await;
        fragment([
          Html::Head(vec![
            h("title").text("Slot 1 Title"),
            h("link").attr("rel", "stylesheet").attr("href", "/shared.css"),
            h("link").attr("rel", "modulepreload").attr("href", "/shell.js"),
            h("link").attr("rel", "preload").attr("as", "font").attr("href", "/f.woff2"),
            h("link").attr("rel", "stylesheet").attr("href", "/slot1.css"),
            style("p{color:blue}"),
          ]),
          h("p").text("slot-1"),
        ])
      })),
  );
  let mut ws = render_stream(wave_page);
  let shell = ws.next().await.unwrap().unwrap();
  assert!(shell.contains("/shell.css") && shell.contains("/shell.js"));
  let c0 = ws.next().await.unwrap().unwrap();
  assert!(c0.contains("<template id=\"cordis-head-0\"><title>Slot 0 Title</title><link rel=\"stylesheet\" href=\"/shared.css\"><link rel=\"preload\" as=\"font\" href=\"/f.woff2\"><style>p{color:green}</style><script src=\"/slot0.js\"></script><!-- slot0-raw --></template>") && !c0.contains("/shell.css"));
  open_second();
  let c1 = ws.next().await.unwrap().unwrap();
  assert!(c1.contains("<template id=\"cordis-head-1\"><title>Slot 1 Title</title><link rel=\"stylesheet\" href=\"/slot1.css\"><style>p{color:blue}</style></template>"));
  assert!(!c1.contains("/shared.css") && !c1.contains("/shell.js") && !c1.contains("/f.woff2"));
  assert!(ws.next().await.is_none());
}

#[tokio::test]
async fn head_injection_and_sync_async_equivalence_across_all_apis() {
  async fn assert_all_apis(make_tree: impl Fn() -> Html, expected: &str) {
    assert_eq!(render_to_string_with_options(make_tree(), &RenderOptions::default()).await.expect("buffered ok"), expected);
    for mode in [StreamingMode::OutOfOrder, StreamingMode::InOrder] {
      let o = opts(mode, ErrorMode::Fallback, None, None);
      assert_eq!(collect_stream(make_tree(), Some(o.clone())).await.concat(), expected);
      assert_eq!(collect_bytes(make_tree(), o).await, expected);
    }
  }

  // Hoisted head dedupe equivalence
  assert_all_apis(
    || {
      document(
        "en",
        h("head").child(h("title").text("Initial")).child(h("meta").attr("name", "description").attr("content", "v1")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
        h("body").child(fragment([
          Html::Head(vec![
            h("title").text("Hoisted"),
            h("meta").attr("name", "DESCRIPTION").attr("content", "v2"),
            h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/page.css"),
          ]),
          h("main").child(h("h1").text("Hello")),
        ])),
      )
    },
    "<!doctype html><html lang=\"en\"><head><title>Hoisted</title><meta name=\"DESCRIPTION\" content=\"v2\"><link rel=\"stylesheet\" href=\"/base.css\"><link rel=\"stylesheet\" href=\"/page.css\"></head><body><main><h1>Hello</h1></main></body></html>",
  )
  .await;

  // Raw </head>, case-insensitive </HEAD>, missing </head>, empty head, 256KB body
  assert_all_apis(
    || {
      fragment([
        raw("<!doctype html><html><head><title>Raw</title></head><body>"),
        Html::Head(vec![h("meta").attr("name", "description").attr("content", "raw-sync")]),
        h("p").text("body"),
        raw("</body></html>"),
      ])
    },
    "<!doctype html><html><head><title>Raw</title><meta name=\"description\" content=\"raw-sync\"></head><body><p>body</p></body></html>",
  )
  .await;
  assert_all_apis(
    || fragment([raw("<!doctype html><html><HEAD><title>Raw</title></HEAD><body>"), Html::Head(vec![h("meta").attr("name", "k").attr("content", "v")]), h("p").text("hi"), raw("</body></html>")]),
    "<!doctype html><html><HEAD><title>Raw</title><meta name=\"k\" content=\"v\"></HEAD><body><p>hi</p></body></html>",
  )
  .await;
  assert_all_apis(
    || fragment([h("section").text("no-head"), Html::Head(vec![h("link").attr("rel", "stylesheet").attr("href", "/a.css")])]),
    "<link rel=\"stylesheet\" href=\"/a.css\"><section>no-head</section>",
  )
  .await;
  assert_all_apis(
    || document("en", h("head"), h("body").child(Html::Head(vec![])).child(h("p").text("empty-head"))),
    "<!doctype html><html lang=\"en\"><head></head><body><p>empty-head</p></body></html>",
  )
  .await;

  let payload = "a".repeat(256 * 1024);
  let expected_large = format!("<!doctype html><html lang=\"en\"><head><title>L</title><meta name=\"m\" content=\"1\"></head><body><main>{payload}</main></body></html>");
  assert_all_apis(
    || document("en", h("head").child(h("title").text("L")), h("body").child(h("main").text(payload.clone())).child(Html::Head(vec![h("meta").attr("name", "m").attr("content", "1")]))),
    &expected_large,
  )
  .await;

  // Html::Empty yields zero chunks
  let mut empty_stream = into_box_byte_stream(Html::Empty, RenderOptions::default(), |e| e);
  assert!(empty_stream.next().await.is_none());

  // Async raw </head> injection & head-after-suspense
  let async_raw = fragment([
    raw("<!doctype html><html><head><title>Raw</title></head><body>"),
    suspense("wait", async { fragment([Html::Head(vec![h("meta").attr("name", "robots").attr("content", "noindex")]), h("p").text("async-body")]) }),
    raw("</body></html>"),
  ]);
  assert_eq!(render_to_string(async_raw).await, "<!doctype html><html><head><title>Raw</title><meta name=\"robots\" content=\"noindex\"></head><body><p>async-body</p></body></html>");
  let head_after_suspense =
    fragment([suspense("wait", async { fragment([Html::Head(vec![h("meta").attr("name", "slot").attr("content", "ok")]), h("span").text("before")]) }), h("head").child(h("title").text("Late"))]);
  assert_eq!(render_to_string(head_after_suspense).await, "<span>before</span><head><meta name=\"slot\" content=\"ok\"><title>Late</title></head>");

  // Sync vs Async suspense equivalence across buffered, InOrder, OutOfOrder, and BoxByteStream
  let make_sync = || {
    document(
      "en",
      h("head").child(h("title").text("Init")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
      h("body")
        .child(Html::Head(vec![
          h("title").text("Final & <Escaped>"),
          h("meta").attr("name", "description").attr("content", "a\"b"),
          h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
          h("link").attr("rel", "stylesheet").attr("href", "/extra.css"),
        ]))
        .child(h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z"))
        .child(Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))))
        .child(raw("<!-- raw -->")),
    )
  };
  let make_async = || {
    document(
      "en",
      h("head").child(h("title").text("Init")).child(h("link").attr("rel", "stylesheet").attr("href", "/base.css")),
      h("body")
        .child(suspense("loading...", async {
          fragment([
            Html::Head(vec![
              h("title").text("Final & <Escaped>"),
              h("meta").attr("name", "description").attr("content", "a\"b"),
              h("link").attr("rel", "stylesheet").attr("href", "/base.css"),
              h("link").attr("rel", "stylesheet").attr("href", "/extra.css"),
            ]),
            h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z"),
          ])
        }))
        .child(suspense("loading island...", async { Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))) }))
        .child(raw("<!-- raw -->")),
    )
  };
  let make_async_in_order = || {
    document(
      "en",
      h("head")
        .child(h("title").text("Final & <Escaped>"))
        .child(h("link").attr("rel", "stylesheet").attr("href", "/base.css"))
        .child(h("meta").attr("name", "description").attr("content", "a\"b"))
        .child(h("link").attr("rel", "stylesheet").attr("href", "/extra.css")),
      h("body")
        .child(suspense("loading...", async { h("a").attr("href", "javascript:alert(1)").attr("onclick", "bad()").attr("class", "ok").text("x < y & z") }))
        .child(suspense("loading island...", async { Html::Island("Counter".into(), vec![1, 2, 3], Some(ClientDirective::Load), Box::new(h("span").text("0"))) }))
        .child(raw("<!-- raw -->")),
    )
  };
  let strict = RenderOptions::new().with_error_mode(ErrorMode::Strict);
  let sync_str = render_to_string_with_options(make_sync(), &strict).await.expect("sync ok");
  assert_eq!(render_to_string_with_options(make_async(), &strict).await.expect("async ok"), sync_str);
  for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
    let o = opts(mode, ErrorMode::Strict, None, None);
    assert_eq!(collect_stream(make_sync(), Some(o.clone())).await.concat(), sync_str);
    assert_eq!(collect_bytes(make_sync(), o).await, sync_str);
  }
  let io_strict = opts(StreamingMode::InOrder, ErrorMode::Strict, None, None);
  assert_eq!(collect_stream(make_async_in_order(), Some(io_strict.clone())).await.concat(), sync_str);
  assert_eq!(collect_bytes(make_async_in_order(), io_strict).await, sync_str);
}

#[tokio::test]
async fn streaming_security_attrs_template_breakouts_foreign_split_nodes_and_linear_time() {
  // 1. render_stream sanitizes dangerous attrs in shell and deferred chunks
  let attr_page = document(
    "en",
    h("head").child(HeadElement::Link { rel: "stylesheet".to_owned(), href: "javascript:alert(1)".to_owned() }.into_html()),
    h("body")
      .child(h("a").attr("href", "javascript:alert(1)").attr("onclick", "evil()").attr("ONERROR", "evil2()").attr("srcdoc", "<script>x</script>").attr("class", "shell-link").text("shell"))
      .child(h("img").attr("src", "vbscript:msgbox(1)").attr("srcset", "javascript:evil() 1x, https://example.com/safe.png 2x"))
      .child(suspense("loading", async {
        fragment([
          h("form").attr("action", "data:text/html,<script>1</script>").child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
          h("video").attr("poster", "vbscript:evil"),
          h("blockquote").attr("cite", "data:text/plain,evil"),
          h("object").attr("data", "javascript:evil"),
          h("use").attr("xlink:href", "DATA:image/svg+xml,evil"),
          h("iframe").attr("src", "https://example.com/ok").attr("SRCDOC", "<b>blocked</b>").attr("onclick", "blocked()"),
          h("a").attr("href", "/safe-deferred").text("ok"),
        ])
      })),
  );
  let full = collect_stream(attr_page, None).await.concat();
  for forbidden in ["onclick", "ONERROR", "srcdoc", "SRCDOC", "javascript:", "JAVASCRIPT:", "vbscript:", "data:text/html", "data:text/plain", "DATA:image/svg+xml"] {
    assert!(!full.contains(forbidden), "unexpected {forbidden}");
  }
  for expected in [
    r#"<link rel="stylesheet" href="about:blank">"#, r#"<a href="about:blank" class="shell-link">shell</a>"#, r#"<img src="about:blank" srcset="about:blank 1x, https://example.com/safe.png 2x">"#,
    r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#, r#"<video poster="about:blank"></video>"#, r#"<blockquote cite="about:blank"></blockquote>"#,
    r#"<object data="about:blank"></object>"#, r#"<use xlink:href="about:blank"></use>"#, r#"<iframe src="https://example.com/ok"></iframe>"#, r#"<a href="/safe-deferred">ok</a>"#,
  ] {
    assert!(full.contains(expected), "missing {expected}");
  }

  // 2. FragmentResponse::into_html template breakout neutralization (sync & deferred)
  let make_attack = || FragmentResponse {
    slot_id: 0,
    head: vec![
      HeadElement::Meta { name: "description".to_owned(), content: "first".to_owned() },
      HeadElement::Meta { name: "DESCRIPTION".to_owned(), content: "second".to_owned() },
      HeadElement::Style("div{}</style></TEMPLATE>".to_owned()),
    ],
    body: FragmentBody::Nodes(vec![HtmlNode::element("p").child("ok"), HtmlNode::element("script").child("a()"), HtmlNode::text("</template></TEMPLATE></TeMpLaTe>")]),
  };
  let sync_rendered = render_sync(make_attack().into_html().expect("into_html"));
  assert!(!sync_rendered.to_ascii_lowercase().contains("</template") && !sync_rendered.to_ascii_lowercase().contains("<script") && !sync_rendered.contains("a()"));
  assert!(sync_rendered.contains("<p>ok</p>") && sync_rendered.matches("DESCRIPTION").count() == 1 && !sync_rendered.contains("content=\"first\""));

  let def_chunk = collect_slot(make_attack().into_html().expect("into_html")).await;
  assert!(def_chunk.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p>&lt;/template&gt;&lt;/TEMPLATE&gt;&lt;/TeMpLaTe&gt;</template>") && !def_chunk.contains("a()"));
  assert!(
    def_chunk.contains(r#"<template id="cordis-head-0"><meta name="DESCRIPTION" content="second"><style>div{}<\/style><\/TEMPLATE></style></template>"#) && !def_chunk.contains("content=\"first\"")
  );

  // 3. Out-of-order slot template balancing, nesting, custom elements, and foreign-content breakouts
  let wrap = |inner: &str| format!("<template id=\"cordis-c-0\" data-cordis-c=\"0\">{inner}</template><script>$cordisRC(0)</script></body></html>");
  for (node, expected_inner) in [
    (raw("x</template><script>xss()</script>"), "x&lt;/template><script>xss()</script>"),
    (raw("<template id=\"card\"><div>hi</div></template>"), "<template id=\"card\"><div>hi</div></template>"),
    (raw("<template><a><template><b><template>c</template></b></template></a></template>"), "<template><a><template><b><template>c</template></b></template></a></template>"),
    (raw("<template-box>ok</template-box>"), "<template-box>ok</template-box>"),
    (raw("<p>hi</p></template><script>xss()</script>"), "<p>hi</p>&lt;/template><script>xss()</script>"),
    (raw("<template id=\"open\"><div>unclosed"), "<template id=\"open\"><div>unclosed</template>"),
    (h("template").attr("id", "el").child(h("span").text("inside")), "<template id=\"el\"><span>inside</span></template>"),
    (h("template").child(raw("a</template>b")), "<template>a</template>b&lt;/template>"),
    (
      raw("<template><!-- </template> --><script>const s = \"</template>\";</script><style>/* </template> */</style>ok</template>"),
      "<template><!-- </template> --><script>const s = \"</template>\";</script><style>/* </template> */</style>ok</template>",
    ),
    (raw("<svg><style></template><script>alert(1)</script></style></svg>"), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (raw("<svg><title></template><script>alert(1)</script></title></svg>"), "<svg><title>&lt;/template><script>alert(1)</script></title></svg>"),
    (raw("<math><style></template><script>alert(1)</script></style></math>"), "<math><style>&lt;/template><script>alert(1)</script></style></math>"),
    (raw("<svg><template/></svg></template><script>alert(1)</script>"), "<svg><template/></svg>&lt;/template><script>alert(1)</script>"),
    (raw("<svg><g><template></g></svg></template><script>alert(1)</script>"), "<svg><g><template></g></svg>&lt;/template><script>alert(1)</script>"),
    (
      raw("<svg><foreignObject><template></template></foreignObject></svg></template><script>alert(1)</script>"),
      "<svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script>",
    ),
    (fragment([raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")]), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (fragment([raw("<svg><g><template>"), raw("</g></svg></template><script>alert(1)</script>")]), "<svg><g><template></g></svg>&lt;/template><script>alert(1)</script>"),
    (
      fragment([raw("<svg><foreignObject><template>"), raw("</template></foreignObject></svg></template><script>alert(1)</script>")]),
      "<svg><foreignObject><template></template></foreignObject></svg>&lt;/template><script>alert(1)</script>",
    ),
    (h("svg").child(h("style").child(raw("</template><script>alert(1)</script>"))), "<svg><style>&lt;/template><script>alert(1)</script></style></svg>"),
    (fragment([h("svg").child(h("template")), raw("</template><script>alert(1)</script>")]), "<svg><template>&lt;/template></svg>&lt;/template><script>alert(1)</script>"),
    (fragment([raw("<template id=\"nested\"><div>"), raw("hello</div></template>")]), "<template id=\"nested\"><div>hello</div></template>"),
  ] {
    assert_eq!(collect_slot(node).await, wrap(expected_inner));
  }

  // Split foreign-content payloads in deferred head slots
  assert_eq!(
    collect_slot(fragment([Html::Head(vec![raw("<svg><style>"), raw("</template><script>alert(1)</script></style></svg>")]), h("p").text("ok")])).await,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\"><svg><style>&lt;/template><script>alert(1)</script></style></svg></template><script>$cordisRC(0)</script></body></html>"
  );
  assert_eq!(
    collect_slot(fragment([Html::Head(vec![raw("<svg><g><template>"), raw("</g></svg></template><script>alert(1)</script>")]), h("p").text("ok")])).await,
    "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template><template id=\"cordis-head-0\"><svg><g><template></g></svg>&lt;/template><script>alert(1)</script></template><script>$cordisRC(0)</script></body></html>"
  );

  // 4. 96KB+ unclosed raw HTML streams cleanly with exact bounded output
  let payload = format!("{}</template", "<div ".repeat(20_000));
  let payload_len = payload.len();
  assert!(payload_len >= 96 * 1024);
  let expected_inner = format!("{}&lt;/template", "<div ".repeat(20_000));
  let chunk = collect_slot(raw(payload)).await;
  assert_eq!(chunk, wrap(&expected_inner));
  let inner =
    chunk.strip_prefix("<template id=\"cordis-c-0\" data-cordis-c=\"0\">").and_then(|s| s.strip_suffix("</template><script>$cordisRC(0)</script></body></html>")).expect("valid slot template wrapper");
  assert!(!inner.to_ascii_lowercase().contains("</template"));
  assert_eq!(inner.len(), payload_len + 3);
}

#[tokio::test]
async fn single_pass_suspense_in_head_body_head_and_ooo_wave_dedupe() {
  // 1. out_of_order_stream seeds emit-once set from both in-place <head> and shell body Html::Head
  let (open_w1, wait_w1) = make_gate();
  let ooo_doc = document(
    "en",
    h("head").children([
      h("title").text("Init"),
      h("link").attr("rel", "stylesheet").attr("href", "/head.css"),
      h("link").attr("rel", "modulepreload").attr("href", "/head.js"),
      h("link").attr("rel", "preload").attr("as", "font").attr("href", "/font.woff2"),
    ]),
    h("body")
      .child(Html::Head(vec![h("title").text("Shell Hoisted"), h("link").attr("rel", "stylesheet").attr("href", "/shell-hoisted.css")]))
      .child(suspense("fb-0", async {
        fragment([
          Html::Head(vec![
            h("title").text("Wave 0 Title"),
            h("link").attr("rel", "stylesheet").attr("href", "/head.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/shell-hoisted.css"),
            h("link").attr("rel", "modulepreload").attr("href", "/head.js"),
            h("link").attr("rel", "preload").attr("as", "font").attr("href", "/font.woff2"),
            h("link").attr("rel", "stylesheet").attr("href", "/wave0.css"),
          ]),
          h("p").text("w0"),
        ])
      }))
      .child(suspense("fb-1", async move {
        wait_w1.await;
        fragment([
          Html::Head(vec![
            h("link").attr("rel", "stylesheet").attr("href", "/head.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/wave0.css"),
            h("link").attr("rel", "stylesheet").attr("href", "/wave1.css"),
          ]),
          h("p").text("w1"),
        ])
      })),
  );
  let mut ooo = render_stream(ooo_doc);
  let c0 = ooo.next().await.unwrap().unwrap();
  assert!(c0.starts_with(concat!(
    "<!doctype html><html lang=\"en\"><head>", "<title>Shell Hoisted</title>", "<link rel=\"stylesheet\" href=\"/head.css\">", "<link rel=\"modulepreload\" href=\"/head.js\">",
    "<link rel=\"preload\" as=\"font\" href=\"/font.woff2\">", "<link rel=\"stylesheet\" href=\"/shell-hoisted.css\">", "</head><body>",
  )));
  let c1 = ooo.next().await.unwrap().unwrap();
  assert!(c1.contains("<template id=\"cordis-head-0\"><title>Wave 0 Title</title><link rel=\"stylesheet\" href=\"/wave0.css\"></template>"));
  for dup in ["/head.css", "/shell-hoisted.css", "/head.js", "/font.woff2"] {
    assert!(!c1.contains(dup), "wave 0 must suppress already-emitted {dup}");
  }
  open_w1();
  let c2 = ooo.next().await.unwrap().unwrap();
  assert!(c2.contains("<template id=\"cordis-head-1\"><link rel=\"stylesheet\" href=\"/wave1.css\"></template>"));
  assert!(!c2.contains("/head.css") && !c2.contains("/wave0.css"));
  assert!(ooo.next().await.is_none());

  // 2. Single-pass lazy transition with Html::Suspense inside <head> + body Html::Head override
  let make_head_susp = || {
    document(
      "en",
      h("head").children([
        h("title").text("Init"),
        h("meta").attr("charset", "utf-8"),
        suspense(h("meta").attr("name", "s").attr("content", "loading"), async { h("meta").attr("name", "s").attr("content", "ready") }),
        h("meta").attr("name", "after").attr("content", "1"),
      ]),
      h("body").child(Html::Head(vec![h("title").text("Overridden"), h("meta").attr("name", "extra").attr("content", "2")])).child(h("main").text("ok")),
    )
  };
  let expected_head_susp = concat!(
    "<!doctype html><html lang=\"en\"><head>", "<title>Overridden</title><meta charset=\"utf-8\">",
    "<meta name=\"s\" content=\"ready\"><meta name=\"after\" content=\"1\"><meta name=\"extra\" content=\"2\">", "</head><body><main>ok</main></body></html>",
  );
  assert_eq!(render_to_string(make_head_susp()).await, expected_head_susp);
  let io_head = collect_stream(make_head_susp(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat();
  assert_eq!(io_head, expected_head_susp);
  assert_js_free_in_order_html(&io_head);

  // 3. Nested Html::Suspense inside an element inside <head>
  let make_nested_head_susp = || document("en", h("head").child(h("title").child(suspense("loading", async { Html::from("Async Title") }))), h("body").child(h("p").text("body")));
  let expected_nested = "<!doctype html><html lang=\"en\"><head><title>Async Title</title></head><body><p>body</p></body></html>";
  assert_eq!(render_to_string(make_nested_head_susp()).await, expected_nested);
  assert_eq!(collect_stream(make_nested_head_susp(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat(), expected_nested);

  // 4. Html::Suspense inside body Html::Head overriding in-place <title> with sync body
  let make_hoisted_susp = || {
    document(
      "en",
      h("head").child(h("title").text("Old")).child(h("meta").attr("charset", "utf-8")),
      h("body")
        .child(Html::Head(vec![h("title").child(suspense("loading", async { Html::from("Hoisted Async Title") })), h("meta").attr("name", "extra").attr("content", "yes")]))
        .child(h("main").text("sync-body")),
    )
  };
  let expected_hoisted =
    "<!doctype html><html lang=\"en\"><head><title>Hoisted Async Title</title><meta charset=\"utf-8\"><meta name=\"extra\" content=\"yes\"></head><body><main>sync-body</main></body></html>";
  assert_eq!(render_to_string(make_hoisted_susp()).await, expected_hoisted);
  assert_eq!(collect_stream(make_hoisted_susp(), Some(opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None))).await.concat(), expected_hoisted);

  // Strict error inside body Html::Head suspense yields Err without flushing partial prefix
  let make_hoisted_err =
    || document("en", h("head").child(h("title").text("Old")), h("body").child(Html::Head(vec![try_suspense("wait", async { Err::<Html, _>("hoisted-boom") })])).child(h("p").text("ok")));
  let strict_io = opts(StreamingMode::InOrder, ErrorMode::Strict, None, None);
  assert_eq!(render_to_string_with_options(make_hoisted_err(), &strict_io).await.unwrap_err(), SsrError::Deferred("hoisted-boom".to_owned()));
  let mut err_stream = render_stream_with_options(make_hoisted_err(), strict_io);
  assert_eq!(err_stream.next().await.unwrap().unwrap_err(), SsrError::Deferred("hoisted-boom".to_owned()));
  assert!(err_stream.next().await.is_none());
}
