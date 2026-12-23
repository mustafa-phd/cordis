use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;

use super::Gate;
use cordis_ssr::*;

fn opts(
    mode: StreamingMode,
    err: ErrorMode,
    boundary: Option<Duration>,
    render: Option<Duration>,
) -> RenderOptions {
    RenderOptions {
        streaming_mode: mode,
        error_mode: err,
        boundary_timeout: boundary,
        render_timeout: render,
        ..RenderOptions::default()
    }
}

#[tokio::test]
async fn out_of_order_suspense_streams_fast_before_slow() {
    let slow_gate = Gate::new();
    let wait_slow = slow_gate.wait();
    let slow = suspense(h("span").text("loading slow..."), async move {
        wait_slow.await;
        h("p").text("SLOW_CONTENT")
    });
    let fast = suspense(h("span").text("loading fast..."), async {
        h("p").text("FAST_CONTENT")
    });
    let page = document("en", h("head"), h("body").child(slow).child(fast));

    let mut stream = render_stream(page);
    let chunk0 = stream
        .next()
        .await
        .expect("shell chunk")
        .expect("stream chunk");
    let chunk1 = stream
        .next()
        .await
        .expect("fast chunk")
        .expect("stream chunk");
    slow_gate.open();
    let chunk2 = stream
        .next()
        .await
        .expect("slow chunk")
        .expect("stream chunk");
    assert!(stream.next().await.is_none());
    let chunks = [chunk0, chunk1, chunk2];

    assert_eq!(chunks.len(), 3);
    // Chunk 0: shell + inline O(1) swap runtime, with deferred </body></html>.
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"
    ));
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"
    ));
    assert!(!chunks[0].contains("<div id=\"cordis-s-"));
    assert!(!chunks[0].ends_with("</body></html>"));
    assert!(chunks[0].contains("<script>window.$cordisRC="));
    assert!(chunks[0].ends_with("</script>"));
    assert!(chunks[0].contains("document.getElementById('cordis-c-'+i)"));
    assert!(chunks[0].contains("document.getElementById('cordis-s-'+i)"));
    assert!(!chunks[0].contains("document.querySelector"));
    assert!(chunks[0].contains("s.replaceWith(t.content)"));
    assert!(chunks[0].contains("t.remove()"));
    assert!(chunks[0].contains("preventScroll:true"));
    assert!(chunks[0].contains("e.setAttribute('tabindex','-1')"));
    assert!(chunks[0].contains("document.currentScript.remove()"));
    // Chunk 1: fast boundary (id=1) flushes BEFORE slow boundary (id=0).
    assert!(chunks[1].contains(
        "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_CONTENT</p></template>"
    ));
    assert!(chunks[1].contains("<script>$cordisRC(1)</script>"));
    // Chunk 2: slow boundary (id=0) + closing document tail.
    assert!(chunks[2].contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_CONTENT</p></template>"
    ));
    assert!(chunks[2].contains("<script>$cordisRC(0)</script>"));
    assert!(chunks[2].ends_with("</body></html>"));
}

#[tokio::test]
async fn nested_suspense_resolves_completely_in_stream_and_string() {
    let inner_gate = Gate::new();
    let wait_inner = inner_gate.wait();
    let stream_tree = h("main").child(suspense("outer-fallback", async move {
        h("section")
            .child("outer-ready:")
            .child(suspense("inner-fallback", async move {
                wait_inner.await;
                h("b").text("inner-ready")
            }))
    }));

    let mut stream = render_stream(stream_tree);
    let chunk0 = stream
        .next()
        .await
        .expect("shell chunk")
        .expect("nested chunk");
    let chunk1 = stream
        .next()
        .await
        .expect("outer chunk")
        .expect("nested chunk");
    inner_gate.open();
    let chunk2 = stream
        .next()
        .await
        .expect("inner chunk")
        .expect("nested chunk");
    assert!(stream.next().await.is_none());
    let chunks = [chunk0, chunk1, chunk2];
    assert_eq!(chunks.len(), 3);
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>outer-fallback<!--/cordis-s-0-->"
    ));
    assert!(chunks[1].contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">"));
    assert!(chunks[1].contains("outer-ready:"));
    assert!(chunks[1].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template>inner-fallback<!--/cordis-s-1-->"
    ));
    assert!(
        chunks[2].contains(
            "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner-ready</b></template>"
        )
    );

    let string_tree = h("main").child(suspense("outer-fallback", async {
        h("section")
            .child("outer-ready:")
            .child(suspense("inner-fallback", async {
                tokio::task::yield_now().await;
                h("b").text("inner-ready")
            }))
    }));
    let full = render_to_string(string_tree).await;
    assert_eq!(
        full,
        "<main><section>outer-ready:<b>inner-ready</b></section></main>"
    );
    assert!(!full.contains("cordis-s-"));
}

#[tokio::test]
async fn sibling_and_nested_suspense_and_strict_order() {
    let f1_gate = Gate::new();
    let wait_f1 = f1_gate.wait();
    let tree = h("div")
        .child(suspense("f1", async move {
            wait_f1.await;
            h("span").text("first")
        }))
        .child("-")
        .child(suspense("f2", async move {
            h("span")
                .child("second:")
                .child(suspense("f2b", async move {
                    f1_gate.open();
                    h("em").text("nested")
                }))
        }));
    let rendered = render_to_string(tree).await;
    assert_eq!(
        rendered,
        "<div><span>first</span>-<span>second:<em>nested</em></span></div>"
    );

    let first_err_gate = Gate::new();
    let wait_first_err = first_err_gate.wait();
    let ordered_strict = h("div")
        .child(try_suspense("a", async move {
            wait_first_err.await;
            Err::<Html, _>("first-in-tree")
        }))
        .child(try_suspense("b", async move {
            first_err_gate.open();
            Err::<Html, _>("second-in-tree")
        }));
    let err = render_to_string_with_options(
        ordered_strict,
        &RenderOptions::new().with_error_mode(ErrorMode::Strict),
    )
    .await
    .unwrap_err();
    assert_eq!(err, SsrError::Deferred("first-in-tree".to_owned()));
}

#[tokio::test]
async fn error_boundary_fallback_and_strict_modes() {
    let make_failing = || {
        h("div")
            .child(try_suspense("loading...", async {
                Err::<Html, _>("db timeout")
            }))
            .child(suspense("loading ok...", async { h("span").text("OK") }))
    };

    let mut chunks = Vec::new();
    let mut stream = render_stream_with_options(
        make_failing(),
        RenderOptions::new().with_error_mode(ErrorMode::Fallback),
    );
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("fallback mode should not fail"));
    }
    let joined = chunks.concat();
    assert!(joined.contains(FALLBACK));
    assert!(joined.contains("<span>OK</span>"));

    let buffered = render_to_string(make_failing()).await;
    assert_eq!(buffered, format!("<div>{FALLBACK}<span>OK</span></div>"));

    let strict_res = render_to_string_with_options(
        make_failing(),
        &RenderOptions::new().with_error_mode(ErrorMode::Strict),
    )
    .await;
    assert_eq!(strict_res, Err(SsrError::Deferred("db timeout".to_owned())));

    let strict_doc = document(
        "en",
        h("head"),
        h("body")
            .child(try_suspense("wait-fail", async { Err::<Html, _>("boom") }))
            .child(suspense("wait-slow", async {
                std::future::pending::<Html>().await
            })),
    );
    let mut strict_stream = render_stream_with_options(
        strict_doc,
        RenderOptions::new().with_error_mode(ErrorMode::Strict),
    );
    let shell = strict_stream.next().await.unwrap().unwrap();
    assert!(!shell.ends_with("</body></html>"));
    let terminal = strict_stream.next().await.unwrap().unwrap();
    assert!(terminal.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">"));
    assert!(terminal.contains("<template id=\"cordis-c-1\" data-cordis-c=\"1\">"));
    assert!(terminal.contains(FALLBACK));
    assert!(terminal.ends_with("</body></html>"));
    let err = strict_stream.next().await.unwrap().unwrap_err();
    assert_eq!(err, SsrError::Deferred("boom".to_owned()));
    assert!(strict_stream.next().await.is_none());
}

#[tokio::test]
async fn stalled_suspense_timeouts_in_buffered_and_streaming_modes() {
    let make_stalled = || {
        document(
            "en",
            h("head"),
            h("body").child(suspense("loading...", async {
                std::future::pending::<Html>().await
            })),
        )
    };

    let buffered_fb = render_to_string_with_options(
        make_stalled(),
        &opts(
            StreamingMode::OutOfOrder,
            ErrorMode::Fallback,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        ),
    )
    .await
    .expect("fallback mode should recover from timeout");
    assert!(buffered_fb.contains(FALLBACK));

    let buffered_strict = render_to_string_with_options(
        make_stalled(),
        &opts(
            StreamingMode::OutOfOrder,
            ErrorMode::Strict,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(buffered_strict, SsrError::Timeout(_)));

    let mut stream_fb = render_stream_with_options(
        make_stalled(),
        opts(
            StreamingMode::OutOfOrder,
            ErrorMode::Fallback,
            Some(Duration::from_secs(10)),
            Some(Duration::from_millis(30)),
        ),
    );
    let mut fb_chunks = Vec::new();
    while let Some(item) = stream_fb.next().await {
        fb_chunks.push(item.expect("fallback stream should not error on timeout"));
    }
    let fb_joined = fb_chunks.concat();
    assert!(fb_joined.contains(FALLBACK));
    assert!(fb_joined.ends_with("</body></html>"));

    let mut stream_strict = render_stream_with_options(
        make_stalled(),
        opts(
            StreamingMode::OutOfOrder,
            ErrorMode::Strict,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        ),
    );
    let _shell = stream_strict.next().await.unwrap().unwrap();
    let terminal = stream_strict.next().await.unwrap().unwrap();
    assert!(terminal.contains(FALLBACK));
    assert!(terminal.ends_with("</body></html>"));
    let err = stream_strict.next().await.unwrap().unwrap_err();
    assert!(matches!(err, SsrError::Timeout(_)));
    assert!(stream_strict.next().await.is_none());
}

#[tokio::test]
async fn accessible_live_region_and_focus_preservation_runtime_contract() {
    let page = fragment([
        h("section").child(suspense(h("button").text("Cancel loading"), async {
            h("a").attr("href", "/details").text("View details")
        })),
        h("section").child(try_suspense(h("p").text("Fetching report..."), async {
            Err::<Html, _>("upstream unavailable")
        })),
    ]);

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("accessible chunk"));
    }
    assert_eq!(chunks.len(), 3);

    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><button>Cancel loading</button><!--/cordis-s-0-->"
    ));
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><p>Fetching report...</p><!--/cordis-s-1-->"
    ));
    assert!(!chunks[0].contains("<div id=\"cordis-s-"));

    let rt = &chunks[0];
    assert!(rt.contains("document.getElementById('cordis-c-'+i)"));
    assert!(rt.contains("document.getElementById('cordis-s-'+i)"));
    assert!(!rt.contains("document.querySelector"));
    assert!(rt.contains("n.nodeType===8&&n.nodeValue===end"));
    assert!(rt.contains("s.replaceWith(t.content)"));
    assert!(rt.contains("t.remove()"));
    assert!(rt.contains("aria-live','polite'"));
    assert!(rt.contains("role','status'"));
    assert!(rt.contains(
        "a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])"
    ));
    assert!(rt.contains("e.focus({preventScroll:true})"));
    assert!(rt.contains("e.setAttribute('tabindex','-1')"));

    let joined = chunks[1..].concat();
    assert!(joined.contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><a href=\"/details\">View details</a></template>"
    ));
    assert!(joined.contains(&format!(
        "<template id=\"cordis-c-1\" data-cordis-c=\"1\">{FALLBACK}</template>"
    )));
    assert!(joined.contains("<section role=\"alert\">"));
}

#[tokio::test]
async fn csp_nonce_added_to_all_swap_scripts() {
    let page = h("div").child(suspense("wait", async { h("p").text("done") }));
    let opts = RenderOptions::new().with_nonce("abc\"123");
    let mut chunks = Vec::new();
    let mut stream = render_stream_with_options(page, opts);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 2);
    assert!(chunks[0].contains("<script nonce=\"abc&quot;123\">window.$cordisRC="));
    assert!(chunks[0].ends_with("</script>"));
    assert!(chunks[1].contains("<script nonce=\"abc&quot;123\">$cordisRC(0)</script>"));
    assert!(!chunks.concat().contains("<@/script>"));
}

#[tokio::test]
async fn box_byte_stream_compatibility_and_static_omits_runtime() {
    let page = h("div").child(suspense("wait", async { h("em").text("hi") }));
    let mut boxed: BoxByteStream<String> =
        into_box_byte_stream(page, RenderOptions::new(), |e| e.to_string());
    let mut all_bytes = Vec::new();
    while let Some(chunk) = boxed.next().await {
        let bytes: Bytes = chunk.expect("bytes");
        all_bytes.extend_from_slice(&bytes);
    }
    let html = String::from_utf8(all_bytes).expect("valid utf8");
    assert!(html.contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>wait<!--/cordis-s-0-->"
    ));
    assert!(html.contains("<em>hi</em>"));

    let static_page = h("p").text("static only");
    let mut chunks = Vec::new();
    let mut stream = render_stream(static_page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks, vec!["<p>static only</p>"]);
}

fn make_gate() -> (
    impl FnOnce() + Send + 'static,
    impl std::future::Future<Output = ()> + Send + 'static,
) {
    let gate = Gate::new();
    let wait = gate.wait();
    (move || gate.open(), wait)
}

fn assert_js_free_in_order_html(html: &str) {
    assert!(!html.contains("<script"), "unexpected <script> in {html}");
    assert!(
        !html.contains("$cordisRC"),
        "unexpected $cordisRC in {html}"
    );
    assert!(
        !html.contains("<template id=\"cordis-"),
        "unexpected cordis <template> in {html}"
    );
}

#[tokio::test]
async fn in_order_flushes_static_prefix_immediately_before_boundary_resolves() {
    assert_eq!(
        RenderOptions::default().streaming_mode,
        StreamingMode::OutOfOrder
    );

    let (open, wait) = make_gate();
    let page = document(
        "en",
        h("head").child(h("title").text("InOrder Prefix")),
        h("body")
            .child(h("header").text("Static Header"))
            .child(suspense(
                h("span").text("never-shown-loading"),
                async move {
                    wait.await;
                    h("main").text("Async Body")
                },
            ))
            .child(h("footer").text("Static Footer")),
    );

    let mut o = RenderOptions::new().with_nonce("ignored-in-order-nonce");
    o.streaming_mode = StreamingMode::InOrder;
    let mut stream = render_stream_with_options(page, o);

    let prefix = stream
        .next()
        .await
        .expect("prefix item")
        .expect("prefix ok");
    assert_eq!(
        prefix,
        "<!doctype html><html lang=\"en\"><head><title>InOrder Prefix</title></head><body><header>Static Header</header>"
    );
    assert!(!prefix.contains("never-shown-loading"));

    open();
    let mut rest = Vec::new();
    while let Some(item) = stream.next().await {
        rest.push(item.expect("rest ok"));
    }
    let full = format!("{prefix}{}", rest.concat());
    assert_eq!(
        full,
        "<!doctype html><html lang=\"en\"><head><title>InOrder Prefix</title></head><body><header>Static Header</header><main>Async Body</main><footer>Static Footer</footer></body></html>"
    );
    assert_js_free_in_order_html(&full);
}

#[tokio::test]
async fn in_order_preserves_document_order_when_later_sibling_finishes_first() {
    let (open_first, wait_first) = make_gate();
    let (open_second, wait_second) = make_gate();
    open_second();

    let slow_first = suspense("fb-1", async move {
        wait_first.await;
        h("p").text("FIRST")
    });
    let fast_second = suspense("fb-2", async move {
        wait_second.await;
        h("p").text("SECOND")
    });
    let page = document(
        "en",
        h("head"),
        h("body").child(slow_first).child(fast_second),
    );

    let mut o = RenderOptions::new();
    o.streaming_mode = StreamingMode::InOrder;
    let mut stream = render_stream_with_options(page, o);

    let chunk0 = stream.next().await.unwrap().unwrap();
    assert_eq!(
        chunk0,
        "<!doctype html><html lang=\"en\"><head></head><body>"
    );

    open_first();
    let mut chunks = vec![chunk0];
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk ok"));
    }
    let full = chunks.concat();
    assert_eq!(
        full,
        "<!doctype html><html lang=\"en\"><head></head><body><p>FIRST</p><p>SECOND</p></body></html>"
    );
    assert_js_free_in_order_html(&full);
    assert!(full.find("FIRST").unwrap() < full.find("SECOND").unwrap());
}

#[tokio::test]
async fn in_order_nested_suspense_and_byte_stream_apis() {
    let make_nested = || {
        let inner_gate = Gate::new();
        let wait_inner = inner_gate.wait();
        let tree = h("main").child(suspense("outer-fb", async move {
            h("section")
                .child("outer:")
                .child(suspense("inner-fb", async move {
                    wait_inner.await;
                    h("strong").text("inner")
                }))
        }));
        (inner_gate, tree)
    };
    let expected = "<main><section>outer:<strong>inner</strong></section></main>";
    let mut o = RenderOptions::new();
    o.streaming_mode = StreamingMode::InOrder;

    let (str_gate, str_tree) = make_nested();
    let mut str_stream = render_stream_with_options(str_tree, o.clone());
    let str_c0 = str_stream
        .next()
        .await
        .expect("str chunk 0")
        .expect("str chunk");
    let str_c1 = str_stream
        .next()
        .await
        .expect("str chunk 1")
        .expect("str chunk");
    str_gate.open();
    let mut str_chunks = vec![str_c0, str_c1];
    while let Some(item) = str_stream.next().await {
        let chunk = item.expect("str chunk");
        assert!(!chunk.is_empty());
        str_chunks.push(chunk);
    }
    assert_eq!(
        str_chunks,
        vec![
            "<main>",
            "<section>outer:",
            "<strong>inner</strong></section></main>"
        ]
    );
    let str_full = str_chunks.concat();
    assert_eq!(str_full, expected);
    assert_js_free_in_order_html(&str_full);

    let (boxed_gate, boxed_tree) = make_nested();
    let mut boxed: BoxByteStream<String> = into_box_byte_stream(boxed_tree, o, |e| e.to_string());
    let mut boxed_bytes = Vec::new();
    boxed_bytes.extend_from_slice(
        &boxed
            .next()
            .await
            .expect("boxed chunk 0")
            .expect("boxed bytes"),
    );
    boxed_bytes.extend_from_slice(
        &boxed
            .next()
            .await
            .expect("boxed chunk 1")
            .expect("boxed bytes"),
    );
    boxed_gate.open();
    while let Some(item) = boxed.next().await {
        boxed_bytes.extend_from_slice(&item.expect("boxed bytes"));
    }
    let boxed_full = String::from_utf8(boxed_bytes).expect("valid utf8");
    assert_eq!(boxed_full, expected);
    assert_js_free_in_order_html(&boxed_full);
}

#[tokio::test]
async fn in_order_error_mode_fallback_and_strict() {
    let fallback_page = h("div")
        .child(try_suspense("loading-1", async {
            Err::<Html, _>("primary down")
        }))
        .child(suspense("loading-3", async { h("span").text("recovered") }));

    let mut fb_stream = render_stream_with_options(
        fallback_page,
        opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None),
    );
    let mut fb_chunks = Vec::new();
    while let Some(item) = fb_stream.next().await {
        fb_chunks.push(item.expect("fallback mode should not fail"));
    }
    let fb_full = fb_chunks.concat();
    assert_eq!(
        fb_full,
        format!("<div>{FALLBACK}<span>recovered</span></div>")
    );
    assert_js_free_in_order_html(&fb_full);

    let strict_page = h("div")
        .child(h("p").text("before"))
        .child(try_suspense("loading", async {
            Err::<Html, _>("strict boom")
        }))
        .child(h("p").text("after"));
    let mut strict_stream = render_stream_with_options(
        strict_page,
        opts(StreamingMode::InOrder, ErrorMode::Strict, None, None),
    );
    assert_eq!(
        strict_stream.next().await.unwrap().unwrap(),
        "<div><p>before</p>"
    );
    assert_eq!(
        strict_stream.next().await.unwrap().unwrap_err(),
        SsrError::Deferred("strict boom".to_owned())
    );
    assert!(strict_stream.next().await.is_none());
}

#[tokio::test]
async fn in_order_boundary_timeout_and_cumulative_render_timeout() {
    let page = h("div")
        .child(suspense("loading-stalled", async {
            std::future::pending::<Html>().await
        }))
        .child(suspense("loading-ok", async { h("span").text("still-ok") }));
    let mut stream = render_stream_with_options(
        page,
        opts(
            StreamingMode::InOrder,
            ErrorMode::Fallback,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        ),
    );
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("fallback timeout chunk"));
    }
    let full = chunks.concat();
    assert_eq!(full, format!("<div>{FALLBACK}<span>still-ok</span></div>"));
    assert_js_free_in_order_html(&full);

    let strict_stalled = h("div").child(suspense("loading", async {
        std::future::pending::<Html>().await
    }));
    let mut strict_stream = render_stream_with_options(
        strict_stalled,
        opts(
            StreamingMode::InOrder,
            ErrorMode::Strict,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        ),
    );
    assert_eq!(strict_stream.next().await.unwrap().unwrap(), "<div>");
    assert!(matches!(
        strict_stream.next().await.unwrap().unwrap_err(),
        SsrError::Timeout(_)
    ));
    assert!(strict_stream.next().await.is_none());

    let make_sequential = || {
        document(
            "en",
            h("head"),
            h("body").child(suspense("f1", async {
                fragment([
                    h("p").text("b1"),
                    suspense("f2", async { std::future::pending::<Html>().await }),
                ])
            })),
        )
    };

    let mut seq_strict = render_stream_with_options(
        make_sequential(),
        opts(
            StreamingMode::InOrder,
            ErrorMode::Strict,
            Some(Duration::from_secs(10)),
            Some(Duration::from_millis(15)),
        ),
    );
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
    assert!(strict_out.contains("<p>b1</p>"));
    assert!(got_timeout, "expected overall render_timeout error");

    let mut seq_fb = render_stream_with_options(
        make_sequential(),
        opts(
            StreamingMode::InOrder,
            ErrorMode::Fallback,
            Some(Duration::from_secs(10)),
            Some(Duration::from_millis(15)),
        ),
    );
    let mut fb_out = Vec::new();
    while let Some(item) = seq_fb.next().await {
        fb_out.push(item.expect("fallback cumulative timeout ok"));
    }
    let fb_joined = fb_out.concat();
    assert!(fb_joined.contains("<p>b1</p>"));
    assert!(fb_joined.contains(FALLBACK));
    assert!(fb_joined.ends_with("</body></html>"));
    assert_js_free_in_order_html(&fb_joined);
}

#[tokio::test]
async fn in_order_handles_deferred_head_after_head_flushed_without_scripts() {
    let page = document(
        "en",
        h("head").child(h("title").text("Shell Title")),
        h("body")
            .child(Html::Head(vec![
                h("meta")
                    .attr("name", "description")
                    .attr("content", "sync-hoisted"),
            ]))
            .child(suspense("loading", async {
                fragment([
                    Html::Head(vec![
                        h("title").text("Late Deferred Title"),
                        h("meta").attr("name", "robots").attr("content", "noindex"),
                    ]),
                    h("article").text("Deferred Content"),
                ])
            })),
    );

    let mut o = RenderOptions::new();
    o.streaming_mode = StreamingMode::InOrder;
    let mut stream = render_stream_with_options(page, o);
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk ok"));
    }
    let full = chunks.concat();
    assert!(full.starts_with(
        "<!doctype html><html lang=\"en\"><head><title>Shell Title</title><meta name=\"description\" content=\"sync-hoisted\"></head><body>"
    ));
    assert!(full.ends_with("<article>Deferred Content</article></body></html>"));
    assert!(!full.contains("Late Deferred Title"));
    assert_js_free_in_order_html(&full);
}

#[tokio::test]
async fn in_order_polls_sibling_suspense_boundaries_concurrently() {
    // Boundary 1 waits for boundary 2 to start polling before resolving.
    // This would deadlock if sibling boundaries were serialized.
    let (mark_second_polled, wait_second_polled) = make_gate();
    let (mark_first_done, wait_first_done) = make_gate();

    let page = document(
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

    let mut stream = render_stream_with_options(
        page,
        opts(
            StreamingMode::InOrder,
            ErrorMode::Strict,
            Some(Duration::from_secs(2)),
            Some(Duration::from_secs(2)),
        ),
    );

    let prefix = stream.next().await.unwrap().unwrap();
    assert_eq!(
        prefix,
        "<!doctype html><html lang=\"en\"><head><title>Concurrent InOrder</title></head><body><header>Prefix</header>"
    );

    let mut chunks = vec![prefix];
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("concurrent chunk ok"));
    }
    let full = chunks.concat();
    assert_eq!(
        full,
        "<!doctype html><html lang=\"en\"><head><title>Concurrent InOrder</title></head><body><header>Prefix</header><section>FIRST</section><span>|</span><section>SECOND</section><footer>Suffix</footer></body></html>"
    );
    assert_js_free_in_order_html(&full);
}

#[tokio::test]
async fn in_order_out_of_order_sibling_completion_emits_document_order() {
    let (open_1, wait_1) = make_gate();
    let (open_2, wait_2) = make_gate();
    let (open_3, wait_3) = make_gate();

    let page = h("div")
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

    let mut stream = render_stream_with_options(
        page,
        opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None),
    );

    assert_eq!(stream.next().await.unwrap().unwrap(), "<div>");

    // Resolve siblings strictly in reverse order: 3 -> 2 -> 1.
    open_3();
    open_2();
    open_1();

    let mut chunks = vec!["<div>".to_owned()];
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk ok"));
    }
    let full = chunks.concat();
    assert_eq!(full, "<div><p>one</p>-<p>two</p>-<p>three</p></div>");
    assert_js_free_in_order_html(&full);
}

#[tokio::test]
async fn in_order_nested_suspense_inside_concurrent_siblings_preserves_document_order() {
    let (mark_s2_polled, wait_s2_polled) = make_gate();
    let (mark_s1_inner_polled, wait_s1_inner_polled) = make_gate();
    let (mark_s2_inner_done, wait_s2_inner_done) = make_gate();

    let page = h("main")
        .child(suspense("fb-s1", async move {
            wait_s2_polled.await;
            h("div")
                .child("s1:")
                .child(suspense("fb-s1-inner", async move {
                    mark_s1_inner_polled();
                    wait_s2_inner_done.await;
                    h("b").text("s1-inner")
                }))
        }))
        .child(suspense("fb-s2", async move {
            mark_s2_polled();
            h("div")
                .child("s2:")
                .child(suspense("fb-s2-inner", async move {
                    wait_s1_inner_polled.await;
                    mark_s2_inner_done();
                    h("i").text("s2-inner")
                }))
        }));

    let mut stream = render_stream_with_options(
        page,
        opts(
            StreamingMode::InOrder,
            ErrorMode::Strict,
            Some(Duration::from_secs(2)),
            Some(Duration::from_secs(2)),
        ),
    );

    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("nested concurrent chunk ok"));
    }
    let full = chunks.concat();
    assert_eq!(
        full,
        "<main><div>s1:<b>s1-inner</b></div><div>s2:<i>s2-inner</i></div></main>"
    );
    assert_js_free_in_order_html(&full);
}

#[tokio::test]
async fn in_order_strict_mode_propagates_errors_in_document_order() {
    let (open_first, wait_first) = make_gate();
    let page = h("div")
        .child(h("p").text("lead"))
        .child(try_suspense("fb-1", async move {
            wait_first.await;
            Err::<Html, _>("first-error")
        }))
        .child(try_suspense("fb-2", async move {
            open_first();
            Err::<Html, _>("second-error")
        }));

    let mut stream = render_stream_with_options(
        page,
        opts(StreamingMode::InOrder, ErrorMode::Strict, None, None),
    );

    assert_eq!(stream.next().await.unwrap().unwrap(), "<div><p>lead</p>");
    assert_eq!(
        stream.next().await.unwrap().unwrap_err(),
        SsrError::Deferred("first-error".to_owned())
    );
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn custom_error_fallback_handles_deferred_and_timeout_across_modes() {
    use std::sync::{Arc, Mutex};

    let make_page = || {
        h("div")
            .child(try_suspense("wait-def", async {
                Err::<Html, _>("db <down>")
            }))
            .child(suspense("wait-to", async {
                std::future::pending::<Html>().await
            }))
            .child(suspense("wait-ok", async { h("span").text("OK") }))
    };

    let make_opts = |mode: StreamingMode, seen: Arc<Mutex<Vec<String>>>| {
        let mut o = opts(
            mode,
            ErrorMode::Fallback,
            Some(Duration::from_millis(25)),
            Some(Duration::from_secs(5)),
        );
        o = o.with_error_fallback(move |err| {
            seen.lock().expect("seen lock").push(err.to_string());
            match err {
                SsrError::Deferred(msg) => {
                    format!("<div data-err=\"deferred\">{}</div>", escape_text(msg))
                }
                SsrError::Timeout(_) => "<div data-err=\"timeout\">Timed out</div>".to_owned(),
                SsrError::Codec(_) => "<div data-err=\"codec\">Codec</div>".to_owned(),
            }
        });
        o
    };

    // OutOfOrder streaming
    let ooo_seen = Arc::new(Mutex::new(Vec::new()));
    let mut ooo_stream = render_stream_with_options(
        make_page(),
        make_opts(StreamingMode::OutOfOrder, Arc::clone(&ooo_seen)),
    );
    let mut ooo_chunks = Vec::new();
    while let Some(item) = ooo_stream.next().await {
        ooo_chunks.push(item.expect("ooo custom fallback chunk"));
    }
    let ooo_html = ooo_chunks.concat();
    assert!(ooo_html.contains("<div data-err=\"deferred\">db &lt;down&gt;</div>"));
    assert!(ooo_html.contains("<div data-err=\"timeout\">Timed out</div>"));
    assert!(ooo_html.contains("<span>OK</span>"));
    assert!(!ooo_html.contains(FALLBACK));
    let ooo_errs = ooo_seen.lock().expect("ooo_seen lock").clone();
    assert_eq!(ooo_errs.len(), 2);
    assert!(ooo_errs.iter().any(|e| e == "deferred: db <down>"));
    assert!(ooo_errs.iter().any(|e| e.starts_with("timeout: boundary")));

    // InOrder streaming
    let io_seen = Arc::new(Mutex::new(Vec::new()));
    let mut io_stream = render_stream_with_options(
        make_page(),
        make_opts(StreamingMode::InOrder, Arc::clone(&io_seen)),
    );
    let mut io_chunks = Vec::new();
    while let Some(item) = io_stream.next().await {
        io_chunks.push(item.expect("in-order custom fallback chunk"));
    }
    let io_html = io_chunks.concat();
    assert_eq!(
        io_html,
        "<div><div data-err=\"deferred\">db &lt;down&gt;</div><div data-err=\"timeout\">Timed out</div><span>OK</span></div>"
    );
    assert_js_free_in_order_html(&io_html);
    let io_errs = io_seen.lock().expect("io_seen lock").clone();
    assert_eq!(io_errs.len(), 2);
    assert_eq!(io_errs[0], "deferred: db <down>");
    assert!(io_errs[1].starts_with("timeout: boundary"));

    // Buffered render_to_string_with_options
    let buf_seen = Arc::new(Mutex::new(Vec::new()));
    let buf_opts = make_opts(StreamingMode::OutOfOrder, Arc::clone(&buf_seen));
    let buf_html = render_to_string_with_options(make_page(), &buf_opts)
        .await
        .expect("buffered custom fallback ok");
    assert_eq!(
        buf_html,
        "<div><div data-err=\"deferred\">db &lt;down&gt;</div><div data-err=\"timeout\">Timed out</div><span>OK</span></div>"
    );
    let buf_errs = buf_seen.lock().expect("buf_seen lock");
    assert_eq!(buf_errs.len(), 2);
    assert_eq!(buf_errs[0], "deferred: db <down>");
    assert!(buf_errs[1].starts_with("timeout: boundary"));
}

#[tokio::test]
async fn default_fallback_preserved_and_debug_formats_error_fallback() {
    let default_opts = RenderOptions::default();
    assert!(default_opts.error_fallback.is_none());
    let default_debug = format!("{default_opts:?}");
    assert!(default_debug.contains("error_fallback: None"));

    let custom_opts = RenderOptions::new().with_error_fallback(|_| "<p>custom</p>".to_owned());
    let cloned_opts = custom_opts.clone();
    assert!(cloned_opts.error_fallback.is_some());
    let custom_debug = format!("{custom_opts:?}");
    assert!(custom_debug.contains("error_fallback: Some("));

    let make_failing = || h("div").child(try_suspense("wait", async { Err::<Html, _>("fail") }));

    let mut ooo = render_stream_with_options(make_failing(), RenderOptions::default());
    let mut ooo_chunks = Vec::new();
    while let Some(item) = ooo.next().await {
        ooo_chunks.push(item.expect("default ooo ok"));
    }
    assert!(ooo_chunks.concat().contains(FALLBACK));

    let mut io = render_stream_with_options(
        make_failing(),
        opts(StreamingMode::InOrder, ErrorMode::Fallback, None, None),
    );
    let mut io_chunks = Vec::new();
    while let Some(item) = io.next().await {
        io_chunks.push(item.expect("default io ok"));
    }
    assert_eq!(io_chunks.concat(), format!("<div>{FALLBACK}</div>"));

    let buffered = render_to_string_with_options(make_failing(), &RenderOptions::default())
        .await
        .expect("default buffered ok");
    assert_eq!(buffered, format!("<div>{FALLBACK}</div>"));
}

#[tokio::test]
async fn custom_error_fallback_escapes_closing_template_in_out_of_order_mode() {
    let page = h("div").child(try_suspense("wait", async { Err::<Html, _>("xss") }));
    let o = RenderOptions::new()
        .with_error_fallback(|_| "<p>oops</template><script>alert(1)</script></p>".to_owned());

    let mut stream = render_stream_with_options(page, o);
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("escaped fallback chunk"));
    }
    assert_eq!(chunks.len(), 2);
    assert_eq!(
        chunks[1],
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>oops&lt;/template><script>alert(1)</script></p></template><script>$cordisRC(0)</script>"
    );
}

#[tokio::test]
async fn strict_mode_aborts_without_invoking_error_fallback() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let make_strict_opts = |mode: StreamingMode| {
        let calls = Arc::clone(&calls);
        opts(mode, ErrorMode::Strict, None, None).with_error_fallback(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            "<p>must-not-run</p>".to_owned()
        })
    };
    let make_failing = || h("div").child(try_suspense("wait", async { Err::<Html, _>("boom") }));

    // OutOfOrder Strict
    let mut ooo =
        render_stream_with_options(make_failing(), make_strict_opts(StreamingMode::OutOfOrder));
    let _shell = ooo.next().await.unwrap().unwrap();
    let terminal = ooo.next().await.unwrap().unwrap();
    assert!(terminal.contains(FALLBACK));
    assert!(!terminal.contains("must-not-run"));
    assert_eq!(
        ooo.next().await.unwrap().unwrap_err(),
        SsrError::Deferred("boom".to_owned())
    );
    assert!(ooo.next().await.is_none());

    // InOrder Strict
    let mut io =
        render_stream_with_options(make_failing(), make_strict_opts(StreamingMode::InOrder));
    assert_eq!(io.next().await.unwrap().unwrap(), "<div>");
    assert_eq!(
        io.next().await.unwrap().unwrap_err(),
        SsrError::Deferred("boom".to_owned())
    );
    assert!(io.next().await.is_none());

    // Buffered Strict
    let buf_err =
        render_to_string_with_options(make_failing(), &make_strict_opts(StreamingMode::OutOfOrder))
            .await
            .unwrap_err();
    assert_eq!(buf_err, SsrError::Deferred("boom".to_owned()));

    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn per_boundary_error_fallback_precedence_escaping_and_strict_mode() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let make_page = || {
        h("div")
            .child(try_suspense_with_fallback(
                "loading-local",
                Some(raw("<p>local-err</template></p>")),
                async { Err::<Html, _>("local-fail") },
            ))
            .child(try_suspense_with_fallback(
                "loading-timeout",
                Some(h("em").text("local-timeout")),
                async { std::future::pending::<Result<Html, SsrError>>().await },
            ))
            .child(try_suspense("loading-global", async {
                Err::<Html, _>("global-fail")
            }))
    };

    // 1. OutOfOrder with global error_fallback: per-boundary wins (with </template> escaped),
    //    while boundary without per-boundary fallback falls through to global error_fallback.
    let global_calls = Arc::new(AtomicUsize::new(0));
    let gc = Arc::clone(&global_calls);
    let ooo_opts = opts(
        StreamingMode::OutOfOrder,
        ErrorMode::Fallback,
        Some(Duration::from_millis(25)),
        Some(Duration::from_secs(5)),
    )
    .with_error_fallback(move |_| {
        gc.fetch_add(1, Ordering::SeqCst);
        "<span>global-fb</span>".to_owned()
    });
    let mut ooo = render_stream_with_options(make_page(), ooo_opts);
    let mut ooo_chunks = Vec::new();
    while let Some(item) = ooo.next().await {
        ooo_chunks.push(item.expect("ooo chunk"));
    }
    let ooo_html = ooo_chunks.concat();
    assert!(ooo_html.contains("loading-local"));
    assert!(ooo_html.contains("<p>local-err&lt;/template></p>"));
    assert!(ooo_html.contains("<em>local-timeout</em>"));
    assert!(ooo_html.contains("<span>global-fb</span>"));
    assert!(!ooo_html.contains(FALLBACK));
    assert_eq!(global_calls.load(Ordering::SeqCst), 1);

    // 2. InOrder with global error_fallback: per-boundary wins, no swap scripts.
    let io_calls = Arc::new(AtomicUsize::new(0));
    let ic = Arc::clone(&io_calls);
    let io_opts = opts(
        StreamingMode::InOrder,
        ErrorMode::Fallback,
        Some(Duration::from_millis(25)),
        Some(Duration::from_secs(5)),
    )
    .with_error_fallback(move |_| {
        ic.fetch_add(1, Ordering::SeqCst);
        "<span>global-fb</span>".to_owned()
    });
    let mut io = render_stream_with_options(make_page(), io_opts.clone());
    let mut io_chunks = Vec::new();
    while let Some(item) = io.next().await {
        io_chunks.push(item.expect("io chunk"));
    }
    let io_html = io_chunks.concat();
    assert_eq!(
        io_html,
        "<div><p>local-err</template></p><em>local-timeout</em><span>global-fb</span></div>"
    );
    assert_js_free_in_order_html(&io_html);
    assert_eq!(io_calls.load(Ordering::SeqCst), 1);

    // 3. Buffered render_to_string_with_options without global error_fallback:
    //    per-boundary wins for boundaries with one, FALLBACK for boundary without.
    let buf_opts = opts(
        StreamingMode::OutOfOrder,
        ErrorMode::Fallback,
        Some(Duration::from_millis(25)),
        Some(Duration::from_secs(5)),
    );
    let buf_html = render_to_string_with_options(make_page(), &buf_opts)
        .await
        .expect("buffered ok");
    assert_eq!(
        buf_html,
        format!("<div><p>local-err</template></p><em>local-timeout</em>{FALLBACK}</div>")
    );

    // 4. ErrorMode::Strict ignores per-boundary error fallback and propagates error.
    let strict_page = h("div").child(try_suspense_with_fallback(
        "loading",
        Some(h("p").text("must-not-use")),
        async { Err::<Html, _>("strict-fail") },
    ));
    let strict_err = render_to_string_with_options(
        strict_page,
        &opts(StreamingMode::InOrder, ErrorMode::Strict, None, None),
    )
    .await
    .unwrap_err();
    assert_eq!(strict_err, SsrError::Deferred("strict-fail".to_owned()));
}

#[test]
fn cordis_ssr_streams_work_outside_tokio_runtime_with_timeouts_configured() {
    use futures_util::Stream;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
        let page = h("div").child(suspense("loading", async { h("b").text("ok") }));
        let mut stream = render_stream_with_options(
            page,
            opts(
                mode,
                ErrorMode::Fallback,
                Some(Duration::from_millis(25)),
                Some(Duration::from_millis(50)),
            ),
        );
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
        assert!(out.contains("<b>ok</b>"));
        if mode == StreamingMode::InOrder {
            assert_eq!(out, "<div><b>ok</b></div>");
        } else {
            assert!(out.contains("<template id=\"cordis-s-0\""));
            assert!(out.contains("$cordisRC(0)"));
        }
    }
}
