use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;

use cordis_ssr::*;

#[tokio::test]
async fn out_of_order_suspense_streams_fast_before_slow() {
    let slow = suspense(h("span").text("loading slow..."), async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        h("p").text("SLOW_CONTENT")
    });
    let fast = suspense(h("span").text("loading fast..."), async {
        h("p").text("FAST_CONTENT")
    });
    let page = document("en", h("head"), h("body").child(slow).child(fast));

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("stream chunk"));
    }

    assert_eq!(chunks.len(), 4);
    // Chunk 0: shell with HTML5-safe <template> start markers, un-wrapped fallbacks,
    // comment end markers, and deferred </body></html>.
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading slow...</span><!--/cordis-s-0-->"
    ));
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>loading fast...</span><!--/cordis-s-1-->"
    ));
    assert!(!chunks[0].contains("<div id=\"cordis-s-"));
    assert!(!chunks[0].ends_with("</body></html>"));
    // Chunk 1: O(1) inline swap runtime using getElementById, replaceWith, keyed head merge,
    // focus preservation, polite status updates, and self-removing script.
    assert!(chunks[1].starts_with("<script>window.$cordisRC="));
    assert!(chunks[1].ends_with("</script>"));
    assert!(chunks[1].contains("document.getElementById('cordis-c-'+i)"));
    assert!(chunks[1].contains("document.getElementById('cordis-s-'+i)"));
    assert!(!chunks[1].contains("document.querySelector"));
    assert!(chunks[1].contains("s.replaceWith(t.content)"));
    assert!(chunks[1].contains("t.remove()"));
    assert!(chunks[1].contains("preventScroll:true"));
    assert!(chunks[1].contains("e.setAttribute('tabindex','-1')"));
    assert!(chunks[1].contains("document.currentScript.remove()"));
    assert!(!chunks[1].contains("<@/script>"));
    // Chunk 2: fast boundary (id=1) flushes BEFORE slow boundary (id=0).
    assert!(chunks[2].contains(
        "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><p>FAST_CONTENT</p></template>"
    ));
    assert!(chunks[2].contains("<script>$cordisRC(1)</script>"));
    // Chunk 3: slow boundary (id=0) + closing document tail.
    assert!(chunks[3].contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>SLOW_CONTENT</p></template>"
    ));
    assert!(chunks[3].contains("<script>$cordisRC(0)</script>"));
    assert!(chunks[3].ends_with("</body></html>"));
}

#[tokio::test]
async fn nested_suspense_resolves_completely_in_stream_and_string() {
    let make_tree = || {
        h("main").child(suspense("outer-fallback", async {
            h("section")
                .child("outer-ready:")
                .child(suspense("inner-fallback", async {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    h("b").text("inner-ready")
                }))
        }))
    };

    // Streaming mode
    let mut chunks = Vec::new();
    let mut stream = render_stream(make_tree());
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("nested chunk"));
    }
    assert_eq!(chunks.len(), 4);
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>outer-fallback<!--/cordis-s-0-->"
    ));
    assert!(chunks[2].contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">"));
    assert!(chunks[2].contains("outer-ready:"));
    assert!(chunks[2].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template>inner-fallback<!--/cordis-s-1-->"
    ));
    assert!(
        chunks[3].contains(
            "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner-ready</b></template>"
        )
    );

    // Buffered render_to_string mode remains unchanged without streaming markers.
    let full = render_to_string(make_tree()).await;
    assert_eq!(
        full,
        "<main><section>outer-ready:<b>inner-ready</b></section></main>"
    );
    assert!(!full.contains("cordis-s-"));
    assert!(!full.contains("aria-busy"));
    assert!(!full.contains("aria-live"));
}

#[tokio::test]
async fn sibling_and_nested_suspense_and_suspense_in_error_fallback() {
    // Sibling + nested Suspense in render_to_string
    let tree = h("div")
        .child(suspense("f1", async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            h("span").text("first")
        }))
        .child("-")
        .child(suspense("f2", async {
            h("span")
                .child("second:")
                .child(suspense("f2b", async { h("em").text("nested") }))
        }));
    let rendered = render_to_string(tree).await;
    assert_eq!(
        rendered,
        "<div><span>first</span>-<span>second:<em>nested</em></span></div>"
    );

    // Suspense inside custom error_fallback resolves completely
    let nested_err_fb = try_suspense_with_error_fallback(
        "loading",
        h("aside").child(suspense("fb-loading", async {
            h("strong").text("recovered-async")
        })),
        async { Err::<Html, _>("primary failed") },
    );
    let recovered = render_to_string(nested_err_fb).await;
    assert_eq!(recovered, "<aside><strong>recovered-async</strong></aside>");

    // Strict mode preserves first-error-in-tree-order even if second fails faster
    let ordered_strict = h("div")
        .child(try_suspense("a", async {
            tokio::time::sleep(Duration::from_millis(25)).await;
            Err::<Html, _>("first-in-tree")
        }))
        .child(try_suspense("b", async {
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

    // Fallback streaming mode keeps page intact and emits FALLBACK.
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

    // Fallback buffered mode.
    let buffered = render_to_string(make_failing()).await;
    assert_eq!(buffered, format!("<div>{FALLBACK}<span>OK</span></div>"));

    // Strict buffered mode returns Err.
    let strict_res = render_to_string_with_options(
        make_failing(),
        &RenderOptions::new().with_error_mode(ErrorMode::Strict),
    )
    .await;
    assert_eq!(strict_res, Err(SsrError::Deferred("db timeout".to_owned())));

    // Strict streaming mode emits clean terminal markup (replacing pending placeholders
    // and closing </body></html>) before yielding Err and ending cleanly.
    let strict_doc = document(
        "en",
        h("head"),
        h("body")
            .child(try_suspense("wait-fail", async { Err::<Html, _>("boom") }))
            .child(suspense("wait-slow", async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                h("p").text("never")
            })),
    );
    let mut strict_stream = render_stream_with_options(
        strict_doc,
        RenderOptions::new().with_error_mode(ErrorMode::Strict),
    );
    let shell = strict_stream.next().await.unwrap().unwrap();
    assert!(!shell.ends_with("</body></html>"));
    let _rt = strict_stream.next().await.unwrap().unwrap();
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

    // Buffered Fallback mode: per-boundary timeout swaps in FALLBACK.
    let buffered_fb = render_to_string_with_options(
        make_stalled(),
        &RenderOptions::new()
            .with_error_mode(ErrorMode::Fallback)
            .with_boundary_timeout(Some(Duration::from_millis(25)))
            .with_render_timeout(Some(Duration::from_secs(5))),
    )
    .await
    .expect("fallback mode should recover from timeout");
    assert!(buffered_fb.contains(FALLBACK));

    // Buffered Strict mode: per-boundary timeout returns SsrError::Timeout.
    let buffered_strict = render_to_string_with_options(
        make_stalled(),
        &RenderOptions::new()
            .with_error_mode(ErrorMode::Strict)
            .with_boundary_timeout(Some(Duration::from_millis(25)))
            .with_render_timeout(Some(Duration::from_secs(5))),
    )
    .await
    .unwrap_err();
    assert!(matches!(buffered_strict, SsrError::Timeout(_)));

    // Streaming Fallback mode: overall render timeout cleans up and closes document.
    let mut stream_fb = render_stream_with_options(
        make_stalled(),
        RenderOptions::new()
            .with_error_mode(ErrorMode::Fallback)
            .with_boundary_timeout(Some(Duration::from_secs(10)))
            .with_render_timeout(Some(Duration::from_millis(30))),
    );
    let mut fb_chunks = Vec::new();
    while let Some(item) = stream_fb.next().await {
        fb_chunks.push(item.expect("fallback stream should not error on timeout"));
    }
    let fb_joined = fb_chunks.concat();
    assert!(fb_joined.contains(FALLBACK));
    assert!(fb_joined.ends_with("</body></html>"));

    // Streaming Strict mode: per-boundary timeout emits terminal cleanup then SsrError::Timeout.
    let mut stream_strict = render_stream_with_options(
        make_stalled(),
        RenderOptions::new()
            .with_error_mode(ErrorMode::Strict)
            .with_boundary_timeout(Some(Duration::from_millis(25)))
            .with_render_timeout(Some(Duration::from_secs(5))),
    );
    let _shell = stream_strict.next().await.unwrap().unwrap();
    let _rt = stream_strict.next().await.unwrap().unwrap();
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
    assert_eq!(chunks.len(), 4);

    // Shell emits deterministic <template> start markers, un-wrapped fallbacks,
    // and comment end markers with zero <div> wrappers.
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><button>Cancel loading</button><!--/cordis-s-0-->"
    ));
    assert!(chunks[0].contains(
        "<template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><p>Fetching report...</p><!--/cordis-s-1-->"
    ));
    assert!(!chunks[0].contains("<div id=\"cordis-s-"));

    // Runtime uses O(1) getElementById, replaceWith, sibling walk to end comment,
    // polite status announcements without permanent wrappers, and focus restoration.
    let rt = &chunks[1];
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

    // Both resolved content and FALLBACK error alert use deterministic cordis-c-{id} templates.
    let joined = chunks[2..].concat();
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
    assert_eq!(chunks.len(), 3);
    assert!(chunks[1].starts_with("<script nonce=\"abc&quot;123\">window.$cordisRC="));
    assert!(chunks[1].ends_with("</script>"));
    assert!(chunks[2].contains("<script nonce=\"abc&quot;123\">$cordisRC(0)</script>"));
    assert!(!chunks.concat().contains("<@/script>"));
}

#[tokio::test]
async fn byte_stream_and_box_byte_stream_compatibility() {
    let page = h("div").child(suspense("wait", async { h("em").text("hi") }));
    let mut byte_stream = render_byte_stream(page);
    let mut raw_bytes: Vec<Bytes> = Vec::new();
    while let Some(chunk) = byte_stream.next().await {
        raw_bytes.push(chunk.expect("bytes chunk"));
    }
    let raw_html = String::from_utf8(raw_bytes.iter().flat_map(|b| b.iter().copied()).collect())
        .expect("valid utf8");
    assert!(raw_html.contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template>wait<!--/cordis-s-0-->"
    ));
    assert!(raw_html.contains("<em>hi</em>"));

    let page2 = h("div").child(suspense("wait", async { h("em").text("hi") }));
    let mut boxed: BoxByteStream<String> =
        into_box_byte_stream(page2, RenderOptions::new(), |e| e.to_string());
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
}

#[tokio::test]
async fn custom_error_fallback_and_static_stream_omits_runtime() {
    let static_page = h("p").text("static only");
    let mut chunks = Vec::new();
    let mut stream = render_stream(static_page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks, vec!["<p>static only</p>"]);

    let custom =
        try_suspense_with_error_fallback("loading", h("aside").text("custom fallback"), async {
            Err::<Html, _>("failed")
        });
    let rendered = render_to_string(custom).await;
    assert_eq!(rendered, "<aside>custom fallback</aside>");
}

fn make_gate() -> (
    impl FnOnce() + Send + 'static,
    impl std::future::Future<Output = ()> + Send + 'static,
) {
    use std::sync::{Arc, Mutex};
    use std::task::{Poll, Waker};

    let state: Arc<Mutex<(bool, Option<Waker>)>> = Arc::new(Mutex::new((false, None)));
    let trigger_state = Arc::clone(&state);
    let open = move || {
        let mut guard = trigger_state.lock().expect("gate lock");
        guard.0 = true;
        if let Some(waker) = guard.1.take() {
            waker.wake();
        }
    };
    let wait = std::future::poll_fn(move |cx| {
        let mut guard = state.lock().expect("gate lock");
        if guard.0 {
            Poll::Ready(())
        } else {
            guard.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    });
    (open, wait)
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

    let opts = RenderOptions::new()
        .with_streaming_mode(StreamingMode::InOrder)
        .with_nonce("ignored-in-order-nonce");
    let mut stream = render_stream_with_options(page, opts);

    // First chunk flushes immediately BEFORE the gate is opened.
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

    // Release the boundary; remainder flushes in document order.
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
    // Second sibling completes BEFORE the first sibling is even released.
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

    let opts = RenderOptions::new().with_streaming_mode(StreamingMode::InOrder);
    let mut stream = render_stream_with_options(page, opts);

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
    let pos_first = full.find("FIRST").unwrap();
    let pos_second = full.find("SECOND").unwrap();
    assert!(pos_first < pos_second);
}

#[tokio::test]
async fn in_order_nested_suspense_and_byte_stream_apis() {
    let make_nested = || {
        h("main").child(suspense("outer-fb", async {
            h("section")
                .child("outer:")
                .child(suspense("inner-fb", async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    h("strong").text("inner")
                }))
        }))
    };
    let expected = "<main><section>outer:<strong>inner</strong></section></main>";
    let opts = RenderOptions::new().with_streaming_mode(StreamingMode::InOrder);

    // 1. render_stream_with_options
    let mut str_chunks = Vec::new();
    let mut str_stream = render_stream_with_options(make_nested(), opts.clone());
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

    // 2. render_byte_stream_with_options
    let mut byte_chunks = Vec::new();
    let mut byte_stream = render_byte_stream_with_options(make_nested(), opts.clone());
    while let Some(item) = byte_stream.next().await {
        let chunk = item.expect("byte chunk");
        assert!(!chunk.is_empty());
        byte_chunks.push(chunk);
    }
    let byte_full = String::from_utf8(byte_chunks.iter().flat_map(|b| b.iter().copied()).collect())
        .expect("valid utf8");
    assert_eq!(byte_full, expected);
    assert_js_free_in_order_html(&byte_full);

    // 3. into_box_byte_stream
    let mut boxed: BoxByteStream<String> =
        into_box_byte_stream(make_nested(), opts, |e| e.to_string());
    let mut boxed_bytes = Vec::new();
    while let Some(item) = boxed.next().await {
        boxed_bytes.extend_from_slice(&item.expect("boxed bytes"));
    }
    let boxed_full = String::from_utf8(boxed_bytes).expect("valid utf8");
    assert_eq!(boxed_full, expected);
    assert_js_free_in_order_html(&boxed_full);
}

#[tokio::test]
async fn in_order_error_mode_fallback_and_strict() {
    // Fallback mode: default FALLBACK and custom error_fallback inline in document order.
    let fallback_page = h("div")
        .child(try_suspense("loading-1", async {
            Err::<Html, _>("primary down")
        }))
        .child(try_suspense_with_error_fallback(
            "loading-2",
            h("aside").text("custom-err"),
            async { Err::<Html, _>("secondary down") },
        ))
        .child(suspense("loading-3", async { h("span").text("recovered") }));

    let mut fb_stream = render_stream_with_options(
        fallback_page,
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Fallback),
    );
    let mut fb_chunks = Vec::new();
    while let Some(item) = fb_stream.next().await {
        fb_chunks.push(item.expect("fallback mode should not fail"));
    }
    let fb_full = fb_chunks.concat();
    assert_eq!(
        fb_full,
        format!("<div>{FALLBACK}<aside>custom-err</aside><span>recovered</span></div>")
    );
    assert_js_free_in_order_html(&fb_full);

    // Strict mode: yields prefix before failing boundary, then returns Err and ends cleanly.
    let strict_page = h("div")
        .child(h("p").text("before"))
        .child(try_suspense("loading", async {
            Err::<Html, _>("strict boom")
        }))
        .child(h("p").text("after"));
    let mut strict_stream = render_stream_with_options(
        strict_page,
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Strict),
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
    // 1. Per-boundary timeout in Fallback mode: stalled boundary falls back, next sibling succeeds.
    let page = h("div")
        .child(suspense("loading-stalled", async {
            std::future::pending::<Html>().await
        }))
        .child(suspense("loading-ok", async { h("span").text("still-ok") }));
    let mut stream = render_stream_with_options(
        page,
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Fallback)
            .with_boundary_timeout(Some(Duration::from_millis(25)))
            .with_render_timeout(Some(Duration::from_secs(5))),
    );
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("fallback timeout chunk"));
    }
    let full = chunks.concat();
    assert_eq!(full, format!("<div>{FALLBACK}<span>still-ok</span></div>"));
    assert_js_free_in_order_html(&full);

    // 2. Per-boundary timeout in Strict mode returns SsrError::Timeout.
    let strict_stalled = h("div").child(suspense("loading", async {
        std::future::pending::<Html>().await
    }));
    let mut strict_stream = render_stream_with_options(
        strict_stalled,
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Strict)
            .with_boundary_timeout(Some(Duration::from_millis(25)))
            .with_render_timeout(Some(Duration::from_secs(5))),
    );
    assert_eq!(strict_stream.next().await.unwrap().unwrap(), "<div>");
    assert!(matches!(
        strict_stream.next().await.unwrap().unwrap_err(),
        SsrError::Timeout(_)
    ));
    assert!(strict_stream.next().await.is_none());

    // 3. Cumulative render_timeout across multiple sequential boundaries stays bounded.
    // Each boundary sleeps 40ms (< 500ms boundary_timeout), but overall render_timeout is 60ms.
    let make_sequential = || {
        document(
            "en",
            h("head"),
            h("body")
                .child(suspense("f1", async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    h("p").text("b1")
                }))
                .child(suspense("f2", async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    h("p").text("b2")
                }))
                .child(suspense("f3", async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    h("p").text("b3")
                })),
        )
    };

    // Strict mode: fails with overall SsrError::Timeout before all 3 boundaries complete.
    let start = tokio::time::Instant::now();
    let mut seq_strict = render_stream_with_options(
        make_sequential(),
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Strict)
            .with_boundary_timeout(Some(Duration::from_millis(500)))
            .with_render_timeout(Some(Duration::from_millis(60))),
    );
    let mut got_timeout = false;
    while let Some(item) = seq_strict.next().await {
        if let Err(SsrError::Timeout(msg)) = item {
            assert!(msg.contains("overall render timeout"), "got: {msg}");
            got_timeout = true;
            break;
        }
    }
    assert!(got_timeout, "expected overall render_timeout error");
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "overall render_timeout should bound cumulative latency"
    );

    // Fallback mode: b1 succeeds, subsequent boundaries fall back and document closes cleanly.
    let mut seq_fb = render_stream_with_options(
        make_sequential(),
        RenderOptions::new()
            .with_streaming_mode(StreamingMode::InOrder)
            .with_error_mode(ErrorMode::Fallback)
            .with_boundary_timeout(Some(Duration::from_millis(500)))
            .with_render_timeout(Some(Duration::from_millis(60))),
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

    let mut stream = render_stream_with_options(
        page,
        RenderOptions::new().with_streaming_mode(StreamingMode::InOrder),
    );
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk ok"));
    }
    let full = chunks.concat();
    // Synchronous Html::Head before first Suspense is hoisted into <head>.
    assert!(full.starts_with(
        "<!doctype html><html lang=\"en\"><head><title>Shell Title</title><meta name=\"description\" content=\"sync-hoisted\"></head><body>"
    ));
    // Deferred body content renders inline in order, while late Html::Head does not inject scripts or invalid head tags into body.
    assert!(full.ends_with("<article>Deferred Content</article></body></html>"));
    assert!(!full.contains("Late Deferred Title"));
    assert_js_free_in_order_html(&full);
}
