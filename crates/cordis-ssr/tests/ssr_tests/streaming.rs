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
