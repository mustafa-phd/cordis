use std::time::Duration;

use futures_util::StreamExt;

use super::render_sync;
use cordis_ssr::*;

#[tokio::test]
async fn deferred_chunk_escapes_template_breakout_and_preserves_head() {
    let frag = FragmentResponse {
        slot_id: 0,
        head: vec![HeadElement::Style("h1{color:red}</style>".to_owned())],
        body: FragmentBody::Markup("<p>safe</p></TEMPLATE><script>alert(1)</script>".to_owned()),
    };
    let page = document(
        "en",
        h("head"),
        h("body").child(suspense("loading", async move {
            frag.into_html().expect("frag ok")
        })),
    );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 3);
    let deferred = &chunks[2];
    // Deferred head template is emitted for O(1) document.head injection.
    assert!(deferred.contains(
        r#"<template id="cordis-head-0"><style>h1{color:red}<\/style></style></template>"#
    ));
    // Body template strips </TEMPLATE> and <script> while preserving allowlisted <p>safe</p>.
    assert!(
        deferred.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>safe</p></template>")
    );
    assert!(!deferred.contains("alert(1)"));
    // Raw </template breakout inside deferred Html::Raw is also escaped.
    let raw_page = h("div").child(suspense("wait", async {
        raw("x</template><script>xss()</script>")
    }));
    let mut raw_chunks = Vec::new();
    let mut raw_stream = render_stream(raw_page);
    while let Some(item) = raw_stream.next().await {
        raw_chunks.push(item.expect("raw chunk"));
    }
    assert!(raw_chunks[2].contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\">x&lt;/template><script>xss()</script></template>"
    ));
}

#[tokio::test]
async fn template_markers_preserve_html5_table_list_paragraph_grid_and_indexed_slots() {
    let page = h("main")
        .child(h("table").child(h("tbody").child(suspense(
            h("tr").child(h("td").text("loading row")),
            async { h("tr").child(h("td").text("ready row")) },
        ))))
        .child(h("ul").child(suspense(h("li").text("loading item"), async {
            h("li").text("ready item")
        })))
        .child(h("p").child(suspense(h("span").text("..."), async {
            h("strong").text("inline")
        })))
        .child(
            h("div")
                .class("grid")
                .child(suspense(h("article").text("card skeleton"), async {
                    h("article").text("card ready")
                })),
        );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    let shell = &chunks[0];
    assert!(shell.contains(
        "<tbody><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><tr><td>loading row</td></tr><!--/cordis-s-0--></tbody>"
    ));
    assert!(shell.contains(
        "<ul><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><li>loading item</li><!--/cordis-s-1--></ul>"
    ));
    assert!(shell.contains(
        "<p><template id=\"cordis-s-2\" data-cordis-s=\"2\"></template><span>...</span><!--/cordis-s-2--></p>"
    ));
    assert!(shell.contains(
        "<div class=\"grid\"><template id=\"cordis-s-3\" data-cordis-s=\"3\"></template><article>card skeleton</article><!--/cordis-s-3--></div>"
    ));
    assert!(!shell.contains("<div id=\"cordis-s-"));

    // High-concurrency O(1) indexed slot resolution with 64 out-of-order boundaries.
    let mut container = h("div");
    for idx in 0..64u64 {
        let delay = (64 - idx) % 7;
        container = container.child(try_suspense_with_error_fallback(
            format!("f-{idx}"),
            h("span").text(format!("err-{idx}")),
            async move {
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if idx % 11 == 0 {
                    Err::<Html, _>(format!("boom-{idx}"))
                } else {
                    Ok(h("span").text(format!("ok-{idx}")))
                }
            },
        ));
    }
    let mut many_chunks = Vec::new();
    let mut many_stream = render_stream(container);
    while let Some(item) = many_stream.next().await {
        many_chunks.push(item.expect("many chunk"));
    }
    let joined = many_chunks.concat();
    for idx in 0..64u64 {
        if idx % 11 == 0 {
            assert!(joined.contains(&format!("<span>err-{idx}</span>")));
        } else {
            assert!(joined.contains(&format!("<span>ok-{idx}</span>")));
        }
    }
}

#[tokio::test]
async fn deferred_streaming_head_dedupes_stylesheets_and_emits_keyed_overrides() {
    let page = document(
        "en",
        h("head")
            .child(h("title").text("Shell Title"))
            .child(h("link").attr("rel", "stylesheet").attr("href", "/app.css")),
        h("body").child(suspense("loading", async {
            fragment([
                Html::Head(vec![
                    h("title").text("Deferred Title"),
                    h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
                    h("link")
                        .attr("rel", "stylesheet")
                        .attr("href", "/widget.css"),
                    h("link")
                        .attr("rel", "stylesheet")
                        .attr("href", "/widget.css"),
                ]),
                h("p").text("done"),
            ])
        })),
    );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 5);
    assert_eq!(chunks[0], "<!doctype html><html lang=\"en\"><head>");
    assert_eq!(
        chunks[1],
        "<title>Shell Title</title><link rel=\"stylesheet\" href=\"/app.css\">"
    );
    assert!(chunks[2].starts_with("</head><body>"));
    assert!(chunks[3].starts_with("<script>window.$cordisRC="));
    // Deferred head template includes the updated title and new widget.css once,
    // while skipping /app.css which was already emitted in the shell.
    assert!(chunks[4].contains(
        "<template id=\"cordis-head-0\"><title>Deferred Title</title><link rel=\"stylesheet\" href=\"/widget.css\"></template>"
    ));
    assert!(!chunks[4].contains("/app.css"));
}

#[tokio::test]
async fn raw_html_head_close_fallback_injection_in_sync_async_and_stream() {
    // Sync buffered path with raw </head> (head_close_offset is None).
    let sync_tree = fragment([
        raw("<!doctype html><html><head><title>Raw</title></head><body>"),
        Html::Head(vec![
            h("meta")
                .attr("name", "description")
                .attr("content", "raw-sync"),
        ]),
        h("p").text("body"),
        raw("</body></html>"),
    ]);
    let sync_html = render_sync(sync_tree);
    assert_eq!(
        sync_html,
        "<!doctype html><html><head><title>Raw</title><meta name=\"description\" content=\"raw-sync\"></head><body><p>body</p></body></html>"
    );

    // Async buffered path with raw </head> and Suspense contributing Html::Head.
    let async_tree = fragment([
        raw("<!doctype html><html><head><title>Raw</title></head><body>"),
        suspense("wait", async {
            fragment([
                Html::Head(vec![
                    h("meta").attr("name", "robots").attr("content", "noindex"),
                ]),
                h("p").text("async-body"),
            ])
        }),
        raw("</body></html>"),
    ]);
    let async_html = render_to_string(async_tree).await;
    assert_eq!(
        async_html,
        "<!doctype html><html><head><title>Raw</title><meta name=\"robots\" content=\"noindex\"></head><body><p>async-body</p></body></html>"
    );

    // Streaming shell path with raw </head> (head_close_offset is None).
    let stream_tree = fragment([
        raw("<!doctype html><html><head><title>Raw</title></head><body>"),
        Html::Head(vec![
            h("link").attr("rel", "stylesheet").attr("href", "/raw.css"),
        ]),
        h("p").text("stream-body"),
        raw("</body></html>"),
    ]);
    let mut chunks = Vec::new();
    let mut stream = render_stream(stream_tree);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0], "<!doctype html><html><head><title>Raw</title>");
    assert_eq!(chunks[1], "<link rel=\"stylesheet\" href=\"/raw.css\">");
    assert_eq!(chunks[2], "</head><body><p>stream-body</p></body></html>");
    assert_eq!(
        chunks.concat(),
        "<!doctype html><html><head><title>Raw</title><link rel=\"stylesheet\" href=\"/raw.css\"></head><body><p>stream-body</p></body></html>"
    );

    // BufferedPiece::HeadSlot path when <head> appears after a Suspense boundary.
    let head_after_suspense = fragment([
        suspense("wait", async {
            fragment([
                Html::Head(vec![h("meta").attr("name", "slot").attr("content", "ok")]),
                h("span").text("before"),
            ])
        }),
        h("head").child(h("title").text("Late")),
    ]);
    let late_html = render_to_string(head_after_suspense).await;
    assert_eq!(
        late_html,
        "<span>before</span><head><title>Late</title><meta name=\"slot\" content=\"ok\"></head>"
    );
}

#[tokio::test]
async fn deeply_nested_suspense_wave_order_depth_40() {
    const DEPTH: usize = 40;
    fn build_nested(depth: usize) -> Html {
        if depth == 0 {
            return fragment([
                Html::Head(vec![h("meta").attr("name", "depth").attr("content", "40")]),
                h("em").text("leaf"),
            ]);
        }
        fragment([
            text(format!("[open-{depth}]")),
            suspense(
                format!("fb-{depth}"),
                async move { build_nested(depth - 1) },
            ),
            text(format!("[close-{depth}]")),
        ])
    }

    let doc = document(
        "en",
        h("head").child(h("title").text("Deep")),
        h("body").child(build_nested(DEPTH)),
    );
    let rendered = render_to_string(doc).await;

    let mut expected = String::from(
        "<!doctype html><html lang=\"en\"><head><title>Deep</title><meta name=\"depth\" content=\"40\"></head><body>",
    );
    for d in (1..=DEPTH).rev() {
        expected.push_str(&format!("[open-{d}]"));
    }
    expected.push_str("<em>leaf</em>");
    for d in 1..=DEPTH {
        expected.push_str(&format!("[close-{d}]"));
    }
    expected.push_str("</body></html>");
    assert_eq!(rendered, expected);
}

#[tokio::test]
async fn deferred_head_template_swapping_in_single_buffer_chunks() {
    // Normal deferred chunk emits cordis-c-{id}, then cordis-head-{id}, then swap script, then tail.
    let page = document(
        "en",
        h("head").child(h("title").text("Shell")),
        h("body").child(suspense("loading", async {
            fragment([
                Html::Head(vec![
                    h("title").text("Swapped"),
                    h("meta")
                        .attr("name", "description")
                        .attr("content", "deferred"),
                ]),
                h("article").text("content"),
            ])
        })),
    );
    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 5);
    assert_eq!(chunks[0], "<!doctype html><html lang=\"en\"><head>");
    assert_eq!(chunks[1], "<title>Shell</title>");
    assert!(chunks[2].starts_with("</head><body>"));
    assert!(!chunks[2].ends_with("</body></html>"));
    assert!(chunks[3].starts_with("<script>window.$cordisRC="));
    let deferred = &chunks[4];
    let pos_body = deferred
        .find(
            "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>content</article></template>",
        )
        .expect("body template missing");
    let pos_head = deferred
        .find("<template id=\"cordis-head-0\"><title>Swapped</title><meta name=\"description\" content=\"deferred\"></template>")
        .expect("head template missing");
    let pos_script = deferred
        .find("<script>$cordisRC(0)</script>")
        .expect("swap script missing");
    let pos_tail = deferred
        .find("</body></html>")
        .expect("closing tail missing");
    assert!(pos_body < pos_head && pos_head < pos_script && pos_script < pos_tail);

    // Terminal cleanup chunk also emits cordis-c-{id}, then cordis-head-{id}, then swap script.
    let strict_doc = document(
        "en",
        h("head"),
        h("body").child(try_suspense_with_error_fallback(
            "loading",
            fragment([
                Html::Head(vec![h("title").text("Error Title")]),
                h("p").text("fallback-body"),
            ]),
            async { Err::<Html, _>("boom") },
        )),
    );
    let mut strict_stream = render_stream_with_options(
        strict_doc,
        RenderOptions::new().with_error_mode(ErrorMode::Strict),
    );
    let _shell = strict_stream.next().await.unwrap().unwrap();
    let _rt = strict_stream.next().await.unwrap().unwrap();
    let cleanup = strict_stream.next().await.unwrap().unwrap();
    let c_body = cleanup
        .find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>fallback-body</p></template>")
        .expect("cleanup body template missing");
    let c_head = cleanup
        .find("<template id=\"cordis-head-0\"><title>Error Title</title></template>")
        .expect("cleanup head template missing");
    let c_script = cleanup
        .find("<script>$cordisRC(0)</script>")
        .expect("cleanup swap script missing");
    assert!(c_body < c_head && c_head < c_script);
    assert!(cleanup.ends_with("</body></html>"));
    assert_eq!(
        strict_stream.next().await.unwrap().unwrap_err(),
        SsrError::Deferred("boom".to_owned())
    );
}

#[tokio::test]
async fn template_breakout_neutralization_for_into_html_and_into_deferred_html() {
    let make_attack_response = || FragmentResponse {
        slot_id: 0,
        head: vec![
            HeadElement::Meta {
                name: "description".to_owned(),
                content: "first".to_owned(),
            },
            HeadElement::Meta {
                name: "DESCRIPTION".to_owned(),
                content: "second".to_owned(),
            },
            HeadElement::Style("div{}</style></TEMPLATE>".to_owned()),
        ],
        body: FragmentBody::Markup(
            "<p>ok</p></template><script>a()</script></TEMPLATE></TeMpLaTe>".to_owned(),
        ),
    };

    // Standalone FragmentResponse::into_html strips </template> and <script> and deduplicates head via renderer.
    let sync_rendered = render_sync(make_attack_response().into_html().expect("into_html"));
    assert!(!sync_rendered.to_ascii_lowercase().contains("</template"));
    assert!(!sync_rendered.to_ascii_lowercase().contains("<script"));
    assert!(!sync_rendered.contains("a()"));
    assert!(sync_rendered.contains("<p>ok</p>"));
    assert_eq!(sync_rendered.matches("DESCRIPTION").count(), 1);
    assert!(!sync_rendered.contains("content=\"first\""));

    // Deferred streaming with FragmentResponse::into_deferred_html also strips </template> and <script>.
    let deferred_page = document(
        "en",
        h("head"),
        h("body").child(suspense("loading", async move {
            make_attack_response()
                .into_deferred_html()
                .expect("into_deferred_html")
        })),
    );
    let mut chunks = Vec::new();
    let mut stream = render_stream(deferred_page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    assert_eq!(chunks.len(), 3);
    let deferred = &chunks[2];
    assert!(
        deferred.contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p></template>")
    );
    assert!(!deferred.contains("a()"));
    assert!(deferred.contains(
        r#"<template id="cordis-head-0"><meta name="DESCRIPTION" content="second"><style>div{}<\/style><\/TEMPLATE></style></template>"#
    ));
    assert!(!deferred.contains("content=\"first\""));

    // into_deferred_html handles Text and Error bodies identically.
    let text_res = FragmentResponse {
        slot_id: 1,
        head: Vec::new(),
        body: FragmentBody::Text("<b>hi</b>".to_owned()),
    };
    assert_eq!(
        render_sync(text_res.into_deferred_html().expect("text deferred")),
        "&lt;b&gt;hi&lt;/b&gt;"
    );
    let err_res = FragmentResponse {
        slot_id: 2,
        head: Vec::new(),
        body: FragmentBody::Error("guest err".to_owned()),
    };
    assert_eq!(
        err_res.into_deferred_html().err(),
        Some(SsrError::Deferred("guest err".to_owned()))
    );
}

#[tokio::test]
async fn split_head_chunks_and_buffered_assembly_byte_for_byte_equivalence() {
    let make_doc = || {
        document(
            "en",
            h("head")
                .child(h("title").text("Initial"))
                .child(h("meta").attr("name", "description").attr("content", "v1"))
                .child(
                    h("link")
                        .attr("rel", "stylesheet")
                        .attr("href", "/base.css"),
                ),
            h("body").child(fragment([
                Html::Head(vec![
                    h("title").text("Hoisted"),
                    h("meta").attr("name", "DESCRIPTION").attr("content", "v2"),
                    h("link")
                        .attr("rel", "stylesheet")
                        .attr("href", "/base.css"),
                    h("link")
                        .attr("rel", "stylesheet")
                        .attr("href", "/page.css"),
                ]),
                h("main").child(h("h1").text("Hello")),
            ])),
        )
    };

    let expected = "<!doctype html><html lang=\"en\"><head><title>Hoisted</title><meta name=\"DESCRIPTION\" content=\"v2\"><link rel=\"stylesheet\" href=\"/base.css\"><link rel=\"stylesheet\" href=\"/page.css\"></head><body><main><h1>Hello</h1></main></body></html>";

    // Synchronous buffered fast path (wave.is_empty()).
    let buffered = render_sync(make_doc());
    assert_eq!(buffered, expected);

    // String stream emits 3 non-empty split shell chunks: prefix, head, suffix.
    let mut str_chunks = Vec::new();
    let mut str_stream = render_stream(make_doc());
    while let Some(item) = str_stream.next().await {
        let chunk = item.expect("str chunk");
        assert!(!chunk.is_empty(), "stream must not yield empty chunks");
        str_chunks.push(chunk);
    }
    assert_eq!(str_chunks.len(), 3);
    assert_eq!(str_chunks[0], "<!doctype html><html lang=\"en\"><head>");
    assert_eq!(
        str_chunks[1],
        "<title>Hoisted</title><meta name=\"DESCRIPTION\" content=\"v2\"><link rel=\"stylesheet\" href=\"/base.css\"><link rel=\"stylesheet\" href=\"/page.css\">"
    );
    assert_eq!(
        str_chunks[2],
        "</head><body><main><h1>Hello</h1></main></body></html>"
    );
    assert_eq!(str_chunks.concat(), expected);

    // Byte stream emits the exact same 3 non-empty zero-copy Bytes chunks.
    let mut byte_chunks = Vec::new();
    let mut byte_stream = render_byte_stream(make_doc());
    while let Some(item) = byte_stream.next().await {
        let chunk = item.expect("byte chunk");
        assert!(!chunk.is_empty(), "byte stream must not yield empty chunks");
        byte_chunks.push(chunk);
    }
    assert_eq!(byte_chunks.len(), 3);
    let byte_joined =
        String::from_utf8(byte_chunks.iter().flat_map(|b| b.iter().copied()).collect())
            .expect("valid utf8");
    assert_eq!(byte_joined, expected);
}

#[tokio::test]
async fn missing_head_close_emits_head_before_shell_in_buffered_and_streaming() {
    let make_tree = || {
        fragment([
            h("div").text("body-only"),
            Html::Head(vec![
                h("meta").attr("name", "robots").attr("content", "noindex"),
            ]),
        ])
    };
    let expected = "<meta name=\"robots\" content=\"noindex\"><div>body-only</div>";

    // Buffered fast path.
    assert_eq!(render_sync(make_tree()), expected);

    // Streaming path: head chunk first, then full shell chunk (no empty prefix).
    let mut chunks = Vec::new();
    let mut stream = render_stream(make_tree());
    while let Some(item) = stream.next().await {
        let chunk = item.expect("chunk");
        assert!(!chunk.is_empty());
        chunks.push(chunk);
    }
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0], "<meta name=\"robots\" content=\"noindex\">");
    assert_eq!(chunks[1], "<div>body-only</div>");
    assert_eq!(chunks.concat(), expected);

    // Byte stream matches identically.
    let mut byte_chunks = Vec::new();
    let mut byte_stream = render_byte_stream(make_tree());
    while let Some(item) = byte_stream.next().await {
        let chunk = item.expect("byte chunk");
        assert!(!chunk.is_empty());
        byte_chunks.push(chunk);
    }
    assert_eq!(byte_chunks.len(), 2);
    assert_eq!(
        byte_chunks[0].as_ref(),
        b"<meta name=\"robots\" content=\"noindex\">"
    );
    assert_eq!(byte_chunks[1].as_ref(), b"<div>body-only</div>");

    // Raw </head> at offset 0 omits empty prefix chunk.
    let at_zero = fragment([
        raw("</head><body>hi</body>"),
        Html::Head(vec![h("title").text("Zero")]),
    ]);
    let mut zero_chunks = Vec::new();
    let mut zero_stream = render_stream(at_zero);
    while let Some(item) = zero_stream.next().await {
        let chunk = item.expect("chunk");
        assert!(!chunk.is_empty());
        zero_chunks.push(chunk);
    }
    assert_eq!(
        zero_chunks,
        vec!["<title>Zero</title>", "</head><body>hi</body>"]
    );
}

#[tokio::test]
async fn empty_head_buf_and_empty_html_fast_paths() {
    // Empty head_buf returns single shell chunk in streams and returns current directly in buffered.
    let make_doc = || document("en", h("head"), h("body").child(h("p").text("plain")));
    let expected = "<!doctype html><html lang=\"en\"><head></head><body><p>plain</p></body></html>";

    assert_eq!(render_sync(make_doc()), expected);

    let mut chunks = Vec::new();
    let mut stream = render_stream(make_doc());
    while let Some(item) = stream.next().await {
        let chunk = item.expect("chunk");
        assert!(!chunk.is_empty());
        chunks.push(chunk);
    }
    assert_eq!(chunks, vec![expected]);

    let mut byte_chunks = Vec::new();
    let mut byte_stream = render_byte_stream(make_doc());
    while let Some(item) = byte_stream.next().await {
        let chunk = item.expect("byte chunk");
        assert!(!chunk.is_empty());
        byte_chunks.push(chunk);
    }
    assert_eq!(byte_chunks.len(), 1);
    assert_eq!(byte_chunks[0].as_ref(), expected.as_bytes());

    // Html::Empty yields zero chunks (never an empty chunk).
    let mut empty_stream = render_byte_stream(Html::Empty);
    assert!(empty_stream.next().await.is_none());
}

#[tokio::test]
async fn pending_suspense_with_hoisted_head_preserves_closing_tail_truncation_and_order() {
    let page = document(
        "en",
        h("head").child(h("title").text("Streaming App")),
        h("body")
            .child(Html::Head(vec![
                h("link").attr("rel", "stylesheet").attr("href", "/app.css"),
            ]))
            .child(suspense(h("span").text("loading"), async {
                h("section").text("loaded")
            })),
    );

    let mut chunks = Vec::new();
    let mut byte_stream = render_byte_stream(page);
    while let Some(item) = byte_stream.next().await {
        let chunk = item.expect("byte chunk");
        assert!(!chunk.is_empty(), "must not emit empty Bytes chunks");
        chunks.push(String::from_utf8(chunk.to_vec()).expect("valid utf8"));
    }

    // 0: shell_prefix, 1: shell_head, 2: shell_suffix (truncated), 3: swap runtime, 4: deferred + tail
    assert_eq!(chunks.len(), 5);
    assert_eq!(chunks[0], "<!doctype html><html lang=\"en\"><head>");
    assert_eq!(
        chunks[1],
        "<title>Streaming App</title><link rel=\"stylesheet\" href=\"/app.css\">"
    );
    assert!(chunks[2].starts_with("</head><body>"));
    assert!(chunks[2].contains(
        "<template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>loading</span><!--/cordis-s-0-->"
    ));
    assert!(
        !chunks[2].ends_with("</body></html>"),
        "closing document tail must be truncated before slicing"
    );
    assert!(chunks[3].starts_with("<script>window.$cordisRC="));
    assert!(chunks[3].ends_with("</script>"));
    assert!(chunks[4].contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><section>loaded</section></template>"
    ));
    assert!(chunks[4].contains("<script>$cordisRC(0)</script></body></html>"));
}

#[tokio::test]
async fn render_stream_sanitizes_dangerous_attrs_in_shell_and_deferred_chunks() {
    let page = document(
        "en",
        h("head").child(
            HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "javascript:alert(1)".to_owned(),
            }
            .into_html(),
        ),
        h("body")
            .child(
                h("a")
                    .attr("href", "javascript:alert(1)")
                    .attr("onclick", "evil()")
                    .attr("ONERROR", "evil2()")
                    .attr("srcdoc", "<script>x</script>")
                    .attr("class", "shell-link")
                    .text("shell"),
            )
            .child(h("img").attr("src", "vbscript:msgbox(1)").attr(
                "srcset",
                "javascript:evil() 1x, https://example.com/safe.png 2x",
            ))
            .child(suspense("loading", async {
                fragment([
                    h("form")
                        .attr("action", "data:text/html,<script>1</script>")
                        .child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
                    h("video").attr("poster", "vbscript:evil"),
                    h("blockquote").attr("cite", "data:text/plain,evil"),
                    h("object").attr("data", "javascript:evil"),
                    h("use").attr("xlink:href", "DATA:image/svg+xml,evil"),
                    h("iframe")
                        .attr("src", "https://example.com/ok")
                        .attr("SRCDOC", "<b>blocked</b>")
                        .attr("onclick", "blocked()"),
                    h("a").attr("href", "/safe-deferred").text("ok"),
                ])
            })),
    );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    let full = chunks.concat();

    assert!(!full.contains("onclick"));
    assert!(!full.contains("ONERROR"));
    assert!(!full.contains("srcdoc"));
    assert!(!full.contains("SRCDOC"));
    assert!(!full.contains("javascript:"));
    assert!(!full.contains("JAVASCRIPT:"));
    assert!(!full.contains("vbscript:"));
    assert!(!full.contains("data:text/html"));
    assert!(!full.contains("data:text/plain"));
    assert!(!full.contains("DATA:image/svg+xml"));

    assert!(full.contains(r#"<link rel="stylesheet" href="about:blank">"#));
    assert!(full.contains(r#"<a href="about:blank" class="shell-link">shell</a>"#));
    assert!(full.contains(
        r#"<img src="about:blank" srcset="about:blank 1x, https://example.com/safe.png 2x">"#
    ));
    assert!(full.contains(
        r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#
    ));
    assert!(full.contains(r#"<video poster="about:blank"></video>"#));
    assert!(full.contains(r#"<blockquote cite="about:blank"></blockquote>"#));
    assert!(full.contains(r#"<object data="about:blank"></object>"#));
    assert!(full.contains(r#"<use xlink:href="about:blank"></use>"#));
    assert!(full.contains(r#"<iframe src="https://example.com/ok"></iframe>"#));
    assert!(full.contains(r#"<a href="/safe-deferred">ok</a>"#));
}
