//! Escaped-by-default streaming server-side HTML renderer for Cordis.
//!
//! # Highlights
//! - Zero-allocation `Cow::Borrowed` fast paths for [`escape_text`], [`escape_attr`],
//!   and [`escape_style`].
//! - Compile-time `&'static str` element tag and attribute names to prevent dynamic
//!   tag/attribute injection.
//! - Full support for all 13 HTML5 void tags ([`VOID_TAGS`]).
//! - Inline `<style>` breakout protection (`</` -> `<\/`).
//! - Out-of-order `Suspense` streaming driven by `FuturesUnordered` with nested
//!   `Suspense` support, optional CSP `nonce` attributes on emitted swap `<script>`
//!   tags, and `FALLBACK` / `Strict` error boundaries.
//! - Ordered [`RenderHead`] plugin hook registry and binary `postcard` WASM fragment
//!   envelopes.
//! - Runtime-agnostic `futures-util` byte streams compatible with
//!   `cordis-server`'s `BoxByteStream` on both native and `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

mod escape;
mod head;
mod html;
mod stream;
mod wasm;

pub use escape::{
    VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template, escape_text,
    is_void_tag, sanitize_url_attr,
};
pub use head::{
    PageInfo, RENDER_HEAD_EVENT, RenderHead, RenderHeadHook, dedupe_head_elements,
    dedupe_head_nodes,
};
pub use html::{
    ClientDirective, Element, FALLBACK, Html, SsrError, decode_island_props, document,
    encode_island_props, fragment, h, island, island_raw, island_raw_with_directive,
    island_with_directive, raw, script_json, script_json_raw, style, suspense, text, try_suspense,
    try_suspense_with_error_fallback,
};
pub use stream::{
    BoxByteStream, ByteStream, DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_RENDER_TIMEOUT, ErrorMode,
    HtmlStream, RenderOptions, into_box_byte_stream, render_byte_stream,
    render_byte_stream_with_options, render_stream, render_stream_with_options, render_to_string,
    render_to_string_with_options, write_island_open, write_island_open_with_encoded_props,
};
pub use wasm::{
    FragmentBody, FragmentRequest, FragmentResponse, HeadElement, decode_fragment_request,
    decode_fragment_response, encode_fragment_request, encode_fragment_response,
};

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use futures_util::FutureExt;

    use super::*;

    fn render_sync(html: Html) -> String {
        render_to_string(html)
            .now_or_never()
            .expect("synchronous tree must resolve immediately")
    }

    #[test]
    fn escape_text_zero_alloc_and_xss() {
        let clean = "Hello, Cordis 123!";
        let escaped = escape_text(clean);
        assert!(matches!(escaped, Cow::Borrowed(_)));
        assert_eq!(escaped.as_ref(), clean);

        let xss = "<script>alert('xss' & \"1\")</script>";
        let escaped_xss = escape_text(xss);
        assert!(matches!(escaped_xss, Cow::Owned(_)));
        assert_eq!(
            escaped_xss.as_ref(),
            "&lt;script&gt;alert('xss' &amp; \"1\")&lt;/script&gt;"
        );
    }

    #[test]
    fn escape_attr_zero_alloc_and_quotes() {
        let clean = "/dashboard/items?page=1";
        let escaped = escape_attr(clean);
        assert!(matches!(escaped, Cow::Borrowed(_)));
        assert_eq!(escaped.as_ref(), clean);

        let dirty = "\" onmouseover='alert(1)' & <tag>";
        let escaped_dirty = escape_attr(dirty);
        assert!(matches!(escaped_dirty, Cow::Owned(_)));
        assert_eq!(
            escaped_dirty.as_ref(),
            "&quot; onmouseover=&#39;alert(1)&#39; &amp; &lt;tag&gt;"
        );
    }

    #[test]
    fn escape_style_blocks_closing_tag_breakout() {
        let clean = "body { color: #111; background: linear-gradient(90deg, red, blue); }";
        let safe = escape_style(clean);
        assert!(matches!(safe, Cow::Borrowed(_)));
        assert_eq!(safe.as_ref(), clean);

        let attack = "body{} </style><script>alert(1)</script> </STYLE> <";
        let escaped = escape_style(attack);
        assert!(matches!(escaped, Cow::Owned(_)));
        assert_eq!(
            escaped.as_ref(),
            r"body{} <\/style><script>alert(1)<\/script> <\/STYLE> <"
        );
        assert!(!escaped.contains("</"));
    }

    #[test]
    fn all_13_html5_void_tags_have_no_closing_tag() {
        assert_eq!(VOID_TAGS.len(), 13);
        let mut expected = String::new();
        let mut nodes = Vec::with_capacity(VOID_TAGS.len());
        for &tag in &VOID_TAGS {
            assert!(is_void_tag(tag));
            assert!(is_void_tag(&tag.to_ascii_uppercase()));
            nodes.push(h(tag).attr("data-v", "1"));
            expected.push_str(&format!("<{tag} data-v=\"1\">"));
        }
        assert!(!is_void_tag("div"));
        assert!(!is_void_tag("span"));

        let rendered = render_sync(fragment(nodes));
        assert_eq!(rendered, expected);
        for &tag in &VOID_TAGS {
            assert!(!rendered.contains(&format!("</{tag}>")));
        }
    }

    #[test]
    fn style_helper_and_defense_in_depth_names() {
        let tree = fragment([
            style("a { color: red; } </style><img src=x onerror=alert(1)>"),
            h("div")
                .attr("on click", "bad()")
                .attr("data-ok", "a&b\"c")
                .flag("hidden")
                .child(h("bad>tag").text("kept")),
        ]);
        let rendered = render_sync(tree);
        assert_eq!(
            rendered,
            r#"<style>a { color: red; } <\/style><img src=x onerror=alert(1)></style><div data-ok="a&amp;b&quot;c" hidden>kept</div>"#
        );
    }

    #[test]
    fn render_head_hook_ordering_and_escaping() {
        let mut head = RenderHead::new();
        head.register_fn(|info| {
            vec![
                h("meta")
                    .attr("name", "x-path")
                    .attr("content", info.path.clone()),
            ]
        })
        .register_fn(|_| vec![style("body{margin:0}</style>")])
        .register_fn(|_| vec![h("link").attr("rel", "canonical").attr("href", "/home")]);

        let info = PageInfo::new("/a?x=1&y=\"2\"", "Cordis <SSR> & More");
        let doc = head.document("en", &info, h("body").child(h("main").text("ok")));
        let rendered = render_sync(doc);

        assert!(rendered.starts_with("<!doctype html><html lang=\"en\"><head>"));
        assert!(rendered.contains("<title>Cordis &lt;SSR&gt; &amp; More</title>"));
        let pos_meta = rendered
            .find("<meta name=\"x-path\" content=\"/a?x=1&amp;y=&quot;2&quot;\">")
            .expect("meta hook missing");
        let pos_style = rendered
            .find(r"<style>body{margin:0}<\/style></style>")
            .expect("style hook missing");
        let pos_link = rendered
            .find("<link rel=\"canonical\" href=\"/home\">")
            .expect("link hook missing");
        assert!(pos_meta < pos_style && pos_style < pos_link);
    }

    #[test]
    fn postcard_fragment_envelope_round_trip() {
        let req = FragmentRequest {
            slot_id: 42,
            plugin: "dashboard-plugin".to_owned(),
            fragment: "stats-card".to_owned(),
            path: "/dashboard".to_owned(),
            props: vec![1, 2, 3, 4],
        };
        let req_bytes = encode_fragment_request(&req).expect("encode request");
        assert!(!req_bytes.is_empty());
        let decoded_req = decode_fragment_request(&req_bytes).expect("decode request");
        assert_eq!(decoded_req, req);

        let res = FragmentResponse {
            slot_id: 42,
            head: vec![
                HeadElement::Meta {
                    name: "description".to_owned(),
                    content: "A & B".to_owned(),
                },
                HeadElement::Style("p{}</style>".to_owned()),
            ],
            body: FragmentBody::Text("<script>alert(1)</script>".to_owned()),
        };
        let res_bytes = encode_fragment_response(&res).expect("encode response");
        let decoded_res = decode_fragment_response(&res_bytes).expect("decode response");
        assert_eq!(decoded_res, res);

        // `FragmentResponse::into_html` preserves `head` automatically without manual cloning.
        let html = decoded_res.into_html().expect("text body into_html");
        let rendered = render_sync(html);
        assert_eq!(
            rendered,
            r#"<meta name="description" content="A &amp; B"><style>p{}<\/style></style>&lt;script&gt;alert(1)&lt;/script&gt;"#
        );

        let err_res = FragmentResponse {
            slot_id: 7,
            head: Vec::new(),
            body: FragmentBody::Error("plugin trap".to_owned()),
        };
        assert_eq!(
            err_res.into_html().err(),
            Some(SsrError::Deferred("plugin trap".to_owned()))
        );
    }

    #[test]
    fn is_void_tag_lengths_1_through_7_mixed_case() {
        // Length 1: none are void tags.
        for tag in ["a", "b", "i", "p", "P", "A"] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 2: br, hr
        for tag in ["br", "BR", "Br", "hr", "Hr", "HR"] {
            assert!(is_void_tag(tag), "{tag} must be void");
        }
        for tag in ["dd", "dl", "dt", "h1", "li", "ol", "td", "th", "tr", "ul"] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 3: col, img, wbr
        for tag in ["col", "CoL", "img", "IMG", "wbr", "WbR"] {
            assert!(is_void_tag(tag), "{tag} must be void");
        }
        for tag in ["div", "nav", "pre", "sub", "sup", "svg"] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 4: area, base, link, meta
        for tag in [
            "area", "ArEa", "base", "BASE", "link", "LiNk", "meta", "MeTa",
        ] {
            assert!(is_void_tag(tag), "{tag} must be void");
        }
        for tag in ["body", "code", "form", "head", "html", "main", "span"] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 5: embed, input, track
        for tag in ["embed", "EmBeD", "input", "INPUT", "track", "TrAcK"] {
            assert!(is_void_tag(tag), "{tag} must be void");
        }
        for tag in [
            "aside", "audio", "label", "style", "table", "tbody", "title",
        ] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 6: source
        for tag in ["source", "SOURCE", "SoUrCe"] {
            assert!(is_void_tag(tag), "{tag} must be void");
        }
        for tag in ["button", "canvas", "footer", "header", "script", "select"] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
        // Length 7+: none are void tags.
        for tag in ["article", "section", "details", "summary", "template", ""] {
            assert!(!is_void_tag(tag), "{tag} must not be void");
        }
    }

    #[test]
    fn escape_template_neutralizes_case_insensitive_breakout() {
        let clean = "<p>hello <b>world</b></p>";
        let safe = escape_template(clean);
        assert!(matches!(safe, Cow::Borrowed(_)));
        assert_eq!(safe.as_ref(), clean);

        let attack = "hi</template><script>alert(1)</script></TEMPLATE ></TeMpLaTe>";
        let escaped = escape_template(attack);
        assert!(matches!(escaped, Cow::Owned(_)));
        assert!(!escaped.to_ascii_lowercase().contains("</template"));
        assert!(escaped.contains("&lt;/template><script>alert(1)</script>"));
        assert!(escaped.contains("&lt;/TEMPLATE >"));
        assert!(escaped.contains("&lt;/TeMpLaTe>"));

        // FragmentBody::Markup automatically neutralizes </template breakout sequences.
        let frag = FragmentResponse {
            slot_id: 1,
            head: Vec::new(),
            body: FragmentBody::Markup("ok</TeMpLaTe><script>evil()</script>".to_owned()),
        };
        let rendered = render_sync(frag.into_html().expect("markup into_html"));
        assert!(!rendered.to_ascii_lowercase().contains("</template"));
        assert!(rendered.contains("&lt;/TeMpLaTe><script>evil()</script>"));
    }

    #[test]
    fn fragment_response_head_injected_into_document_head() {
        let frag = FragmentResponse {
            slot_id: 9,
            head: vec![
                HeadElement::Meta {
                    name: "robots".to_owned(),
                    content: "noindex".to_owned(),
                },
                HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/plugin.css".to_owned(),
                },
            ],
            body: FragmentBody::Markup("<p>plugin</p>".to_owned()),
        };
        let doc = document(
            "en",
            h("head").child(h("title").text("App")),
            h("body").child(frag.into_html().expect("frag html")),
        );
        let rendered = render_sync(doc);
        let pos_meta = rendered
            .find("<meta name=\"robots\" content=\"noindex\">")
            .expect("meta injected");
        let pos_link = rendered
            .find("<link rel=\"stylesheet\" href=\"/plugin.css\">")
            .expect("link injected");
        let pos_close_head = rendered.find("</head>").expect("</head> present");
        let pos_body_content = rendered.find("<p>plugin</p>").expect("body present");
        assert!(pos_meta < pos_close_head);
        assert!(pos_link < pos_close_head);
        assert!(pos_close_head < pos_body_content);
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod async_streaming_tests {
        use std::time::Duration;

        use bytes::Bytes;
        use futures_util::StreamExt;

        use super::*;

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
            assert!(chunks[3].contains(
                "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner-ready</b></template>"
            ));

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
        async fn deferred_chunk_escapes_template_breakout_and_preserves_head() {
            let frag = FragmentResponse {
                slot_id: 0,
                head: vec![HeadElement::Style("h1{color:red}</style>".to_owned())],
                body: FragmentBody::Markup(
                    "<p>safe</p></TEMPLATE><script>alert(1)</script>".to_owned(),
                ),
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
            // Body template contains neutralized </TEMPLATE so it cannot break out.
            assert!(deferred.contains(
                "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>safe</p>&lt;/TEMPLATE><script>alert(1)</script></template>"
            ));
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
            let raw_html =
                String::from_utf8(raw_bytes.iter().flat_map(|b| b.iter().copied()).collect())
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

            let custom = try_suspense_with_error_fallback(
                "loading",
                h("aside").text("custom fallback"),
                async { Err::<Html, _>("failed") },
            );
            let rendered = render_to_string(custom).await;
            assert_eq!(rendered, "<aside>custom fallback</aside>");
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
            assert_eq!(chunks.len(), 3);
            assert!(chunks[0].contains("<title>Shell Title</title>"));
            assert!(chunks[0].contains("<link rel=\"stylesheet\" href=\"/app.css\">"));
            // Deferred head template includes the updated title and new widget.css once,
            // while skipping /app.css which was already emitted in the shell.
            assert!(chunks[2].contains(
                "<template id=\"cordis-head-0\"><title>Deferred Title</title><link rel=\"stylesheet\" href=\"/widget.css\"></template>"
            ));
            assert!(!chunks[2].contains("/app.css"));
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
            assert_eq!(chunks.len(), 1);
            assert_eq!(
                chunks[0],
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
            assert_eq!(chunks.len(), 3);
            let deferred = &chunks[2];
            let pos_body = deferred
                .find("<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>content</article></template>")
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

            // Standalone FragmentResponse::into_html neutralizes </template and deduplicates head via renderer.
            let sync_rendered = render_sync(make_attack_response().into_html().expect("into_html"));
            assert!(!sync_rendered.to_ascii_lowercase().contains("</template"));
            assert!(
                sync_rendered
                    .contains("&lt;/template><script>a()</script>&lt;/TEMPLATE>&lt;/TeMpLaTe>")
            );
            assert_eq!(sync_rendered.matches("DESCRIPTION").count(), 1);
            assert!(!sync_rendered.contains("content=\"first\""));

            // Deferred streaming with FragmentResponse::into_deferred_html neutralizes </template once in HtmlStream.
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
            assert!(deferred.contains(
                "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>ok</p>&lt;/template><script>a()</script>&lt;/TEMPLATE>&lt;/TeMpLaTe></template>"
            ));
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
    }

    #[test]
    fn escape_script_json_zero_alloc_and_breakout_protection() {
        let clean = r#"{"ok":true,"count":42,"label":"Cordis SSR"}"#;
        let borrowed = escape_script_json(clean);
        assert!(matches!(borrowed, Cow::Borrowed(_)));
        assert_eq!(borrowed.as_ref(), clean);

        let attack =
            "{\"html\":\"</script><!--<img &>\u{2028}line\u{2029}para\",\"utf8\":\"日本語🚀\"}";
        let escaped = escape_script_json(attack);
        assert!(matches!(escaped, Cow::Owned(_)));
        assert_eq!(
            escaped.as_ref(),
            r#"{"html":"\u003c/script\u003e\u003c!--\u003cimg \u0026\u003e\u2028line\u2029para","utf8":"日本語🚀"}"#
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        assert!(!escaped.contains('\u{2028}'));
        assert!(!escaped.contains('\u{2029}'));
    }

    #[test]
    fn script_json_and_script_json_raw_emit_safe_application_json_script() {
        #[derive(serde::Serialize)]
        struct State<'a> {
            user: &'a str,
            bio: &'a str,
        }
        let state = State {
            user: "alice",
            bio: "</script><!-- & >\u{2028}\u{2029}",
        };
        let node = script_json("cordis-state", &state).expect("serialize script json");
        let rendered = render_sync(node);
        assert!(rendered.starts_with("<script id=\"cordis-state\" type=\"application/json\">"));
        assert!(rendered.ends_with("</script>"));
        assert!(!rendered.contains("<@/script>"));
        assert!(rendered.contains(r"\u003c/script\u003e\u003c!-- \u0026 \u003e\u2028\u2029"));

        let raw_node = script_json_raw("raw-state", "{\"a\":\"<b>&</b>\"}");
        let raw_rendered = render_sync(raw_node);
        assert_eq!(
            raw_rendered,
            r#"<script id="raw-state" type="application/json">{"a":"\u003cb\u003e\u0026\u003c/b\u003e"}</script>"#
        );
    }

    #[test]
    fn keyed_head_deduplication_across_hooks_shell_and_fragment_response() {
        let mut head = RenderHead::new();
        head.register_fn(|_| {
            vec![
                h("title").text("Hook 1 Title"),
                h("meta")
                    .attr("name", "description")
                    .attr("content", "first"),
                h("meta")
                    .attr("property", "og:title")
                    .attr("content", "OG 1"),
                h("link").attr("rel", "canonical").attr("href", "/v1"),
                h("link")
                    .attr("rel", "stylesheet")
                    .attr("href", "/base.css"),
            ]
        })
        .register_fn(|_| {
            vec![
                h("title").text("Hook 2 Title"),
                h("meta").attr("charset", "utf-8"),
                h("meta")
                    .attr("name", "DESCRIPTION")
                    .attr("content", "second"),
                h("meta")
                    .attr("property", "OG:TITLE")
                    .attr("content", "OG 2"),
                h("link").attr("rel", "canonical").attr("href", "/v2"),
                h("link")
                    .attr("rel", "stylesheet")
                    .attr("href", "/base.css"),
                h("link")
                    .attr("rel", "stylesheet")
                    .attr("href", "/theme.css"),
            ]
        });

        let frag = FragmentResponse {
            slot_id: 1,
            head: vec![
                HeadElement::Meta {
                    name: "description".to_owned(),
                    content: "from-wasm".to_owned(),
                },
                HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/base.css".to_owned(),
                },
                HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/wasm.css".to_owned(),
                },
                HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/wasm.css".to_owned(),
                },
            ],
            body: FragmentBody::Text("hello".to_owned()),
        };

        let info = PageInfo::new("/home", "Default Title");
        let doc = head.document(
            "en",
            &info,
            h("body").child(frag.into_html().expect("frag html")),
        );
        let rendered = render_sync(doc);

        assert_eq!(rendered.matches("<title>").count(), 1);
        assert!(rendered.contains("<title>Hook 2 Title</title>"));
        assert_eq!(rendered.matches("charset=\"utf-8\"").count(), 1);
        assert_eq!(
            rendered.matches("description").count() + rendered.matches("DESCRIPTION").count(),
            1
        );
        assert!(rendered.contains("<meta name=\"description\" content=\"from-wasm\">"));
        assert_eq!(rendered.matches("OG:TITLE").count(), 1);
        assert!(rendered.contains("<meta property=\"OG:TITLE\" content=\"OG 2\">"));
        assert_eq!(rendered.matches("rel=\"canonical\"").count(), 1);
        assert!(rendered.contains("<link rel=\"canonical\" href=\"/v2\">"));
        assert_eq!(rendered.matches("/base.css").count(), 1);
        assert_eq!(rendered.matches("/theme.css").count(), 1);
        assert_eq!(rendered.matches("/wasm.css").count(), 1);
    }

    #[test]
    fn island_hydration_markers_and_binary_postcard_round_trip() {
        #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        struct CounterProps {
            initial: i32,
            label: String,
            flags: Vec<u8>,
        }

        let props = CounterProps {
            initial: 7,
            label: "Clicks & <count>".to_owned(),
            flags: vec![0, 1, 255],
        };
        let encoded = encode_island_props(&props).expect("encode island props");
        let decoded: CounterProps = decode_island_props(&encoded).expect("decode island props");
        assert_eq!(decoded, props);

        let node = island("counter\"<1>", &props, h("button").text("7")).expect("build island");
        let rendered = render_sync(node);
        assert_eq!(
            rendered,
            format!(
                "<cordis-island data-cordis-island=\"counter&quot;&lt;1&gt;\" data-cordis-props=\"{encoded}\"><button>7</button></cordis-island>"
            )
        );
        assert!(!rendered.contains("\"initial\""));

        // Invalid base64 returns SsrError::Codec cleanly.
        assert!(matches!(
            decode_island_props::<CounterProps>("not-valid-b64!"),
            Err(SsrError::Codec(_))
        ));

        // ClientDirective variants emit canonical hydration attributes with escaping.
        let load_node = island_with_directive(
            "Counter",
            &props,
            ClientDirective::Load,
            h("span").text("7"),
        )
        .expect("load island");
        assert_eq!(
            render_sync(load_node),
            format!(
                "<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\"{encoded}\"><span>7</span></cordis-island>"
            )
        );

        let media_node = island_with_directive(
            "Sidebar",
            &props,
            ClientDirective::Media(Cow::Borrowed("(max-width: 50em) & \"print\"")),
            Html::Empty,
        )
        .expect("media island");
        assert_eq!(
            render_sync(media_node),
            format!(
                "<cordis-island data-cordis-island=\"Sidebar\" data-cordis-client=\"media\" data-cordis-media=\"(max-width: 50em) &amp; &quot;print&quot;\" data-cordis-props=\"{encoded}\"></cordis-island>"
            )
        );

        let only_hint = island_with_directive(
            "Chart",
            &props,
            ClientDirective::Only(Some(Cow::Borrowed("wasm<1>"))),
            Html::Empty,
        )
        .expect("only island with hint");
        assert_eq!(
            render_sync(only_hint),
            format!(
                "<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-only=\"wasm&lt;1&gt;\" data-cordis-props=\"{encoded}\"></cordis-island>"
            )
        );

        let only_bare =
            island_with_directive("Chart", &props, ClientDirective::Only(None), Html::Empty)
                .expect("bare only island");
        assert_eq!(
            render_sync(only_bare),
            format!(
                "<cordis-island data-cordis-island=\"Chart\" data-cordis-client=\"only\" data-cordis-props=\"{encoded}\"></cordis-island>"
            )
        );
    }

    #[test]
    fn public_dedupe_head_elements_and_dedupe_head_nodes_apply_canonical_rules() {
        let deduped_elements = dedupe_head_elements([
            HeadElement::Meta {
                name: "description".to_owned(),
                content: "first".to_owned(),
            },
            HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "/app.css".to_owned(),
            },
            HeadElement::Link {
                rel: "canonical".to_owned(),
                href: "/v1".to_owned(),
            },
            HeadElement::Style("body{color:red}".to_owned()),
            HeadElement::Meta {
                name: "DESCRIPTION".to_owned(),
                content: "second".to_owned(),
            },
            HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "/app.css".to_owned(),
            },
            HeadElement::Link {
                rel: "CANONICAL".to_owned(),
                href: "/v2".to_owned(),
            },
            HeadElement::Style("a{color:blue}".to_owned()),
            HeadElement::Link {
                rel: "icon".to_owned(),
                href: "/favicon.ico".to_owned(),
            },
        ]);

        assert_eq!(
            deduped_elements,
            vec![
                HeadElement::Meta {
                    name: "DESCRIPTION".to_owned(),
                    content: "second".to_owned(),
                },
                HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/app.css".to_owned(),
                },
                HeadElement::Link {
                    rel: "CANONICAL".to_owned(),
                    href: "/v2".to_owned(),
                },
                HeadElement::Style("body{color:red}".to_owned()),
                HeadElement::Style("a{color:blue}".to_owned()),
                HeadElement::Link {
                    rel: "icon".to_owned(),
                    href: "/favicon.ico".to_owned(),
                },
            ]
        );

        let deduped_nodes = dedupe_head_nodes([
            h("meta").attr("name", "robots").attr("content", "index"),
            h("link").attr("rel", "stylesheet").attr("href", "/a.css"),
            h("meta").attr("name", "ROBOTS").attr("content", "noindex"),
            h("link").attr("rel", "stylesheet").attr("href", "/a.css"),
            h("link").attr("rel", "canonical").attr("href", "/old"),
            h("link").attr("rel", "canonical").attr("href", "/new"),
        ]);
        let rendered = render_sync(fragment(deduped_nodes));
        assert_eq!(
            rendered,
            r#"<meta name="ROBOTS" content="noindex"><link rel="stylesheet" href="/a.css"><link rel="canonical" href="/new">"#
        );
    }
}
