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

pub use escape::{VOID_TAGS, escape_attr, escape_style, escape_template, escape_text, is_void_tag};
pub use head::{PageInfo, RENDER_HEAD_EVENT, RenderHead, RenderHeadHook};
pub use html::{
    Element, FALLBACK, Html, SsrError, document, fragment, h, raw, style, suspense, text,
    try_suspense, try_suspense_with_error_fallback,
};
pub use stream::{
    BoxByteStream, ByteStream, DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_RENDER_TIMEOUT, ErrorMode,
    HtmlStream, RenderOptions, into_box_byte_stream, render_byte_stream,
    render_byte_stream_with_options, render_stream, render_stream_with_options, render_to_string,
    render_to_string_with_options,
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
            // Chunk 0: shell with accessible live-region placeholders and deferred </body></html>.
            assert!(chunks[0].contains(
                "<div id=\"cordis-s-0\" data-cordis-s=\"0\" aria-busy=\"true\" aria-live=\"polite\"><span>loading slow...</span></div>"
            ));
            assert!(chunks[0].contains(
                "<div id=\"cordis-s-1\" data-cordis-s=\"1\" aria-busy=\"true\" aria-live=\"polite\"><span>loading fast...</span></div>"
            ));
            assert!(!chunks[0].ends_with("</body></html>"));
            // Chunk 1: O(1) inline swap runtime using getElementById, replaceChildren, aria-busy="false", focus preservation, and self-removing script.
            assert!(chunks[1].starts_with("<script>window.$cordisRC="));
            assert!(chunks[1].ends_with("</script>"));
            assert!(chunks[1].contains("document.getElementById('cordis-c-'+i)"));
            assert!(chunks[1].contains("document.getElementById('cordis-s-'+i)"));
            assert!(!chunks[1].contains("document.querySelector"));
            assert!(chunks[1].contains("s.contains(document.activeElement)"));
            assert!(chunks[1].contains("s.replaceChildren(t.content.cloneNode(true))"));
            assert!(chunks[1].contains("t.remove()"));
            assert!(chunks[1].contains("s.setAttribute('aria-busy','false')"));
            assert!(chunks[1].contains("preventScroll:true"));
            assert!(chunks[1].contains("s.setAttribute('tabindex','-1')"));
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
                "<div id=\"cordis-s-0\" data-cordis-s=\"0\" aria-busy=\"true\" aria-live=\"polite\">outer-fallback</div>"
            ));
            assert!(chunks[2].contains("<template id=\"cordis-c-0\" data-cordis-c=\"0\">"));
            assert!(chunks[2].contains("outer-ready:"));
            assert!(chunks[2].contains(
                "<div id=\"cordis-s-1\" data-cordis-s=\"1\" aria-busy=\"true\" aria-live=\"polite\">inner-fallback</div>"
            ));
            assert!(chunks[3].contains(
                "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><b>inner-ready</b></template>"
            ));

            // Buffered render_to_string mode remains unchanged without streaming wrappers.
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

            // Shell emits deterministic IDs, compatibility data attributes, aria-busy, and aria-live.
            assert!(chunks[0].contains(
                "<div id=\"cordis-s-0\" data-cordis-s=\"0\" aria-busy=\"true\" aria-live=\"polite\"><button>Cancel loading</button></div>"
            ));
            assert!(chunks[0].contains(
                "<div id=\"cordis-s-1\" data-cordis-s=\"1\" aria-busy=\"true\" aria-live=\"polite\"><p>Fetching report...</p></div>"
            ));

            // Runtime uses O(1) getElementById, in-place replaceChildren, aria-busy="false",
            // and focus restoration for focusable descendants or tabindex="-1" container fallback.
            let rt = &chunks[1];
            assert!(rt.contains("document.getElementById('cordis-c-'+i)"));
            assert!(rt.contains("document.getElementById('cordis-s-'+i)"));
            assert!(!rt.contains("document.querySelector"));
            assert!(rt.contains("var f=s.contains(document.activeElement)"));
            assert!(rt.contains("s.replaceChildren(t.content.cloneNode(true))"));
            assert!(rt.contains("t.remove()"));
            assert!(rt.contains("s.setAttribute('aria-busy','false')"));
            assert!(rt.contains(
                "a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])"
            ));
            assert!(rt.contains("e.focus({preventScroll:true})"));
            assert!(rt.contains("s.setAttribute('tabindex','-1')"));
            assert!(rt.contains("s.focus({preventScroll:true})"));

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
                "<div id=\"cordis-s-0\" data-cordis-s=\"0\" aria-busy=\"true\" aria-live=\"polite\">wait</div>"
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
                "<div id=\"cordis-s-0\" data-cordis-s=\"0\" aria-busy=\"true\" aria-live=\"polite\">wait</div>"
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
    }
}
