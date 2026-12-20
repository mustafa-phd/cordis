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

pub use escape::{escape_attr, escape_style, escape_text, is_void_tag, VOID_TAGS};
pub use head::{PageInfo, RenderHead, RenderHeadHook, RENDER_HEAD_EVENT};
pub use html::{
    document, fragment, h, raw, style, suspense, text, try_suspense,
    try_suspense_with_error_fallback, Element, Html, SsrError, FALLBACK,
};
pub use stream::{
    into_box_byte_stream, render_byte_stream, render_byte_stream_with_options, render_stream,
    render_stream_with_options, render_to_string, render_to_string_with_options, BoxByteStream,
    ByteStream, ErrorMode, HtmlStream, RenderOptions,
};
pub use wasm::{
    decode_fragment_request, decode_fragment_response, encode_fragment_request,
    encode_fragment_response, FragmentBody, FragmentRequest, FragmentResponse, HeadElement,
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
            vec![h("meta")
                .attr("name", "x-path")
                .attr("content", info.path.clone())]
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

        let head_html: Vec<Html> = decoded_res
            .head
            .clone()
            .into_iter()
            .map(HeadElement::into_html)
            .collect();
        let body_html = decoded_res.into_html().expect("text body into_html");
        let rendered = render_sync(fragment([fragment(head_html), body_html]));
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

    #[cfg(not(target_arch = "wasm32"))]
    mod async_streaming_tests {
        use std::time::Duration;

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
            // Chunk 0: shell with both fallback placeholders.
            assert!(chunks[0].contains("data-cordis-s=\"0\""));
            assert!(chunks[0].contains("loading slow..."));
            assert!(chunks[0].contains("data-cordis-s=\"1\""));
            assert!(chunks[0].contains("loading fast..."));
            // Chunk 1: inline swap runtime without malformed tags.
            assert!(chunks[1].starts_with("<script>window.$cordisRC="));
            assert!(chunks[1].ends_with("</script>"));
            assert!(!chunks[1].contains("<@/script>"));
            // Chunk 2: fast boundary (id=1) flushes BEFORE slow boundary (id=0).
            assert!(
                chunks[2].contains("<template data-cordis-c=\"1\"><p>FAST_CONTENT</p></template>")
            );
            assert!(chunks[2].contains("<script>$cordisRC(1)</script>"));
            // Chunk 3: slow boundary (id=0).
            assert!(
                chunks[3].contains("<template data-cordis-c=\"0\"><p>SLOW_CONTENT</p></template>")
            );
            assert!(chunks[3].contains("<script>$cordisRC(0)</script>"));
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
            assert!(chunks[0].contains("data-cordis-s=\"0\">outer-fallback</div>"));
            assert!(chunks[2].contains("data-cordis-c=\"0\""));
            assert!(chunks[2].contains("outer-ready:"));
            assert!(chunks[2].contains("data-cordis-s=\"1\">inner-fallback</div>"));
            assert!(chunks[3].contains("data-cordis-c=\"1\"><b>inner-ready</b></template>"));

            // Buffered render_to_string mode
            let full = render_to_string(make_tree()).await;
            assert_eq!(
                full,
                "<main><section>outer-ready:<b>inner-ready</b></section></main>"
            );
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

            // Strict streaming mode yields Err.
            let mut strict_stream = render_stream_with_options(
                try_suspense("wait", async { Err::<Html, _>("boom") }),
                RenderOptions::new().with_error_mode(ErrorMode::Strict),
            );
            let _shell = strict_stream.next().await.unwrap().unwrap();
            let _rt = strict_stream.next().await.unwrap().unwrap();
            let err = strict_stream.next().await.unwrap().unwrap_err();
            assert_eq!(err, SsrError::Deferred("boom".to_owned()));
            assert!(strict_stream.next().await.is_none());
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
            let mut boxed: BoxByteStream<String> =
                into_box_byte_stream(page, RenderOptions::new(), |e| e.to_string());
            let mut all_bytes = Vec::new();
            while let Some(chunk) = boxed.next().await {
                all_bytes.extend_from_slice(&chunk.expect("bytes"));
            }
            let html = String::from_utf8(all_bytes).expect("valid utf8");
            assert!(html.contains("data-cordis-s=\"0\">wait</div>"));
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
