use std::collections::HashMap;
use std::sync::Arc;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions, StreamingMode};

fn in_order_opts() -> RenderOptions {
    RenderOptions {
        streaming_mode: StreamingMode::InOrder,
        ..RenderOptions::default()
    }
}
use cordis_template::{
    CompiledTemplate, ComponentLibrary, PropSchema, RenderContext, TemplateCompiler, TemplateError,
    TemplateValue, render_stream, render_to_string, render_to_string_async,
};
use futures_util::StreamExt;

// ===========================================================================
// Deliverable 3: Flat IR Component Compiler, Props, Slots, Escaping & Streaming
// ===========================================================================

#[test]
fn component_indexed_props_named_slots_and_fallbacks() {
    let compiler = TemplateCompiler::new();

    let mut card_schema = PropSchema::new();
    card_schema.define("title");
    card_schema.define_with_default("badge", Some(TemplateValue::from("default")));
    assert_eq!(card_schema.len(), 2);

    let card_src = r#"---
const heading = title + " [" + badge + "]";
---
<article class="card"><header><slot name="header"><h2>{heading}</h2></slot></header><div class="body"><slot><em>Empty</em></slot></div><footer><slot name="footer">Default Footer</slot></footer></article>"#;

    let card = Arc::new(
        compiler
            .compile_with_props(card_src, card_schema)
            .expect("compile Card"),
    );

    let page_src = r#"---
const pageTitle = "Dashboard";
---
<main><Card title={pageTitle} badge="beta"><h1 slot="header">Custom Header</h1><p>Main Body</p></Card><Card title="Minimal" /></main>"#;
    let page = compiler.compile(page_src).expect("compile Page");

    let mut lib = ComponentLibrary::new();
    lib.register("Card", card);
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let rendered = render_to_string(&page, &HashMap::new(), &ctx).expect("render page");
    assert_eq!(
        rendered,
        "<main><article class=\"card\"><header><h1>Custom Header</h1></header><div class=\"body\"><p>Main Body</p></div><footer>Default Footer</footer></article><article class=\"card\"><header><h2>Minimal [default]</h2></header><div class=\"body\"><em>Empty</em></div><footer>Default Footer</footer></article></main>"
    );
}

#[test]
fn context_aware_xss_escaping_in_all_five_contexts() {
    let compiler = TemplateCompiler::new();
    let src = r#"---
const textVal = "<script>alert(1)</script> & \"q\"";
const attrVal = "\" onmouseover='evil()' & <tag>";
const cssVal = "body{} </style><script>xss()</script> </STYLE>";
const tplVal = "hi</TEMPLATE><script>evil()</script>";
const state = { html: "</script><img src=x>&\u2028\u2029", ok: true };
---
<p title={attrVal}>{textVal}</p><style set:text={cssVal}></style><template>{@html tplVal}</template><script type="application/json" set:json={state}></script>"#;

    // Note: construct state via props so \u{2028} and \u{2029} are literal Unicode chars
    let src_with_props = r#"---
const textVal = props.textVal;
const attrVal = props.attrVal;
const cssVal = props.cssVal;
const tplVal = props.tplVal;
const state = props.state;
---
<p title={attrVal}>{textVal}</p><style set:text={cssVal}></style><template>{@html tplVal}</template><script type="application/json" set:json={state}></script>"#;
    let _ = src;

    let compiled = compiler.compile(src_with_props).expect("compile");
    let mut state_map = HashMap::new();
    state_map.insert(
        "html".to_owned(),
        TemplateValue::from("</script><img src=x>&\u{2028}\u{2029}"),
    );
    let mut props = HashMap::new();
    props.insert(
        "textVal".to_owned(),
        TemplateValue::from("<script>alert(1)</script> & \"q\""),
    );
    props.insert(
        "attrVal".to_owned(),
        TemplateValue::from("\" onmouseover='evil()' & <tag>"),
    );
    props.insert(
        "cssVal".to_owned(),
        TemplateValue::from("body{} </style><script>xss()</script> </STYLE>"),
    );
    props.insert(
        "tplVal".to_owned(),
        TemplateValue::from("hi</TEMPLATE><script>evil()</script>"),
    );
    props.insert("state".to_owned(), TemplateValue::Map(state_map));

    let html = render_to_string(&compiled, &props, &RenderContext::new()).expect("render");

    // 1. Text escaped
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; \"q\""));
    // 2. Attribute escaped
    assert!(html.contains("title=\"&quot; onmouseover=&#39;evil()&#39; &amp; &lt;tag&gt;\""));
    // 3. <style> breakout neutralized
    assert!(html.contains(r"<style>body{} <\/style><script>xss()<\/script> <\/STYLE></style>"));
    // 4. <template> breakout neutralized
    assert!(html.contains("<template>hi&lt;/TEMPLATE><script>evil()</script></template>"));
    // 5. Inline JSON <script> escaped with \u003c, \u003e, \u0026, \u2028, \u2029 and no <@/script>
    assert!(html.contains(r"\u003c/script\u003e\u003cimg src=x\u003e\u0026\u2028\u2029"));
    assert!(!html.contains("<@/script>"));
}

#[tokio::test]
async fn streaming_and_buffered_produce_identical_in_order_html_for_async_slots() {
    let compiler = TemplateCompiler::new();
    let layout = compiler
        .compile(
            "<section><slot name=\"first\">fb1</slot>|<slot name=\"second\">fb2</slot></section>",
        )
        .expect("compile layout");

    let make_ctx = || {
        let second_done = Arc::new(tokio::sync::Notify::new());
        let wait_second = Arc::clone(&second_done);
        RenderContext::new()
            .with_options(in_order_opts())
            .with_async_slot("first", move || {
                let notify = Arc::clone(&wait_second);
                async move {
                    notify.notified().await;
                    Ok("<b>SLOW_FIRST</b>".to_owned())
                }
            })
            .with_async_slot("second", move || {
                let notify = Arc::clone(&second_done);
                async move {
                    notify.notify_one();
                    Ok("<i>FAST_SECOND</i>".to_owned())
                }
            })
    };

    // Buffered async render
    let buffered = render_to_string_async(&layout, &HashMap::new(), &make_ctx())
        .await
        .expect("buffered async");

    // Streaming render via InOrder mode (must preserve document order: first before second,
    // flushing the leading shell first and coalescing the remaining resolved segments).
    let mut stream = render_stream(&layout, &HashMap::new(), &make_ctx()).expect("stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("stream chunk"));
    }
    assert_eq!(
        chunks,
        vec![
            "<section>",
            "<b>SLOW_FIRST</b>|<i>FAST_SECOND</i></section>"
        ]
    );
    let streamed = chunks.concat();

    let expected = "<section><b>SLOW_FIRST</b>|<i>FAST_SECOND</i></section>";
    assert_eq!(buffered, expected);
    assert_eq!(streamed, expected);

    // ErrorMode::Fallback vs ErrorMode::Strict on failing async slot
    let failing_fb_ctx = RenderContext::new()
        .with_options(RenderOptions::new().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("first", || async {
            Err(TemplateError::Render("boom".to_owned()))
        });
    let fb_html = render_to_string_async(&layout, &HashMap::new(), &failing_fb_ctx)
        .await
        .expect("fallback mode recovers");
    assert_eq!(fb_html, "<section>fb1|fb2</section>");

    let failing_strict_ctx = RenderContext::new()
        .with_options(RenderOptions::new().with_error_mode(ErrorMode::Strict))
        .with_async_slot("first", || async {
            Err(TemplateError::Render("boom".to_owned()))
        });
    let strict_err = render_to_string_async(&layout, &HashMap::new(), &failing_strict_ctx)
        .await
        .unwrap_err();
    assert_eq!(strict_err, TemplateError::Render("boom".to_owned()));
}

// ===========================================================================
// Deliverable 5: Compile-Time CSS Scoping & O(1) Inline Style Deduplication
// ===========================================================================

#[test]
fn css_scoping_rewrites_selectors_isolates_children_and_excludes_metadata_tags() {
    let compiler = TemplateCompiler::new();

    let child_src = "<p class=\"child\">Child</p>";
    let child = Arc::new(compiler.compile(child_src).expect("compile Child"));

    let parent_src = concat!(
        "<html><head><title>Doc</title><meta charset=\"utf-8\"><link rel=\"icon\" href=\"/f.ico\"></head>",
        "<body><p>Owned</p><Child />",
        "<style>",
        "p { color: red; } ",
        "p::before { content: \">\"; } ",
        ":global(.ext) { font-weight: bold; } ",
        "@media (min-width: 600px) { p { color: navy; } } ",
        "@keyframes spin { from { opacity: 0; } to { opacity: 1; } } ",
        "@font-face { font-family: 'Cordis'; src: url('/c.woff2'); }",
        "</style>",
        "</body></html>"
    );
    let parent = compiler.compile(parent_src).expect("compile Parent");
    let scope = cordis_template::derive_scope_attr(&parent.hash);

    let mut lib = ComponentLibrary::new();
    lib.register("Child", child);
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let html = render_to_string(&parent, &HashMap::new(), &ctx).expect("render");

    // 1. Scoped selector rewriting
    assert!(html.contains(&format!("p:where([{scope}]) {{ color: red; }}")));
    assert!(html.contains(&format!("p:where([{scope}])::before {{ content: \">\"; }}")));
    assert!(html.contains(&format!(
        "@media (min-width: 600px) {{ p:where([{scope}]) {{ color: navy; }} }}"
    )));
    // 2. :global(...) unwrapped verbatim without scope attribute
    assert!(html.contains(".ext { font-weight: bold; }"));
    assert!(!html.contains(":global("));
    // 3. @keyframes and @font-face preserved unscoped
    assert!(html.contains("@keyframes spin { from { opacity: 0; } to { opacity: 1; } }"));
    assert!(html.contains("@font-face { font-family: 'Cordis'; src: url('/c.woff2'); }"));
    // 4. Owned elements receive scope attribute
    assert!(html.contains(&format!("<body {scope}>")));
    assert!(html.contains(&format!("<p {scope}>Owned</p>")));
    // 5. Metadata tags do NOT receive scope attribute
    assert!(html.contains("<html><head><title>Doc</title><meta charset=\"utf-8\"><link rel=\"icon\" href=\"/f.ico\"></head>"));
    // 6. Child component internal HTML does NOT receive parent's scope attribute
    assert!(html.contains("<p class=\"child\">Child</p>"));
}

#[test]
fn css_is_global_strips_attribute_and_preserves_dynamic_style_escaping() {
    let compiler = TemplateCompiler::new();

    // Global stylesheet: strips `is:global`, leaves selectors untouched, does not inject scope attrs
    let global_src = "<div class=\"wrap\"><p>Hello</p><style is:global media=\"screen\">p { color: teal; }</style></div>";
    let compiled_global = compiler.compile(global_src).expect("compile global");
    let rendered_global =
        render_to_string(&compiled_global, &HashMap::new(), &RenderContext::new())
            .expect("render global");
    assert_eq!(
        rendered_global,
        "<div class=\"wrap\"><p>Hello</p><style media=\"screen\">p { color: teal; }</style></div>"
    );
    assert!(!rendered_global.contains("is:global"));
    assert!(!rendered_global.contains("data-cordis-cid-"));

    // Explicit dynamic style injection via `set:text={expr}` applies `escape_style`
    let dyn_src = "---\nconst css = \"p { color: \" + props.accent + \"; }\";\n---\n<p>Hi</p><style set:text={css}></style>";
    let compiled_dyn = compiler.compile(dyn_src).expect("compile dynamic style");
    let scope = cordis_template::derive_scope_attr(&compiled_dyn.hash);
    let mut props = HashMap::new();
    props.insert(
        "accent".to_owned(),
        TemplateValue::from("red; }</style><script>evil()</script>"),
    );
    let html = render_to_string(&compiled_dyn, &props, &RenderContext::new()).expect("render");
    assert!(html.contains(&format!("<p {scope}>Hi</p>")));
    assert!(
        html.contains("<style>p { color: red; }<\\/style><script>evil()<\\/script>; }</style>")
    );
    assert!(!html.contains("set:text"));
}

#[test]
fn self_closing_style_handles_directives_scoping_case_insensitivity_and_component_isolation() {
    let compiler = TemplateCompiler::new();

    // 1. Self-closing `<style set:text={css} />` renders escaped CSS, strips `set:text`, and scopes siblings
    let mut props = HashMap::new();
    props.insert(
        "css".to_owned(),
        TemplateValue::from("p { color: red; }</style><script>xss()</script>"),
    );
    for (src, open_tag, close_tag) in [
        (
            "---\nconst css = props.css;\n---\n<p>Hi</p><style set:text={css} />",
            "<style>",
            "</style>",
        ),
        (
            "---\nconst css = props.css;\n---\n<p>Hi</p><STYLE set:text={css} />",
            "<STYLE>",
            "</STYLE>",
        ),
        (
            "---\nconst css = props.css;\n---\n<p>Hi</p><sTyLe set:text={css} />",
            "<sTyLe>",
            "</sTyLe>",
        ),
    ] {
        let compiled = compiler.compile(src).expect("compile self-closing style");
        let scope = cordis_template::derive_scope_attr(&compiled.hash);
        let html = render_to_string(&compiled, &props, &RenderContext::new()).expect("render");
        assert!(
            html.contains(&format!("<p {scope}>Hi</p>")),
            "expected scoped sibling for {src}, got: {html}"
        );
        assert!(
            html.contains(&format!(
                "{open_tag}p {{ color: red; }}<\\/style><script>xss()<\\/script>{close_tag}"
            )),
            "expected escaped raw style output for {src}, got: {html}"
        );
        assert!(!html.contains("set:text"));
    }

    // 2. Self-closing `<style is:global />` strips `is:global`, emits `<style></style>`, and does not scope siblings
    let global_self_closing = compiler
        .compile("<p>Global</p><style is:global />")
        .expect("compile global self-closing style");
    let global_html =
        render_to_string(&global_self_closing, &HashMap::new(), &RenderContext::new())
            .expect("render global self-closing style");
    assert_eq!(global_html, "<p>Global</p><style></style>");
    assert!(!global_html.contains("is:global"));
    assert!(!global_html.contains("data-cordis-cid-"));

    // 3. Empty self-closing `<style />` without `is:global` triggers `has_scoped_style`, matching `<style></style>`
    let empty_self_closing = compiler
        .compile("<p>Scoped</p><style />")
        .expect("compile empty self-closing style");
    let empty_scope = cordis_template::derive_scope_attr(&empty_self_closing.hash);
    let empty_html = render_to_string(&empty_self_closing, &HashMap::new(), &RenderContext::new())
        .expect("render empty self-closing style");
    assert_eq!(
        empty_html,
        format!("<p {empty_scope}>Scoped</p><style></style>")
    );

    let empty_paired = compiler
        .compile("<p>Scoped</p><style></style>")
        .expect("compile empty paired style");
    let paired_scope = cordis_template::derive_scope_attr(&empty_paired.hash);
    let paired_html = render_to_string(&empty_paired, &HashMap::new(), &RenderContext::new())
        .expect("render empty paired style");
    assert_eq!(
        paired_html,
        format!("<p {paired_scope}>Scoped</p><style></style>")
    );

    // 4. Capitalized `<Style />` stays a component element and renders the registered component
    let style_comp = Arc::new(
        compiler
            .compile("<span class=\"style-comp\">themed</span>")
            .expect("compile Style component"),
    );
    let page = compiler
        .compile("<section><Style /></section>")
        .expect("compile page with Style component");
    let mut lib = ComponentLibrary::new();
    lib.register("Style", style_comp);
    let ctx = RenderContext::new().with_components(Arc::new(lib));
    let rendered = render_to_string(&page, &HashMap::new(), &ctx).expect("render page");
    assert_eq!(
        rendered,
        "<section><span class=\"style-comp\">themed</span></section>"
    );
    assert!(!rendered.contains("data-cordis-cid-"));
}

#[tokio::test]
async fn css_o1_deduplication_across_sync_async_stream_and_postcard_roundtrip() {
    let compiler = TemplateCompiler::new();

    let mut card_schema = PropSchema::new();
    card_schema.define("label");
    let card_src = "<div class=\"card\"><p>{label}</p><style>p { color: navy; }</style></div>";
    let card = compiler
        .compile_with_props(card_src, card_schema)
        .expect("compile Card");

    // Binary postcard round-trip preserves IrOp::StyleBlock
    let card_bytes = card.to_postcard().expect("encode card");
    let card_decoded = CompiledTemplate::from_postcard(&card_bytes).expect("decode card");
    assert_eq!(card_decoded, card);

    let page_src = "<main><Card label=\"A\" /><slot name=\"mid\" /><Card label=\"B\" /><Card label=\"C\" /></main>";
    let page = compiler.compile(page_src).expect("compile Page");
    let page_bytes = page.to_postcard().expect("encode page");
    let page_decoded = CompiledTemplate::from_postcard(&page_bytes).expect("decode page");
    assert_eq!(page_decoded, page);

    let mut lib = ComponentLibrary::new();
    lib.register("Card", Arc::new(card_decoded));
    let lib = Arc::new(lib);

    // 1. Synchronous render_to_string
    let sync_ctx = RenderContext::new().with_components(Arc::clone(&lib));
    let sync_html = render_to_string(&page_decoded, &HashMap::new(), &sync_ctx).expect("sync");
    assert_eq!(sync_html.matches("<style>").count(), 1);
    assert_eq!(sync_html.matches("</style>").count(), 1);

    // 2. Async buffered render_to_string_async with async slot between repeated components
    let make_async_ctx = || {
        RenderContext::new()
            .with_options(in_order_opts())
            .with_components(Arc::clone(&lib))
            .with_async_slot("mid", || async { Ok("<span>MID</span>".to_owned()) })
    };
    let async_html = render_to_string_async(&page_decoded, &HashMap::new(), &make_async_ctx())
        .await
        .expect("async");
    assert_eq!(async_html.matches("<style>").count(), 1);
    assert!(async_html.contains("<span>MID</span>"));

    // 3. Streaming render_stream
    let mut stream =
        render_stream(&page_decoded, &HashMap::new(), &make_async_ctx()).expect("stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("chunk"));
    }
    let streamed_html = chunks.concat();
    assert_eq!(streamed_html, async_html);
    assert_eq!(streamed_html.matches("<style>").count(), 1);
}

#[test]
fn scoped_style_handles_escapes_comments_and_quoted_global_end_to_end() {
    let compiler = TemplateCompiler::new();
    let src = concat!(
        "<div class=\"btn\"><p>Hi</p></div>",
        "<style>",
        "@media (width < 600px) { p { color: red; } } ",
        r#".btn\:hover[data-x=":global(a)"] /* trailing */ { font-weight: bold; } "#,
        r#".foo\:before { content: "x"; } "#,
        r#"p/*::before*/::after { content: "y"; }"#,
        "</style>"
    );
    let compiled = compiler.compile(src).expect("compile scoped style");
    let scope = cordis_template::derive_scope_attr(&compiled.hash);

    let html = render_to_string(&compiled, &HashMap::new(), &RenderContext::new()).expect("render");
    assert!(
        html.contains(&format!(
            "@media (width < 600px) {{ p:where([{scope}]) {{ color: red; }} }}"
        )),
        "missing scoped @media (width < 600px) in: {html}"
    );
    assert!(
        html.contains(&format!(
            r#".btn\:hover[data-x=":global(a)"]:where([{scope}]) /* trailing */ {{ font-weight: bold; }}"#
        )),
        "escaped colon / quoted :global / comment corrupted in: {html}"
    );
    assert!(
        html.contains(&format!(
            r#".foo\:before:where([{scope}]) {{ content: "x"; }}"#
        )),
        "escaped :before corrupted in: {html}"
    );
    assert!(
        html.contains(&format!(
            r#"p/*::before*/:where([{scope}])::after {{ content: "y"; }}"#
        )),
        "commented ::before corrupted in: {html}"
    );
    assert!(!html.contains(r"<\/"));
}

#[test]
fn dynamic_style_emits_per_instance_while_static_style_deduplicates() {
    let compiler = TemplateCompiler::new();

    let mut dyn_schema = PropSchema::new();
    dyn_schema.define("id");
    dyn_schema.define("color");
    let dyn_badge = Arc::new(
        compiler
            .compile_with_props(
                "---\nconst css = \".badge-\" + id + \" { color: \" + color + \"; }\";\n---\n<span class=\"badge-{id}\">ok</span><style set:text={css}></style>",
                dyn_schema,
            )
            .expect("compile DynBadge"),
    );

    let static_box = Arc::new(
        compiler
            .compile("<div class=\"box\">box</div><style>.box { color: gray; }</style>")
            .expect("compile StaticBox"),
    );

    let page = compiler
        .compile(
            "<main><DynBadge id=\"a\" color=\"red\" /><DynBadge id=\"b\" color=\"blue\" /><StaticBox /><StaticBox /></main>",
        )
        .expect("compile page");

    let mut lib = ComponentLibrary::new();
    lib.register("DynBadge", dyn_badge);
    lib.register("StaticBox", static_box);
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let html = render_to_string(&page, &HashMap::new(), &ctx).expect("render");
    assert!(
        html.contains("<style>.badge-a { color: red; }</style>"),
        "missing first dynamic style in: {html}"
    );
    assert!(
        html.contains("<style>.badge-b { color: blue; }</style>"),
        "missing second dynamic style in: {html}"
    );
    assert_eq!(html.matches(".box:where([").count(), 1);
    assert_eq!(html.matches("<style>").count(), 3);
}

#[tokio::test]
async fn suspense_fallback_isolates_emitted_styles_and_propagates_errors() {
    let compiler = TemplateCompiler::new();

    let card = Arc::new(
        compiler
            .compile("<div class=\"card\">Card</div><style>.card { color: purple; }</style>")
            .expect("compile Card"),
    );
    let mut lib = ComponentLibrary::new();
    lib.register("Card", card);
    let lib = Arc::new(lib);

    // 1. Static <style> emitted in async slot fallback must NOT suppress live <Card /> later.
    let layout = compiler
        .compile("<main><slot name=\"async\"><Card /></slot><Card /></main>")
        .expect("compile layout");

    let make_ctx = || {
        RenderContext::new()
            .with_options(in_order_opts())
            .with_components(Arc::clone(&lib))
            .with_async_slot("async", || async { Ok("<p>Resolved</p>".to_owned()) })
    };

    let async_html = render_to_string_async(&layout, &HashMap::new(), &make_ctx())
        .await
        .expect("async render");
    assert!(async_html.contains("<p>Resolved</p>"));
    assert_eq!(
        async_html.matches("<style>").count(),
        1,
        "live Card style was suppressed by Suspense fallback: {async_html}"
    );

    let mut stream = render_stream(&layout, &HashMap::new(), &make_ctx()).expect("stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("chunk"));
    }
    let streamed_html = chunks.concat();
    assert_eq!(streamed_html, async_html);

    // 2. Failing expression inside an async slot fallback must propagate an error.
    let failing_layout = compiler
        .compile("<main><slot name=\"async\">{1 / 0}</slot></main>")
        .expect("compile failing layout");
    let failing_ctx =
        RenderContext::new().with_async_slot("async", || async { Ok("<p>ok</p>".to_owned()) });

    let err = render_to_string_async(&failing_layout, &HashMap::new(), &failing_ctx)
        .await
        .expect_err("failing fallback must return error");
    assert!(
        err.to_string().contains("division or modulo by zero"),
        "unexpected error: {err}"
    );

    let stream_err = render_stream(&failing_layout, &HashMap::new(), &failing_ctx)
        .err()
        .expect("render_stream must propagate failing fallback error");
    assert!(
        stream_err
            .to_string()
            .contains("division or modulo by zero"),
        "unexpected stream error: {stream_err}"
    );
}

#[tokio::test]
async fn async_slots_separated_by_static_html_execute_concurrently_in_exact_document_order() {
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::{Barrier, oneshot};

    let compiler = TemplateCompiler::new();
    let layout = compiler
        .compile(
            "<main><header>H</header><slot name=\"s1\" /><p>mid1</p><slot name=\"s2\" /><p>mid2</p><slot name=\"s3\" /><p>mid3</p><slot name=\"s4\" /><footer>F</footer></main>",
        )
        .expect("compile layout");

    let make_ctx = || {
        let barrier = Arc::new(Barrier::new(4));
        let (tx4, rx4) = oneshot::channel::<()>();
        let (tx3, rx3) = oneshot::channel::<()>();
        let (tx2, rx2) = oneshot::channel::<()>();

        let tx4 = Arc::new(Mutex::new(Some(tx4)));
        let rx4 = Arc::new(Mutex::new(Some(rx4)));
        let tx3 = Arc::new(Mutex::new(Some(tx3)));
        let rx3 = Arc::new(Mutex::new(Some(rx3)));
        let tx2 = Arc::new(Mutex::new(Some(tx2)));
        let rx2 = Arc::new(Mutex::new(Some(rx2)));

        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let b3 = Arc::clone(&barrier);
        let b4 = Arc::clone(&barrier);

        RenderContext::new()
            .with_options(in_order_opts())
            .with_async_slot("s1", move || {
                let b = Arc::clone(&b1);
                let rx = rx2.lock().unwrap().take().expect("rx2");
                async move {
                    b.wait().await;
                    let _ = rx.await;
                    Ok("<span>S1</span>".to_owned())
                }
            })
            .with_async_slot("s2", move || {
                let b = Arc::clone(&b2);
                let rx = rx3.lock().unwrap().take().expect("rx3");
                let tx = tx2.lock().unwrap().take().expect("tx2");
                async move {
                    b.wait().await;
                    let _ = rx.await;
                    let _ = tx.send(());
                    Ok("<span>S2</span>".to_owned())
                }
            })
            .with_async_slot("s3", move || {
                let b = Arc::clone(&b3);
                let rx = rx4.lock().unwrap().take().expect("rx4");
                let tx = tx3.lock().unwrap().take().expect("tx3");
                async move {
                    b.wait().await;
                    let _ = rx.await;
                    let _ = tx.send(());
                    Ok("<span>S3</span>".to_owned())
                }
            })
            .with_async_slot("s4", move || {
                let b = Arc::clone(&b4);
                let tx = tx4.lock().unwrap().take().expect("tx4");
                async move {
                    b.wait().await;
                    let _ = tx.send(());
                    Ok("<span>S4</span>".to_owned())
                }
            })
    };

    // 1. Streaming render: leading ready chunk flushes immediately, all 4 slots pass the shared
    // barrier concurrently, and chunks arrive in exact document order despite reverse completion.
    let mut stream = render_stream(&layout, &HashMap::new(), &make_ctx()).expect("stream");
    let first_chunk = stream
        .next()
        .await
        .expect("leading chunk")
        .expect("leading chunk ok");
    assert_eq!(first_chunk, "<main><header>H</header>");

    let mut chunks = vec![first_chunk];
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(chunk) = stream.next().await {
            chunks.push(chunk.expect("stream chunk"));
        }
    })
    .await
    .expect("concurrent async slots across static HTML must not serialize or deadlock");

    assert_eq!(chunks[0], "<main><header>H</header>");
    assert_eq!(
        chunks.concat(),
        "<main><header>H</header><span>S1</span><p>mid1</p><span>S2</span><p>mid2</p><span>S3</span><p>mid3</p><span>S4</span><footer>F</footer></main>"
    );

    // 2. Buffered async render also drives all 4 slots concurrently and matches document order.
    let buffered = tokio::time::timeout(
        Duration::from_secs(2),
        render_to_string_async(&layout, &HashMap::new(), &make_ctx()),
    )
    .await
    .expect("render_to_string_async must drive independent slots concurrently")
    .expect("buffered ok");

    assert_eq!(buffered, chunks.concat());
}

#[tokio::test]
async fn async_slot_error_modes_strict_and_fallback_across_static_html() {
    use std::sync::Mutex;
    use tokio::sync::oneshot;

    let compiler = TemplateCompiler::new();
    let layout = compiler
        .compile("<div><slot name=\"s1\" />|<slot name=\"s2\" />|<slot name=\"s3\" /></div>")
        .expect("compile layout");

    let make_ctx = |mode: ErrorMode| {
        let (tx3, rx3) = oneshot::channel::<()>();
        let tx3 = Arc::new(Mutex::new(Some(tx3)));
        let rx3 = Arc::new(Mutex::new(Some(rx3)));

        RenderContext::new()
            .with_options(in_order_opts().with_error_mode(mode))
            .with_async_slot("s1", || async { Ok("A".to_owned()) })
            .with_async_slot("s2", move || {
                let rx = rx3.lock().unwrap().take().expect("rx3");
                async move {
                    // Wait for s3 to complete first so s3 is already buffered when s2 errors.
                    let _ = rx.await;
                    Err(TemplateError::Render("s2_failed".to_owned()))
                }
            })
            .with_async_slot("s3", move || {
                let tx = tx3.lock().unwrap().take().expect("tx3");
                async move {
                    let _ = tx.send(());
                    Ok("C".to_owned())
                }
            })
    };

    // ErrorMode::Fallback substitutes FALLBACK at exact s2 position without corrupting s3 or tail.
    let mut fb_stream = render_stream(&layout, &HashMap::new(), &make_ctx(ErrorMode::Fallback))
        .expect("fallback stream");
    let mut fb_chunks = Vec::new();
    while let Some(chunk) = fb_stream.next().await {
        fb_chunks.push(chunk.expect("fallback chunk"));
    }
    assert_eq!(fb_chunks[0], "<div>");
    assert_eq!(fb_chunks.concat(), format!("<div>A|{FALLBACK}|C</div>"));

    let fb_buffered =
        render_to_string_async(&layout, &HashMap::new(), &make_ctx(ErrorMode::Fallback))
            .await
            .expect("fallback buffered");
    assert_eq!(fb_buffered, format!("<div>A|{FALLBACK}|C</div>"));

    // ErrorMode::Strict halts on the first failing slot error and yields None thereafter.
    let mut strict_stream = render_stream(&layout, &HashMap::new(), &make_ctx(ErrorMode::Strict))
        .expect("strict stream");
    assert_eq!(
        strict_stream.next().await.transpose().expect("chunk 0"),
        Some("<div>".to_owned())
    );
    assert_eq!(
        strict_stream.next().await.transpose().expect("chunk 1"),
        Some("A|".to_owned())
    );
    let err = strict_stream
        .next()
        .await
        .expect("error item")
        .expect_err("expected strict error");
    assert_eq!(err, TemplateError::Render("s2_failed".to_owned()));
    assert!(
        strict_stream.next().await.is_none(),
        "strict stream must terminate after first error"
    );

    let strict_err = render_to_string_async(&layout, &HashMap::new(), &make_ctx(ErrorMode::Strict))
        .await
        .expect_err("strict buffered error");
    assert_eq!(strict_err, TemplateError::Render("s2_failed".to_owned()));
}

#[tokio::test]
async fn dropping_template_stream_cancels_unfinished_async_slots() {
    use futures_util::FutureExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let compiler = TemplateCompiler::new();
    let layout = compiler
        .compile("<p>head</p><slot name=\"s1\" /><p>mid</p><slot name=\"s2\" />")
        .expect("compile layout");

    let dropped = Arc::new(AtomicUsize::new(0));
    let d1 = Arc::clone(&dropped);
    let d2 = Arc::clone(&dropped);

    let ctx = RenderContext::new()
        .with_options(in_order_opts())
        .with_async_slot("s1", move || {
            let counter = DropCounter(Arc::clone(&d1));
            async move {
                let _guard = counter;
                std::future::pending::<Result<String, TemplateError>>().await
            }
        })
        .with_async_slot("s2", move || {
            let counter = DropCounter(Arc::clone(&d2));
            async move {
                let _guard = counter;
                std::future::pending::<Result<String, TemplateError>>().await
            }
        });

    let mut stream = render_stream(&layout, &HashMap::new(), &ctx).expect("stream");
    assert_eq!(
        stream.next().await.transpose().expect("head"),
        Some("<p>head</p>".to_owned())
    );
    // Drive the stream once so both pending futures are polled and still pending.
    assert!(stream.next().now_or_never().is_none());
    assert_eq!(dropped.load(Ordering::SeqCst), 0);

    drop(stream);
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn render_to_string_async_fast_paths_and_empty_async_slot_chunks() {
    let compiler = TemplateCompiler::new();

    // Static template with empty async_slots and with unused registered async_slots.
    let static_tpl = compiler
        .compile("<article><h1>Hello</h1><p>World</p></article>")
        .expect("compile static");

    let sync_ctx = RenderContext::new();
    let unused_async_ctx =
        RenderContext::new().with_async_slot("unused", || async { Ok("X".to_owned()) });

    let expected = "<article><h1>Hello</h1><p>World</p></article>";
    assert_eq!(
        render_to_string_async(&static_tpl, &HashMap::new(), &sync_ctx)
            .await
            .expect("sync fast path"),
        expected
    );
    assert_eq!(
        render_to_string_async(&static_tpl, &HashMap::new(), &unused_async_ctx)
            .await
            .expect("single ready segment fast path"),
        expected
    );

    // Empty async slot output is skipped in stream without shifting subsequent chunks.
    let empty_slot_tpl = compiler
        .compile("<div><slot name=\"empty\" /><span>after</span><slot name=\"filled\" /></div>")
        .expect("compile empty slot tpl");
    let ctx = RenderContext::new()
        .with_options(in_order_opts())
        .with_async_slot("empty", || async { Ok(String::new()) })
        .with_async_slot("filled", || async { Ok("<b>ok</b>".to_owned()) });

    let mut stream = render_stream(&empty_slot_tpl, &HashMap::new(), &ctx).expect("stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("chunk"));
    }
    assert_eq!(
        chunks,
        vec!["<div>", "<span>after</span>", "<b>ok</b></div>"]
    );
}
