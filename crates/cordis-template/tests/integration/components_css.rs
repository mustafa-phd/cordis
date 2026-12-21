use std::collections::HashMap;
use std::sync::Arc;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions};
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
    let title_idx = card_schema.define("title");
    let badge_idx = card_schema.define_with_default("badge", Some(TemplateValue::from("default")));
    assert_eq!(title_idx, 0);
    assert_eq!(badge_idx, 1);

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
        RenderContext::new()
            .with_async_slot("first", || async {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                Ok("<b>SLOW_FIRST</b>".to_owned())
            })
            .with_async_slot("second", || async { Ok("<i>FAST_SECOND</i>".to_owned()) })
    };

    // Buffered async render
    let buffered = render_to_string_async(&layout, &HashMap::new(), &make_ctx())
        .await
        .expect("buffered async");

    // Streaming render via FuturesOrdered (must preserve document order: first before second!)
    let mut stream = render_stream(&layout, &HashMap::new(), &make_ctx()).expect("stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("stream chunk"));
    }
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
    assert_eq!(fb_html, format!("<section>{FALLBACK}|fb2</section>"));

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
