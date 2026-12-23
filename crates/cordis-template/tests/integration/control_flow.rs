use std::collections::HashMap;
use std::sync::Arc;

use cordis_ssr::{RenderOptions, StreamingMode};
use cordis_template::{
    CompiledTemplate, ComponentLibrary, PropSchema, RenderContext, TemplateCompiler, TemplateError,
    TemplateValue, VmErrorKind, VmLimits, parse_template_body, render_stream, render_to_string,
    render_to_string_async,
};
use futures_util::StreamExt;

// ===========================================================================
// Deliverable 6: Block Control-Flow Directives & Scoped IR Opcodes
// ===========================================================================

#[test]
fn control_flow_if_else_if_else_and_each_with_index_empty_fallback_and_shadowing() {
    let compiler = TemplateCompiler::new();

    let src = r#"---
const role = props.role;
const items = props.items;
const item = "OUTER";
---
<section>{#if role == "admin"}<b>Admin</b>{:else if role == "member"}<i>Member</i>{:else}<span>Guest</span>{/if}|{#if props.flag}<u>Flagged</u>{/if}|{#each items as item, idx}<p data-i={idx}>{idx}:{item}</p>{:else}<em>Empty</em>{/each}|<span>{item}</span></section>"#;

    let compiled = compiler.compile(src).expect("compile control flow");

    // Binary postcard round-trip preserves Conditional and Loop opcodes
    let encoded = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&encoded).expect("decode");
    assert_eq!(decoded, compiled);

    // Case 1: admin + non-empty list + truthy flag (also verifies XSS escaping & outer shadowing restore)
    let mut props1 = HashMap::new();
    props1.insert("role".to_owned(), TemplateValue::from("admin"));
    props1.insert("flag".to_owned(), TemplateValue::Bool(true));
    props1.insert(
        "items".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::from("Alpha"),
            TemplateValue::from("<Beta>"),
        ]),
    );
    let html1 = render_to_string(&decoded, &props1, &RenderContext::new()).expect("render 1");
    assert_eq!(
        html1,
        "<section><b>Admin</b>|<u>Flagged</u>|<p data-i=\"0\">0:Alpha</p><p data-i=\"1\">1:&lt;Beta&gt;</p>|<span>OUTER</span></section>"
    );

    // Case 2: member + empty list -> {:else} renders, falsy flag omits output
    let mut props2 = HashMap::new();
    props2.insert("role".to_owned(), TemplateValue::from("member"));
    props2.insert("flag".to_owned(), TemplateValue::Bool(false));
    props2.insert("items".to_owned(), TemplateValue::List(Vec::new()));
    let html2 = render_to_string(&decoded, &props2, &RenderContext::new()).expect("render 2");
    assert_eq!(
        html2,
        "<section><i>Member</i>||<em>Empty</em>|<span>OUTER</span></section>"
    );

    // Case 3: guest fallback + Map key iteration (sorted deterministically)
    let mut map = HashMap::new();
    map.insert("b".to_owned(), TemplateValue::Int(2));
    map.insert("a".to_owned(), TemplateValue::Int(1));
    let mut props3 = HashMap::new();
    props3.insert("role".to_owned(), TemplateValue::from("other"));
    props3.insert("flag".to_owned(), TemplateValue::Null);
    props3.insert("items".to_owned(), TemplateValue::Map(map));
    let html3 = render_to_string(&decoded, &props3, &RenderContext::new()).expect("render 3");
    assert_eq!(
        html3,
        "<section><span>Guest</span>||<p data-i=\"0\">0:a</p><p data-i=\"1\">1:b</p>|<span>OUTER</span></section>"
    );
}

#[tokio::test]
async fn control_flow_nested_loops_components_async_slots_css_scoping_and_template_escaping() {
    let compiler = TemplateCompiler::new();

    let mut badge_schema = PropSchema::new();
    badge_schema.define("label");
    let badge = Arc::new(
        compiler
            .compile_with_props(
                "<span class=\"b\">{label}</span><style>.b { color: purple; }</style>",
                badge_schema,
            )
            .expect("compile Badge"),
    );

    let page_src = r#"---
const groups = props.groups;
const showAsync = props.showAsync;
const tpl = props.tpl;
---
<div>{#each groups as group}<ul>{#each group as name, i}<li><Badge label={name} />#{i}</li>{/each}</ul>{/each}{#if showAsync}<slot name="async" />{/if}<template>{#if showAsync}{@html tpl}{/if}</template><style>li { margin: 2px; }</style></div>"#;
    let page = compiler.compile(page_src).expect("compile Page");
    let page_scope = cordis_template::derive_scope_attr(&page.hash);

    let mut lib = ComponentLibrary::new();
    lib.register("Badge", badge);
    let ctx = RenderContext::new()
        .with_options(RenderOptions {
            streaming_mode: StreamingMode::InOrder,
            ..RenderOptions::default()
        })
        .with_components(Arc::new(lib))
        .with_async_slot("async", || async {
            Ok("<strong>ASYNC</strong>".to_owned())
        });

    let mut props = HashMap::new();
    props.insert(
        "groups".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::List(vec![TemplateValue::from("x"), TemplateValue::from("y")]),
            TemplateValue::List(vec![TemplateValue::from("z")]),
        ]),
    );
    props.insert("showAsync".to_owned(), TemplateValue::Bool(true));
    props.insert(
        "tpl".to_owned(),
        TemplateValue::from("ok</template><script>bad()</script>"),
    );

    let async_html = render_to_string_async(&page, &props, &ctx)
        .await
        .expect("render async");
    let mut stream = render_stream(&page, &props, &ctx).expect("stream");
    let mut chunks = Vec::new();
    while let Some(c) = stream.next().await {
        chunks.push(c.expect("chunk"));
    }
    assert_eq!(chunks.concat(), async_html);

    // Scoped CSS applied to elements inside {#each}
    assert!(async_html.contains(&format!("<li {page_scope}>")));
    // Badge's <style> emitted exactly once across 3 loop iterations + Page's <style> once = 2 total
    assert_eq!(async_html.matches("<style>").count(), 2);
    // Async slot rendered in order
    assert!(async_html.contains("<strong>ASYNC</strong>"));
    // <template> breakout escaped inside {#if}
    assert!(async_html.contains("<template>ok&lt;/template><script>bad()</script></template>"));

    // Enforce max_loop_iterations across nested loops
    let tight_ctx = RenderContext::new().with_limits(VmLimits {
        max_loop_iterations: 3,
        ..VmLimits::default()
    });
    let nested_src = "{#each props.a as x}{#each props.b as y}<span>{x}{y}</span>{/each}{/each}";
    let nested = compiler.compile(nested_src).expect("compile nested");
    let mut nested_props = HashMap::new();
    nested_props.insert(
        "a".to_owned(),
        TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)]),
    );
    nested_props.insert(
        "b".to_owned(),
        TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)]),
    );
    let err = render_to_string(&nested, &nested_props, &tight_ctx).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::LoopLimitExceeded { limit: 3 },
            ..
        }
    ));
}

#[test]
fn control_flow_parser_diagnostics_and_depth_limit() {
    // Unclosed {#if}
    let err = parse_template_body("{#if ok}<p>hi</p>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
    assert_eq!(err.span().unwrap().line, 1);

    // Unclosed {#each}
    let err = parse_template_body("\n{#each items as item}<p>{item}</p>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
    assert_eq!(err.span().unwrap().line, 2);

    // Mismatched {/each} for {#if}
    let err = parse_template_body("{#if ok}<p>hi</p>{/each}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Mismatched {/if} for {#each}
    let err = parse_template_body("{#each items as x}<p>{x}</p>{/if}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Unexpected {:else} at root
    let err = parse_template_body("{:else}<p>nope</p>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // {:else if} inside {#each}
    let err = parse_template_body("{#each items as x}{x}{:else if y}no{/each}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Duplicate {:else}
    let err = parse_template_body("{#if a}1{:else}2{:else}3{/if}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Unclosed HTML tag inside block
    let err = parse_template_body("{#if a}<div>hi{/if}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Duplicate item/index binding names
    let err = parse_template_body("{#each items as x, x}{x}{/each}", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Exceeding DEFAULT_MAX_PARSE_DEPTH rejected cleanly
    let deep = "{#if a}".repeat(cordis_template::DEFAULT_MAX_PARSE_DEPTH + 2)
        + &"{/if}".repeat(cordis_template::DEFAULT_MAX_PARSE_DEPTH + 2);
    let err = parse_template_body(&deep, 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
}

// ===========================================================================
// Explicit Raw-Text Directives, URL Sanitization, Control Flow & VM Operators
// ===========================================================================

#[test]
fn raw_text_literal_style_and_json_script_compile_verbatim_and_support_explicit_directives() {
    let compiler = TemplateCompiler::new();

    // 1. Literal <style>body { color: red; }</style> (global and scoped) and literal JSON <script>
    let literal_global = "<style is:global>body { color: red; }</style><script type=\"application/json\">{\"a\": 1}</script>";
    let compiled_global = compiler
        .compile(literal_global)
        .expect("compile literal global style + json");
    let rendered_global =
        render_to_string(&compiled_global, &HashMap::new(), &RenderContext::new())
            .expect("render literal global");
    assert_eq!(
        rendered_global,
        "<style>body { color: red; }</style><script type=\"application/json\">{\"a\": 1}</script>"
    );

    let literal_scoped = "<body><p>Hi</p><style>body { color: red; }</style><script type=\"application/json\">{\"a\": 1}</script></body>";
    let compiled_scoped = compiler
        .compile(literal_scoped)
        .expect("compile literal scoped style + json");
    let scope = cordis_template::derive_scope_attr(&compiled_scoped.hash);
    let rendered_scoped =
        render_to_string(&compiled_scoped, &HashMap::new(), &RenderContext::new())
            .expect("render literal scoped");
    assert!(rendered_scoped.contains(&format!("body:where([{scope}]) {{ color: red; }}")));
    assert!(rendered_scoped.contains("<script type=\"application/json\">{\"a\": 1}</script>"));

    // 2. Invalid directive combinations rejected at compile time
    assert!(
        compiler
            .compile("<style set:text=\"literal\"></style>")
            .is_err()
    );
    assert!(compiler.compile("<style set:text></style>").is_err());
    assert!(
        compiler
            .compile("<style set:text={props.css}>body { color: red; }</style>")
            .is_err()
    );
    assert!(
        compiler
            .compile("<style set:json={props.css}></style>")
            .is_err()
    );
    assert!(
        compiler
            .compile("<script type=\"application/json\" set:json=\"literal\"></script>")
            .is_err()
    );
    assert!(
        compiler
            .compile("<script type=\"application/json\" set:json={props.x}>{\"a\":1}</script>")
            .is_err()
    );
}

#[test]
fn url_attribute_sanitization_blocks_dangerous_schemes_in_dynamic_and_interpolated_attrs() {
    use cordis_template::{AttrSanitizer, IrOp, is_url_attr};

    // O(1) classifier checks
    for attr in [
        "href",
        "HREF",
        "src",
        "Src",
        "action",
        "formaction",
        "poster",
        "cite",
        "data",
        "xlink:href",
        "XLINK:HREF",
    ] {
        assert!(is_url_attr(attr), "{attr} must be classified as URL attr");
    }
    for non_url in ["class", "id", "title", "data-href", "srcset", "aria-label"] {
        assert!(
            !is_url_attr(non_url),
            "{non_url} must not be classified as URL attr"
        );
    }

    let compiler = TemplateCompiler::new();
    let src = concat!(
        "<a href={props.url} title={props.url}>Direct</a>",
        "<a href=\"{props.scheme}:alert(1)\">Interp</a>",
        "<img src={props.img} />",
        "<form action={props.action}><button formaction={props.formaction}>Go</button></form>",
        "<video poster={props.poster}></video>",
        "<blockquote cite={props.cite}></blockquote>",
        "<object data={props.data}></object>",
        "<svg><use xlink:href={props.xlink} /></svg>",
    );
    let compiled = compiler.compile(src).expect("compile URL template");

    // Verify postcard round-trip preserves `sanitizer` on `IrOp::AttrExpr`
    let encoded = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&encoded).expect("decode");
    assert_eq!(decoded, compiled);
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            sanitizer: AttrSanitizer::Url,
            ..
        } if name == "href"
    )));
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            sanitizer: AttrSanitizer::Plain,
            ..
        } if name == "title"
    )));

    // 1. Dangerous schemes neutralized to about:blank; non-URL `title` left intact (escaped)
    let mut bad_props = HashMap::new();
    bad_props.insert("url".to_owned(), TemplateValue::from("javascript:alert(1)"));
    bad_props.insert("scheme".to_owned(), TemplateValue::from("  \tJaVaScRiPt"));
    bad_props.insert(
        "img".to_owned(),
        TemplateValue::from("data:text/html,<svg>"),
    );
    bad_props.insert(
        "action".to_owned(),
        TemplateValue::from("vbscript:msgbox(1)"),
    );
    bad_props.insert(
        "formaction".to_owned(),
        TemplateValue::from("java\tscript:alert(2)"),
    );
    bad_props.insert(
        "poster".to_owned(),
        TemplateValue::from("\x00javascript:evil()"),
    );
    bad_props.insert("cite".to_owned(), TemplateValue::from("file:///etc/passwd"));
    bad_props.insert("data".to_owned(), TemplateValue::from("javascript:void(0)"));
    bad_props.insert(
        "xlink".to_owned(),
        TemplateValue::from("javascript:alert(3)"),
    );

    let bad_html = render_to_string(&decoded, &bad_props, &RenderContext::new()).expect("render");
    assert!(bad_html.contains("<a href=\"about:blank\" title=\"javascript:alert(1)\">Direct</a>"));
    assert!(bad_html.contains("<a href=\"about:blank\">Interp</a>"));
    assert!(bad_html.contains("<img src=\"about:blank\">"));
    assert!(bad_html.contains(
        "<form action=\"about:blank\"><button formaction=\"about:blank\">Go</button></form>"
    ));
    assert!(bad_html.contains("<video poster=\"about:blank\"></video>"));
    assert!(bad_html.contains("<blockquote cite=\"about:blank\"></blockquote>"));
    assert!(bad_html.contains("<object data=\"about:blank\"></object>"));
    assert!(bad_html.contains("<use xlink:href=\"about:blank\" />"));

    // 2. Safe URLs (https, http, mailto, tel, relative) preserved and attribute-escaped
    let mut safe_props = HashMap::new();
    safe_props.insert(
        "url".to_owned(),
        TemplateValue::from("https://example.com/a?x=1&y=2"),
    );
    safe_props.insert("scheme".to_owned(), TemplateValue::from("mailto"));
    safe_props.insert("img".to_owned(), TemplateValue::from("/images/logo.png"));
    safe_props.insert("action".to_owned(), TemplateValue::from("./submit:now"));
    safe_props.insert(
        "formaction".to_owned(),
        TemplateValue::from("HTTP://example.com/post"),
    );
    safe_props.insert("poster".to_owned(), TemplateValue::from("poster.jpg"));
    safe_props.insert("cite".to_owned(), TemplateValue::from("#ref:1"));
    safe_props.insert("data".to_owned(), TemplateValue::from("?item=1:2"));
    safe_props.insert("xlink".to_owned(), TemplateValue::from("tel:+15551234"));

    let safe_html = render_to_string(&decoded, &safe_props, &RenderContext::new()).expect("render");
    assert!(safe_html.contains(
        "<a href=\"https://example.com/a?x=1&amp;y=2\" title=\"https://example.com/a?x=1&amp;y=2\">Direct</a>"
    ));
    assert!(safe_html.contains("<a href=\"mailto:alert(1)\">Interp</a>"));
    assert!(safe_html.contains("<img src=\"/images/logo.png\">"));
    assert!(safe_html.contains("<form action=\"./submit:now\"><button formaction=\"HTTP://example.com/post\">Go</button></form>"));
    assert!(safe_html.contains("<video poster=\"poster.jpg\"></video>"));
    assert!(safe_html.contains("<blockquote cite=\"#ref:1\"></blockquote>"));
    assert!(safe_html.contains("<object data=\"?item=1:2\"></object>"));
    assert!(safe_html.contains("<use xlink:href=\"tel:+15551234\" />"));
}

#[test]
fn dynamic_event_handlers_and_srcdoc_are_rejected_at_compile_time_while_static_and_components_work()
{
    use cordis_template::{
        AttrSanitizer, ComponentLibrary, TemplateError, attr_sanitizer, is_event_handler_attr,
        is_srcdoc_attr, is_srcset_attr,
    };

    // O(1) classifier checks
    for handler in ["onclick", "OnError", "ONLOAD", "onMouseOver", "onfocus"] {
        assert!(
            is_event_handler_attr(handler),
            "{handler} must be classified as event handler"
        );
    }
    for non_handler in ["", "o", "on", "data-onclick", "class", "srcdoc", "srcset"] {
        assert!(
            !is_event_handler_attr(non_handler),
            "{non_handler} must not be classified as event handler"
        );
    }
    assert!(is_srcdoc_attr("srcdoc"));
    assert!(is_srcdoc_attr("SRCDOC"));
    assert!(is_srcdoc_attr("SrcDoc"));
    assert!(!is_srcdoc_attr("src"));
    assert!(!is_srcdoc_attr("srcset"));

    assert!(is_srcset_attr("srcset"));
    assert!(is_srcset_attr("SRCSET"));
    assert!(is_srcset_attr("SrcSet"));
    assert!(!is_srcset_attr("src"));
    assert!(!is_srcset_attr("srcdoc"));

    assert_eq!(attr_sanitizer("href"), AttrSanitizer::Url);
    assert_eq!(attr_sanitizer("SRCSET"), AttrSanitizer::Srcset);
    assert_eq!(attr_sanitizer("class"), AttrSanitizer::Plain);

    let compiler = TemplateCompiler::new();

    // 1. Standalone and interpolated on* (mixed ASCII case) and srcdoc fail with TemplateError::Compile + span
    let rejected_cases = [
        ("<button onclick={props.x}>Go</button>", "onclick", 17usize),
        ("<img OnError={props.x} />", "OnError", 14usize),
        ("<body ONLOAD=\"run({props.x})\"></body>", "ONLOAD", 6usize),
        (
            "<div onMouseOver=\"prefix-{props.x}\"></div>",
            "onMouseOver",
            5usize,
        ),
        ("<iframe srcdoc={props.html}></iframe>", "srcdoc", 16usize),
        (
            "<iframe SrcDoc=\"<p>{props.html}</p>\"></iframe>",
            "SrcDoc",
            8usize,
        ),
        (
            "<style onload={props.x}>p { color: red; }</style>",
            "onload",
            15usize,
        ),
        (
            "<script ONERROR={props.x}>console.log(1)</script>",
            "ONERROR",
            17usize,
        ),
    ];

    for (src, attr_name, expected_offset) in rejected_cases {
        let err = compiler
            .compile(src)
            .expect_err(&format!("expected compile error for {src}"));
        match err {
            TemplateError::Compile { message, span } => {
                assert!(
                    message.contains(attr_name),
                    "expected error for `{attr_name}` to mention attribute name, got: {message}"
                );
                assert_eq!(
                    span.offset, expected_offset,
                    "expected span offset {expected_offset} for {src}, got {span:?}"
                );
                assert_eq!(span.line, 1, "expected span line 1 for {src}, got {span:?}");
                assert_eq!(
                    span.column,
                    expected_offset + 1,
                    "expected span column {} for {src}, got {span:?}",
                    expected_offset + 1
                );
            }
            other => panic!("expected TemplateError::Compile for {src}, got {other:?}"),
        }
    }

    // 2. Static on* and srcdoc attributes compile and render unchanged
    let static_tpl = compiler
        .compile(
            "<button onclick=\"alert('ok')\">Hi</button><iframe srcdoc=\"<p>static</p>\"></iframe>",
        )
        .expect("static on* and srcdoc should compile");
    let static_html =
        render_to_string(&static_tpl, &HashMap::new(), &RenderContext::new()).expect("render");
    assert_eq!(
        static_html,
        "<button onclick=\"alert(&#39;ok&#39;)\">Hi</button><iframe srcdoc=\"&lt;p&gt;static&lt;/p&gt;\"></iframe>"
    );

    // 3. Component prop bindings named onclick / srcdoc continue to work
    let child_tpl = Arc::new(
        compiler
            .compile("<span data-action={props.onclick} data-doc={props.srcdoc}></span>")
            .expect("compile child"),
    );
    let parent_tpl = compiler
        .compile("<CustomCard onclick={props.action} srcdoc=\"doc-{props.id}\" />")
        .expect("compile parent component call");
    let mut lib = ComponentLibrary::new();
    lib.register("CustomCard", child_tpl);
    let ctx = RenderContext::new().with_components(Arc::new(lib));
    let mut props = HashMap::new();
    props.insert("action".to_owned(), TemplateValue::from("submit"));
    props.insert("id".to_owned(), TemplateValue::from(42i64));
    let rendered = render_to_string(&parent_tpl, &props, &ctx).expect("render component");
    assert_eq!(
        rendered,
        "<span data-action=\"submit\" data-doc=\"doc-42\"></span>"
    );
}

#[test]
fn srcset_attribute_sanitization_covers_dynamic_and_interpolated_candidates() {
    use cordis_template::{AttrSanitizer, IrOp};

    let compiler = TemplateCompiler::new();
    let src = concat!(
        "<img srcset={props.direct} />",
        "<source SRCSET=\"{props.a} 1x, {props.b} 2x, /static.png 3x\" />",
    );
    let compiled = compiler.compile(src).expect("compile srcset template");

    // Verify postcard round-trip preserves AttrSanitizer::Srcset on both standalone and interpolated ops
    let encoded = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&encoded).expect("decode");
    assert_eq!(decoded, compiled);
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            standalone: true,
            sanitizer: AttrSanitizer::Srcset,
            ..
        } if name == "srcset"
    )));
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            standalone: false,
            sanitizer: AttrSanitizer::Srcset,
            ..
        } if name == "SRCSET"
    )));

    // 1. Disallowed schemes neutralized to about:blank; valid candidates preserved
    let mut bad_props = HashMap::new();
    bad_props.insert(
        "direct".to_owned(),
        TemplateValue::from(
            "javascript:alert(1) 480w, https://cdn.example.com/pic.jpg?a=1&b=2 800w, data:text/html,<script>alert(1)</script> 1200w",
        ),
    );
    bad_props.insert("a".to_owned(), TemplateValue::from("vbscript:msgbox(1)"));
    bad_props.insert(
        "b".to_owned(),
        TemplateValue::from("  \tJaVaScRiPt:alert(2)"),
    );
    let bad_html = render_to_string(&decoded, &bad_props, &RenderContext::new()).expect("render");
    assert_eq!(
        bad_html,
        "<img srcset=\"about:blank 480w, https://cdn.example.com/pic.jpg?a=1&amp;b=2 800w, about:blank 1200w\"><source SRCSET=\"about:blank 1x,   \tabout:blank 2x, /static.png 3x\">"
    );

    // 2. Valid http:, https:, and relative URLs preserved with descriptors and HTML escaping
    let mut safe_props = HashMap::new();
    safe_props.insert(
        "direct".to_owned(),
        TemplateValue::from(
            "http://example.com/a.jpg 1x, https://example.com/b.jpg?w=2&h=2 2x, /rel/c.jpg 3x",
        ),
    );
    safe_props.insert(
        "a".to_owned(),
        TemplateValue::from("https://cdn.test/1.png"),
    );
    safe_props.insert("b".to_owned(), TemplateValue::from("./2.png"));
    let safe_html = render_to_string(&decoded, &safe_props, &RenderContext::new()).expect("render");
    assert_eq!(
        safe_html,
        "<img srcset=\"http://example.com/a.jpg 1x, https://example.com/b.jpg?w=2&amp;h=2 2x, /rel/c.jpg 3x\"><source SRCSET=\"https://cdn.test/1.png 1x, ./2.png 2x, /static.png 3x\">"
    );
}

#[test]
fn compiled_template_from_postcard_rejects_tampered_attr_expr_invariants() {
    use cordis_template::{AttrSanitizer, IrOp, TemplateError};

    let compiler = TemplateCompiler::new();
    let base = compiler
        .compile("<a href={props.url}>link</a>")
        .expect("compile base");

    let extract_expr = |tpl: &CompiledTemplate| {
        tpl.ops
            .iter()
            .find_map(|op| match op {
                IrOp::AttrExpr { expr, .. } => Some(expr.clone()),
                _ => None,
            })
            .expect("base AttrExpr")
    };
    let expr = extract_expr(&base);

    let tampered_cases = [
        ("onclick", AttrSanitizer::Plain),
        ("OnError", AttrSanitizer::Plain),
        ("srcdoc", AttrSanitizer::Plain),
        ("SRCDOC", AttrSanitizer::Url),
        ("href", AttrSanitizer::Plain),
        ("HREF", AttrSanitizer::Srcset),
        ("srcset", AttrSanitizer::Plain),
        ("SRCSET", AttrSanitizer::Url),
        ("class", AttrSanitizer::Url),
        ("title", AttrSanitizer::Srcset),
    ];

    for (attr_name, bad_sanitizer) in tampered_cases {
        let mut tampered = base.clone();
        tampered.ops = vec![IrOp::AttrExpr {
            name: attr_name.to_owned(),
            expr: expr.clone(),
            standalone: true,
            sanitizer: bad_sanitizer,
        }];
        let bytes = tampered.to_postcard().expect("encode tampered");
        let err = CompiledTemplate::from_postcard(&bytes).expect_err(&format!(
            "expected from_postcard to reject ({attr_name}, {bad_sanitizer:?})"
        ));
        assert!(
            matches!(err, TemplateError::Codec(_)),
            "expected TemplateError::Codec for ({attr_name}, {bad_sanitizer:?}), got {err:?}"
        );
    }
}

#[tokio::test]
async fn vm_strict_equality_ternary_and_control_flow_buffered_streaming_and_postcard() {
    let compiler = TemplateCompiler::new();
    let src = r#"---
const tier = props.score === 100 ? "perfect" : props.score !== 0 ? "active" : "empty";
const list = props.usePrimary === true ? props.primary : props.secondary;
---
<div data-tier={tier}>{#if tier === "perfect"}<b>Top</b>{:else if tier !== "empty"}<i>Mid</i>{:else}<span>Zero</span>{/if}|{#each list as item, idx}<em>{idx}:{item === "hi" ? "HI" : item}</em>{:else}<u>None</u>{/each}</div>"#;

    let compiled = compiler.compile(src).expect("compile");
    let bytes = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&bytes).expect("decode");
    assert_eq!(decoded, compiled);

    let mut props = HashMap::new();
    props.insert("score".to_owned(), TemplateValue::Int(50));
    props.insert("usePrimary".to_owned(), TemplateValue::Bool(true));
    props.insert(
        "primary".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::from("hi"),
            TemplateValue::from("there"),
        ]),
    );
    props.insert("secondary".to_owned(), TemplateValue::List(Vec::new()));

    let ctx = RenderContext::new();
    let buffered = render_to_string(&decoded, &props, &ctx).expect("buffered");
    let mut stream = render_stream(&decoded, &props, &ctx).expect("stream");
    let mut chunks = Vec::new();
    while let Some(c) = stream.next().await {
        chunks.push(c.expect("chunk"));
    }
    let streamed = chunks.concat();
    let expected = "<div data-tier=\"active\"><i>Mid</i>|<em>0:HI</em><em>1:there</em></div>";
    assert_eq!(buffered, expected);
    assert_eq!(streamed, expected);

    // Streaming renderer also enforces VmLimits::max_loop_iterations
    let tight_ctx = RenderContext::new().with_limits(VmLimits {
        max_loop_iterations: 1,
        ..VmLimits::default()
    });
    let err = match render_stream(&decoded, &props, &tight_ctx) {
        Ok(_) => panic!("expected LoopLimitExceeded in streaming render"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::LoopLimitExceeded { limit: 1 },
            ..
        }
    ));
}

#[test]
fn html5_self_closing_lowering_handles_non_void_void_and_foreign_elements() {
    let compiler = TemplateCompiler::new();
    let src = concat!(
        "<div />",
        "<script src=\"/app.js\" />",
        "<style />",
        "<br />",
        "<svg><use href=\"#icon\" /></svg>",
        "<math><mspace width=\"1em\" /></math>",
    );
    let compiled = compiler
        .compile(src)
        .expect("compile self-closing template");
    let scope = cordis_template::derive_scope_attr(&compiled.hash);
    let html = render_to_string(&compiled, &HashMap::new(), &RenderContext::new()).expect("render");
    assert_eq!(
        html,
        format!(
            "<div {scope}></div>\
             <script src=\"/app.js\"></script>\
             <style></style>\
             <br {scope}>\
             <svg {scope}><use href=\"#icon\" {scope} /></svg>\
             <math {scope}><mspace width=\"1em\" {scope} /></math>"
        )
    );
}

#[test]
fn comment_and_multiline_string_aware_scanners_parse_and_render_correctly() {
    let compiler = TemplateCompiler::new();

    // Register a child component to exercise `build_interpolated_expr` on component props too.
    let mut badge_schema = PropSchema::new();
    badge_schema.define("label");
    let badge = Arc::new(
        compiler
            .compile_with_props("<span>{label}</span>", badge_schema)
            .expect("compile Badge"),
    );
    let mut lib = ComponentLibrary::new();
    lib.register("Badge", badge);
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let src = "---\n\
/*\n\
---\n\
*/\n\
const banner = \"line1\n\
---\n\
line3\";\n\
const single = 'a\n\
---\n\
b';\n\
const a = \"ok\";\n\
const slug = \"hello\";\n\
const items = [\"x\", \"y\"];\n\
---\n\
<p>{ a /* } */ }</p>\n\
<p>{ a // }\n }</p>\n\
<a href=\"/posts/{slug // trailing comment\n}\">Link</a>\n\
<Badge label=\"hi-{slug // prop comment\n}\" />\n\
<ul>{#each items /* as x */ as item}<li>{item}</li>{/each}</ul>\n\
<pre>{banner}</pre>\n\
<pre>{single}</pre>";

    let compiled = compiler
        .compile(src)
        .expect("compile template with comments/multiline");
    let html = render_to_string(&compiled, &HashMap::new(), &ctx).expect("render");

    assert!(html.contains("<p>ok</p>"));
    assert!(html.contains("<a href=\"/posts/hello\">Link</a>"));
    assert!(html.contains("<span>hi-hello</span>"));
    assert!(html.contains("<ul><li>x</li><li>y</li></ul>"));
    assert!(html.contains("<pre>line1\n---\nline3</pre>"));
    assert!(html.contains("<pre>a\n---\nb</pre>"));
}
