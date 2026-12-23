use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::integrity::blake3_hash;
use cordis_ssr::decode_island_props;
use cordis_template::TemplateCache;
use cordis_template::error::SourceSpan;
use cordis_template::ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, IrOp, PropSchema, TemplateCompiler,
};
use cordis_template::parser::{derive_scope_attr, scope_css};
use cordis_template::render::{RenderContext, render_to_string, render_to_string_async};
use cordis_template::value::TemplateValue;
use cordis_template::vm::HostRegistry;

#[test]
fn source_span_from_offset_handles_multiline_crlf_and_utf8() {
    let src = "\u{FEFF}bom\nline2\r\némoji🦀\nend";
    assert_eq!(SourceSpan::from_offset(src, 0).line, 1);
    let line2_off = src.find("line2").unwrap();
    assert_eq!(SourceSpan::from_offset(src, line2_off).line, 2);
    let end_off = src.find("end").unwrap();
    assert_eq!(SourceSpan::from_offset(src, end_off).line, 4);
}

#[test]
fn canonical_prop_schema_hashing_is_order_independent_for_nested_maps() {
    let mut map_a = HashMap::new();
    map_a.insert("z".to_owned(), TemplateValue::Float(3.25));
    map_a.insert("a".to_owned(), TemplateValue::Int(-42));
    map_a.insert(
        "m".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::Null,
            TemplateValue::Bool(true),
            TemplateValue::Bool(false),
            TemplateValue::String("hello".to_owned()),
        ]),
    );
    let mut map_b = HashMap::new();
    map_b.insert("a".to_owned(), TemplateValue::Int(-42));
    map_b.insert(
        "m".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::Null,
            TemplateValue::Bool(true),
            TemplateValue::Bool(false),
            TemplateValue::String("hello".to_owned()),
        ]),
    );
    map_b.insert("z".to_owned(), TemplateValue::Float(3.25));

    let mut schema_a = PropSchema::new();
    schema_a.define("required_prop");
    schema_a.define_with_default("nested", Some(TemplateValue::Map(map_a)));

    let mut schema_b = PropSchema::new();
    schema_b.define("required_prop");
    schema_b.define_with_default("nested", Some(TemplateValue::Map(map_b)));

    let compiler = TemplateCompiler::new();
    let tpl_a = compiler
        .compile_with_props("<p>{required_prop}</p>", schema_a)
        .expect("compile a");
    let tpl_b = compiler
        .compile_with_props("<p>{required_prop}</p>", schema_b)
        .expect("compile b");
    assert_eq!(tpl_a.hash, tpl_b.hash);
}

fn compile_and_render_style_template(
    source: &str,
    prop_names: &[&str],
    props: &HashMap<String, TemplateValue>,
) -> (Vec<IrOp>, String) {
    let mut prop_schema = PropSchema::new();
    for &name in prop_names {
        prop_schema.define(name);
    }
    let template = TemplateCompiler::new()
        .compile_with_props(source, prop_schema)
        .expect("compile style template");
    let html = render_to_string(&template, props, &RenderContext::new()).expect("render");
    (template.ops, html)
}

#[test]
fn placeholder_scoping_preserves_dynamic_selectors_media_and_avoids_collisions() {
    let src = "---\nconst css = \".card-\" + variant + \" { color: red; } @media (min-width: \" + bp + \") { .item { color: \" + accent + \"; } } .__cordis_expr_0__ { opacity: 1; }\";\n---\n<style set:text={css}></style>";

    let mut props = HashMap::new();
    props.insert("variant".to_owned(), TemplateValue::from("primary"));
    props.insert("bp".to_owned(), TemplateValue::from("640px"));
    props.insert("accent".to_owned(), TemplateValue::from("teal"));

    let (ops, html) = compile_and_render_style_template(src, &["variant", "bp", "accent"], &props);

    assert!(matches!(
        ops.as_slice(),
        [IrOp::StyleBlock { dedup_id: None, .. }]
    ));
    assert!(html.contains(".card-primary"));
    assert!(html.contains("min-width: 640px"));
    assert!(html.contains("color: teal;"));
    assert!(html.contains(".__cordis_expr_0__"));
}

#[test]
fn boundary_split_style_closing_tags_are_escaped_while_valid_lt_is_preserved() {
    // 1. Static `<` followed by dynamic `/style><script>alert(1)</script>`
    let mut props = HashMap::new();
    props.insert(
        "payload".to_owned(),
        TemplateValue::from("/style><script>alert(1)</script>"),
    );
    let (_, html1) = compile_and_render_style_template(
        "---\nconst css = \"p { content: \\\"<\\\"; }<\" + payload;\n---\n<style set:text={css}></style>",
        &["payload"],
        &props,
    );
    assert!(
        html1.contains(r"<\/style><script>alert(1)<\/script></style>"),
        "unexpected html1: {html1}"
    );
    assert_eq!(html1.matches("</style>").count(), 1);

    // 2. Adjacent dynamic `<` + empty `""` + dynamic `/style><script>alert(2)</script>`
    let mut props2 = HashMap::new();
    props2.insert("a".to_owned(), TemplateValue::from("<"));
    props2.insert("empty".to_owned(), TemplateValue::from(""));
    props2.insert(
        "b".to_owned(),
        TemplateValue::from("/style><script>alert(2)</script>"),
    );
    let (_, html2) = compile_and_render_style_template(
        "---\nconst css = a + empty + b;\n---\n<style is:global set:text={css}></style>",
        &["a", "empty", "b"],
        &props2,
    );
    assert_eq!(html2, r"<style><\/style><script>alert(2)<\/script></style>");

    // 3. Dynamic `<` followed by static `/style>`
    let mut props3 = HashMap::new();
    props3.insert("a".to_owned(), TemplateValue::from("body{} <"));
    let (_, html3) = compile_and_render_style_template(
        "---\nconst css = a + \"/style>\";\n---\n<style is:global set:text={css}></style>",
        &["a"],
        &props3,
    );
    assert_eq!(html3, r"<style>body{} <\/style></style>");

    // 4. Valid CSS `@media (width < 600px)` across static/dynamic boundary is preserved
    let mut props4 = HashMap::new();
    props4.insert("bp".to_owned(), TemplateValue::from(" 600px"));
    let (_, html4) = compile_and_render_style_template(
        "---\nconst css = \"@media (width <\" + bp + \") { p { color: red; } }\";\n---\n<style set:text={css}></style>",
        &["bp"],
        &props4,
    );
    assert_eq!(
        html4,
        "<style>@media (width < 600px) { p { color: red; } }</style>"
    );
}

#[test]
fn props_map_and_direct_prop_access_roundtrip_and_render_across_frontmatter_and_ir() {
    let compiler = TemplateCompiler::new();

    let mut schema = PropSchema::new();
    schema.define("title");

    let unused = compiler
        .compile_with_props("<p>{title}</p>", schema.clone())
        .expect("compile unused");
    let unused_roundtrip =
        CompiledTemplate::from_postcard(&unused.to_postcard().unwrap()).expect("decode unused");
    let mut props = HashMap::new();
    props.insert("title".to_owned(), TemplateValue::from("Hello"));
    props.insert(
        "items".to_owned(),
        TemplateValue::List(vec![TemplateValue::from("a"), TemplateValue::from("b")]),
    );
    assert_eq!(
        render_to_string(&unused_roundtrip, &props, &RenderContext::new()).expect("render"),
        "<p>Hello</p>"
    );

    let child = Arc::new(
        compiler
            .compile_with_props(
                "<section>{val}<slot name=\"hdr\" /></section>",
                PropSchema::new().with_prop("val"),
            )
            .expect("compile child"),
    );
    let mut lib = ComponentLibrary::new();
    lib.register("Child", child);
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let cases = [
        ("---\nlet t = props.title;\n---\n<p>{t}</p>", "<p>Hello</p>"),
        ("<p>{props.title}</p>", "<p>Hello</p>"),
        (
            "<div data-x={props.title}></div>",
            "<div data-x=\"Hello\"></div>",
        ),
        ("{#if props.title}<p>yes</p>{/if}", "<p>yes</p>"),
        (
            "{#each props.items as item}<li>{item}</li>{/each}",
            "<li>a</li><li>b</li>",
        ),
        ("<Child val={props.title} />", "<section>Hello</section>"),
        (
            "<Child><span slot=\"hdr\">{props.title}</span></Child>",
            "<section><span>Hello</span></section>",
        ),
    ];

    for (src, expected) in cases {
        let compiled = compiler
            .compile_with_props(src, schema.clone())
            .unwrap_or_else(|e| panic!("failed to compile {src}: {e}"));
        let decoded =
            CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).expect("decode used");
        assert_eq!(
            render_to_string(&decoded, &props, &ctx).expect("render decoded"),
            expected,
            "mismatch for: {src}"
        );
    }
}

#[test]
fn component_call_direct_dense_slot_binding_handles_defaults_null_duplicates_undeclared_and_over_64_props()
 {
    let compiler = TemplateCompiler::new();

    // Child without slot-0 access, with defaults
    let mut child_schema = PropSchema::new();
    child_schema.define_with_default("a", Some(TemplateValue::from("def_a")));
    child_schema.define_with_default("b", Some(TemplateValue::from("def_b")));
    child_schema.define("c");
    let child = Arc::new(
        compiler
            .compile_with_props("<span>{a}|{b}|{c}</span>", child_schema)
            .expect("compile child"),
    );

    // Child with slot-0 access
    let mut map_child_schema = PropSchema::new();
    map_child_schema.define("a");
    let map_child = Arc::new(
        compiler
            .compile_with_props("<b>{a}:{props.extra}</b>", map_child_schema)
            .expect("compile map_child"),
    );

    // Child with >64 declared props
    let mut big_schema = PropSchema::new();
    for i in 0..70 {
        big_schema.define_with_default(format!("p{i}"), Some(TemplateValue::Int(i as i64)));
    }
    let big_child = Arc::new(
        compiler
            .compile_with_props("<i>{p0},{p65},{p69}</i>", big_schema)
            .expect("compile big_child"),
    );

    let mut lib = ComponentLibrary::new();
    lib.register("Child", child)
        .register("MapChild", map_child)
        .register("BigChild", big_child);

    let host_calls = Arc::new(AtomicUsize::new(0));
    let host_calls_clone = Arc::clone(&host_calls);
    let mut hosts = HostRegistry::new();
    hosts.register("touch", move |_args| {
        host_calls_clone.fetch_add(1, Ordering::SeqCst);
        Ok(TemplateValue::from("touched"))
    });

    let mut page_schema = PropSchema::new();
    page_schema.define("null_val");
    let page = compiler
        .compile_with_props(
            concat!(
                "<Child b={null_val} c=\"first\" c=\"second\" extra={touch()} />",
                "<MapChild a=\"ok\" extra=\"from_map\" />",
                "<BigChild p0={100} p65={null_val} />"
            ),
            page_schema,
        )
        .expect("compile page");

    let mut props = HashMap::new();
    props.insert("null_val".to_owned(), TemplateValue::Null);

    let ctx = RenderContext::new()
        .with_components(Arc::new(lib))
        .with_hosts(Arc::new(hosts));

    let html = render_to_string(&page, &props, &ctx).expect("render");
    assert_eq!(
        html,
        "<span>def_a||second</span><b>ok:from_map</b><i>100,,69</i>"
    );
    // Undeclared prop expression `extra={touch()}` was still evaluated.
    assert_eq!(host_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn island_client_directives_preserve_postcard_prop_encoding_with_and_without_slot_zero() {
    let compiler = TemplateCompiler::new();

    let mut schema_direct = PropSchema::new();
    schema_direct.define("label");
    schema_direct.define_with_default("count", Some(TemplateValue::Int(7)));
    let direct_comp = Arc::new(
        compiler
            .compile_with_props("<em>{label}:{count}</em>", schema_direct)
            .expect("compile direct_comp"),
    );

    let mut schema_map = PropSchema::new();
    schema_map.define("label");
    let map_comp = Arc::new(
        compiler
            .compile_with_props("<strong>{label}:{props.extra}</strong>", schema_map)
            .expect("compile map_comp"),
    );

    let mut lib = ComponentLibrary::new();
    lib.register("DirectIsland", direct_comp)
        .register("MapIsland", map_comp);

    let page = compiler
        .compile(concat!(
            "<DirectIsland client:load label=\"hi\" extra={42} />",
            "<MapIsland client:visible label=\"yo\" extra={99} />",
            "<OnlyIsland client:only=\"react\" flag={true} />"
        ))
        .expect("compile page");

    let ctx = RenderContext::new().with_components(Arc::new(lib));
    let html = render_to_string(&page, &HashMap::new(), &ctx).expect("render islands");

    assert!(html.contains("<em>hi:7</em></cordis-island>"));
    assert!(html.contains("<strong>yo:99</strong></cordis-island>"));
    assert!(html.contains("client=\"only\""));

    // Extract and verify every `data-cordis-props="..."` postcard payload.
    let mut decoded_payloads: Vec<HashMap<String, TemplateValue>> = Vec::new();
    let mut rest = html.as_str();
    while let Some(pos) = rest.find("data-cordis-props=\"") {
        let after = &rest[pos + "data-cordis-props=\"".len()..];
        let end = after.find('"').expect("closing quote");
        let encoded = &after[..end];
        let decoded: HashMap<String, TemplateValue> =
            decode_island_props(encoded).expect("decode postcard island props");
        decoded_payloads.push(decoded);
        rest = &after[end + 1..];
    }

    assert_eq!(decoded_payloads.len(), 3);
    assert_eq!(
        decoded_payloads[0].get("label"),
        Some(&TemplateValue::from("hi"))
    );
    assert_eq!(
        decoded_payloads[0].get("extra"),
        Some(&TemplateValue::Int(42))
    );
    assert_eq!(
        decoded_payloads[1].get("label"),
        Some(&TemplateValue::from("yo"))
    );
    assert_eq!(
        decoded_payloads[1].get("extra"),
        Some(&TemplateValue::Int(99))
    );
    assert_eq!(
        decoded_payloads[2].get("flag"),
        Some(&TemplateValue::Bool(true))
    );
}

#[tokio::test]
async fn streaming_and_buffered_numeric_and_escaped_interpolations_match_across_all_contexts() {
    let compiler = TemplateCompiler::new();

    let slot_child = Arc::new(
        compiler
            .compile("<div><slot>FALLBACK</slot></div>")
            .expect("compile slot_child"),
    );
    let mut lib = ComponentLibrary::new();
    lib.register("SlotChild", slot_child);

    let mut schema = PropSchema::new();
    for name in [
        "n", "f", "nan_f", "b", "empty", "txt", "attr", "bad_url", "good_url", "css_val",
        "raw_tpl", "json_str",
    ] {
        schema.define(name);
    }

    let src = concat!(
        "<p>{n}|{f}|{b}|{empty}|{txt}</p>",
        "<a href={bad_url} data-n={n} data-f={f} title=\"pre-{attr}-{n}\">",
        "<a href={good_url}>ok</a>",
        "</a>",
        "<style is:global set:text={css_val}></style>",
        "<style is:global set:text={n}></style>",
        "<style is:global set:text={f}></style>",
        "<template>{txt}{@html raw_tpl}</template>",
        "<script type=\"application/json\" set:json={json_str}></script>",
        "<script type=\"application/json\" set:json={nan_f}></script>",
        "<script type=\"application/json\" set:json={n}></script>",
        "<SlotChild>{empty}</SlotChild>"
    );
    let page = compiler
        .compile_with_props(src, schema)
        .expect("compile page");

    let mut props = HashMap::new();
    props.insert("n".to_owned(), TemplateValue::Int(-42));
    props.insert("f".to_owned(), TemplateValue::Float(3.5));
    props.insert("nan_f".to_owned(), TemplateValue::Float(f64::NAN));
    props.insert("b".to_owned(), TemplateValue::Bool(true));
    props.insert("empty".to_owned(), TemplateValue::Null);
    props.insert("txt".to_owned(), TemplateValue::from("<b>&</template></b>"));
    props.insert("attr".to_owned(), TemplateValue::from("\"a'&<>"));
    props.insert(
        "bad_url".to_owned(),
        TemplateValue::from("javascript:alert(1)"),
    );
    props.insert(
        "good_url".to_owned(),
        TemplateValue::from("https://example.com/?a=1&b=2"),
    );
    props.insert(
        "css_val".to_owned(),
        TemplateValue::from("body{} </style></STYLE>"),
    );
    props.insert(
        "raw_tpl".to_owned(),
        TemplateValue::from("<span></TeMpLaTe></span>"),
    );
    props.insert(
        "json_str".to_owned(),
        TemplateValue::from("</script>&\u{2028}\u{2029}"),
    );

    let ctx = RenderContext::new().with_components(Arc::new(lib));
    let buffered = render_to_string(&page, &props, &ctx).expect("buffered render");
    let streamed = render_to_string_async(&page, &props, &ctx)
        .await
        .expect("streamed render");

    assert_eq!(buffered, streamed);
    assert!(buffered.contains("<p>-42|3.5|true||&lt;b&gt;&amp;&lt;/template&gt;&lt;/b&gt;</p>"));
    assert!(buffered.contains(
        "href=\"about:blank\" data-n=\"-42\" data-f=\"3.5\" title=\"pre-&quot;a&#39;&amp;&lt;&gt;--42\""
    ));
    assert!(buffered.contains("href=\"https://example.com/?a=1&amp;b=2\""));
    assert!(buffered.contains("<style>body{} <\\/style><\\/STYLE></style>"));
    assert!(buffered.contains("<style>-42</style><style>3.5</style>"));
    assert!(buffered.contains(
        "<template>&lt;b&gt;&amp;&lt;/template&gt;&lt;/b&gt;<span>&lt;/TeMpLaTe></span></template>"
    ));
    assert!(buffered.contains(
        "<script type=\"application/json\">\"\\u003c/script\\u003e\\u0026\\u2028\\u2029\"</script>"
    ));
    assert!(buffered.contains("<script type=\"application/json\">null</script>"));
    assert!(buffered.contains("<script type=\"application/json\">-42</script>"));
    // Empty `{empty}` slot must not suppress fallback in `RenderSink::Segments`
    assert!(buffered.contains("<div>FALLBACK</div>"));
}

#[test]
fn cache_bounds_eviction_and_unbounded_churn() {
    let mut cache = TemplateCache::new();
    for i in 0..200 {
        cache
            .reload_source("pages/unbounded.cordis", &format!("<p>{i}</p>"))
            .expect("reload unbounded");
    }
    assert_eq!(cache.artifact_count(), 1);

    cache.set_max_artifacts(Some(4));
    cache
        .compile_and_insert("pages/anchor.cordis", "<p>anchor</p>")
        .expect("insert anchor");
    for i in 0..150 {
        cache
            .reload_source("pages/churn.cordis", &format!("<p>churn-{i}</p>"))
            .expect("reload churn");
        assert!(cache.artifact_count() <= 4);
    }

    cache.set_max_artifacts(None);
    assert!(cache.get_by_path("pages/churn.cordis").is_some());
}

#[test]
fn derive_scope_attr_is_deterministic_8_hex_chars() {
    let h = blake3_hash(b"<p>hi</p><style>p { color: red; }</style>");
    let attr = derive_scope_attr(&h);
    assert!(attr.starts_with("data-cordis-cid-"));
    let hex = &attr["data-cordis-cid-".len()..];
    assert_eq!(hex.len(), 8);
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(attr, derive_scope_attr(&h));
}

#[test]
fn scopes_basic_and_comma_selectors_and_pseudo_elements() {
    let scope = "data-cordis-cid-1234abcd";
    assert_eq!(
        scope_css("p { color: red; }", scope),
        "p:where([data-cordis-cid-1234abcd]) { color: red; }"
    );
    assert_eq!(
        scope_css("h1, h2::before, a:hover::after { color: blue; }", scope),
        "h1:where([data-cordis-cid-1234abcd]), h2:where([data-cordis-cid-1234abcd])::before, a:hover:where([data-cordis-cid-1234abcd])::after { color: blue; }"
    );
    assert_eq!(
        scope_css("p:before { content: \"}\"; }", scope),
        "p:where([data-cordis-cid-1234abcd]):before { content: \"}\"; }"
    );
}

#[test]
fn unwraps_global_selectors_and_mixed_combinators() {
    let scope = "data-cordis-cid-deadbeef";
    assert_eq!(
        scope_css(":global(.ext) { font-weight: bold; }", scope),
        ".ext { font-weight: bold; }"
    );
    assert_eq!(
        scope_css(".card :global(.badge) { color: green; }", scope),
        ".card:where([data-cordis-cid-deadbeef]) .badge { color: green; }"
    );
    assert_eq!(
        scope_css(":global(.dark) p { color: white; }", scope),
        ".dark p:where([data-cordis-cid-deadbeef]) { color: white; }"
    );
}

#[test]
fn handles_conditional_at_rules_and_preserves_keyframes_and_font_face() {
    let scope = "data-cordis-cid-cafebabe";
    let input = "@media (min-width: 600px) { p { color: red; } }\
                 @supports (display: grid) { .box { display: grid; } }\
                 @layer base { a { color: blue; } }\
                 @container (min-width: 300px) { span { font-size: 1rem; } }\
                 @keyframes fade { from { opacity: 0; } to { opacity: 1; } }\
                 @font-face { font-family: 'Inter'; src: url('/inter.woff2'); }";
    let out = scope_css(input, scope);
    assert!(out.contains(
        "@media (min-width: 600px) { p:where([data-cordis-cid-cafebabe]) { color: red; } }"
    ));
    assert!(out.contains(
        "@supports (display: grid) { .box:where([data-cordis-cid-cafebabe]) { display: grid; } }"
    ));
    assert!(out.contains("@layer base { a:where([data-cordis-cid-cafebabe]) { color: blue; } }"));
    assert!(out.contains(
        "@container (min-width: 300px) { span:where([data-cordis-cid-cafebabe]) { font-size: 1rem; } }"
    ));
    assert!(out.contains("@keyframes fade { from { opacity: 0; } to { opacity: 1; } }"));
    assert!(out.contains("@font-face { font-family: 'Inter'; src: url('/inter.woff2'); }"));
}

#[test]
fn skips_comments_and_quoted_strings() {
    let scope = "data-cordis-cid-00112233";
    let input = "/* comment { not a rule } */ .btn[data-label=\"a, b { c }\"] { content: \"/* not comment */ }\"; }";
    let out = scope_css(input, scope);
    assert_eq!(
        out,
        "/* comment { not a rule } */ .btn[data-label=\"a, b { c }\"]:where([data-cordis-cid-00112233]) { content: \"/* not comment */ }\"; }"
    );
}

#[test]
fn handles_backslash_escapes_outside_quotes() {
    let scope = "data-cordis-cid-44556677";
    assert_eq!(
        scope_css(r".md\:w-1\/2 { width: 50%; }", scope),
        r".md\:w-1\/2:where([data-cordis-cid-44556677]) { width: 50%; }"
    );
    assert_eq!(
        scope_css(r#".foo\:before { content: "x"; }"#, scope),
        r#".foo\:before:where([data-cordis-cid-44556677]) { content: "x"; }"#
    );
    assert_eq!(
        scope_css(r#".foo\:hover::before { content: "x"; }"#, scope),
        r#".foo\:hover:where([data-cordis-cid-44556677])::before { content: "x"; }"#
    );
    assert_eq!(
        scope_css(r#".a\"b, .c\,d { color: red; }"#, scope),
        r#".a\"b:where([data-cordis-cid-44556677]), .c\,d:where([data-cordis-cid-44556677]) { color: red; }"#
    );
    assert_eq!(
        scope_css(r".foo\>bar { color: blue; }", scope),
        r".foo\>bar:where([data-cordis-cid-44556677]) { color: blue; }"
    );
    assert_eq!(
        scope_css(r":global(.foo\)bar) { color: green; }", scope),
        r".foo\)bar { color: green; }"
    );
    assert_eq!(
        scope_css(r#".a\{b { content: "\}"; }"#, scope),
        r#".a\{b:where([data-cordis-cid-44556677]) { content: "\}"; }"#
    );
}

#[test]
fn preserves_quoted_global_and_comments_in_selectors() {
    let scope = "data-cordis-cid-8899aabb";
    assert_eq!(
        scope_css(r#".btn[data-x=":global(a)"] { color: red; }"#, scope),
        r#".btn[data-x=":global(a)"]:where([data-cordis-cid-8899aabb]) { color: red; }"#
    );
    assert_eq!(
        scope_css(r#"p/*::before*/::after { content: "x"; }"#, scope),
        r#"p/*::before*/:where([data-cordis-cid-8899aabb])::after { content: "x"; }"#
    );
    assert_eq!(
        scope_css("p /* trailing comment */ { color: red; }", scope),
        "p:where([data-cordis-cid-8899aabb]) /* trailing comment */ { color: red; }"
    );
    assert_eq!(
        scope_css("p/*:global(a)*/ { color: red; }", scope),
        "p/*:global(a)*/:where([data-cordis-cid-8899aabb]) { color: red; }"
    );
    assert_eq!(
        scope_css(r".\:global\(a\) { color: red; }", scope),
        r".\:global\(a\):where([data-cordis-cid-8899aabb]) { color: red; }"
    );
}

#[test]
fn template_value_json_escaping_non_finite_floats_and_postcard_roundtrip() {
    // Control characters, quotes, backslashes, and unicode
    let raw = "quote\"back\\slash\x08\x0c\n\r\t\x00\x01\x1f-ok-🦀";
    let tv_str = TemplateValue::String(raw.to_owned());
    let json = tv_str.to_json_string();
    assert_eq!(json, serde_json::to_string(raw).expect("serde_json string"));
    assert_eq!(
        serde_json::from_str::<String>(&json).expect("valid json string"),
        raw
    );

    // Non-finite floats serialize as null; finite floats serialize as valid JSON numbers
    assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
    assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
    assert_eq!(
        TemplateValue::Float(f64::NEG_INFINITY).to_json_string(),
        "null"
    );
    assert_eq!(TemplateValue::Float(3.5).to_json_string(), "3.5");
    assert_eq!(TemplateValue::Null.to_json_string(), "null");
    assert_eq!(TemplateValue::Bool(true).to_json_string(), "true");
    assert_eq!(TemplateValue::Bool(false).to_json_string(), "false");
    assert_eq!(TemplateValue::Int(-42).to_json_string(), "-42");

    // Nested Map & List produce valid JSON with expected contents regardless of map key order
    let nested = TemplateValue::Map(HashMap::from([
        ("alpha".to_owned(), TemplateValue::Int(1)),
        (
            "beta".to_owned(),
            TemplateValue::List(vec![
                TemplateValue::String("a\"b\nc".to_owned()),
                TemplateValue::Float(f64::NAN),
                TemplateValue::Bool(false),
            ]),
        ),
        ("empty_obj".to_owned(), TemplateValue::Map(HashMap::new())),
    ]));
    let parsed: serde_json::Value =
        serde_json::from_str(&nested.to_json_string()).expect("valid nested JSON");
    assert_eq!(
        parsed,
        serde_json::json!({
            "alpha": 1,
            "beta": ["a\"b\nc", null, false],
            "empty_obj": {}
        })
    );

    // Postcard binary wire compatibility for TemplateValue and from_postcard_map
    let value_for_postcard = TemplateValue::Map(HashMap::from([
        ("str".to_owned(), TemplateValue::from("hello\n\"world\"")),
        ("num".to_owned(), TemplateValue::Int(99)),
        ("flt".to_owned(), TemplateValue::Float(2.25)),
        ("flag".to_owned(), TemplateValue::Bool(true)),
        ("nil".to_owned(), TemplateValue::Null),
        (
            "arr".to_owned(),
            TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::from("two")]),
        ),
    ]));
    let encoded = value_for_postcard.to_postcard().expect("encode postcard");
    let decoded = TemplateValue::from_postcard(&encoded).expect("decode postcard");
    assert_eq!(decoded, value_for_postcard);

    let prop_map = HashMap::from([
        ("title".to_owned(), TemplateValue::from("Cordis")),
        ("count".to_owned(), TemplateValue::Int(7)),
    ]);
    let map_bytes = cordis_core::codec::encode_postcard(&prop_map).expect("encode postcard map");
    let decoded_map = TemplateValue::from_postcard_map(&map_bytes).expect("decode postcard map");
    assert_eq!(decoded_map, prop_map);
}

#[test]
fn parser_incremental_span_cursor_matches_from_offset_across_frontmatter_utf8_crlf_and_errors() {
    let compiler = TemplateCompiler::new();

    // 1. UTF-8 BOM + frontmatter + CRLF + multi-byte UTF-8 + multiple {#each} spans
    let src = "\u{FEFF}---\r\nconst title = \"café🦀\";\r\n---\r\n<div data-a=\"1\" data-b={title}>\r\n  <span>émoji🦀</span>\r\n  {#each items as item, idx}<li>{idx}:{item}</li>{/each}\r\n  {#each more as m}<p>{m}</p>{/each}\r\n</div>";
    let compiled = compiler.compile(src).expect("compile");

    let mut loop_spans = Vec::new();
    fn collect_loops(ops: &[IrOp], out: &mut Vec<SourceSpan>) {
        for op in ops {
            match op {
                IrOp::Loop {
                    span,
                    body,
                    else_ops,
                    ..
                } => {
                    out.push(*span);
                    collect_loops(body, out);
                    collect_loops(else_ops, out);
                }
                IrOp::Conditional { branches, else_ops } => {
                    for b in branches {
                        collect_loops(&b.ops, out);
                    }
                    collect_loops(else_ops, out);
                }
                IrOp::StyleBlock { ops, .. } | IrOp::SlotOutlet { fallback: ops, .. } => {
                    collect_loops(ops, out);
                }
                IrOp::ComponentCall { slots, .. } => {
                    for s in slots.values() {
                        collect_loops(s, out);
                    }
                }
                _ => {}
            }
        }
    }
    collect_loops(&compiled.ops, &mut loop_spans);
    assert_eq!(loop_spans.len(), 2);
    let first_off = src.find("#each items").unwrap();
    let second_off = src.find("#each more").unwrap();
    assert_eq!(loop_spans[0], SourceSpan::from_offset(src, first_off));
    assert_eq!(loop_spans[1], SourceSpan::from_offset(src, second_off));

    // 2. Cold backward error spans (off < sp_off) for unclosed {#if}, {#each}, and <style>
    let unclosed_if = "---\nconst a = 1;\n---\n<p>é</p>\n{#if a}<div data-x={a}>{a}</div>";
    let if_err = compiler.compile(unclosed_if).unwrap_err();
    assert_eq!(
        if_err.span(),
        Some(SourceSpan::from_offset(
            unclosed_if,
            unclosed_if.find("{#if").unwrap()
        ))
    );

    let unclosed_each = "<div>\r\n{#each xs as x}<span data-k={x}>{x}</span>";
    let each_err = compiler.compile(unclosed_each).unwrap_err();
    assert_eq!(
        each_err.span(),
        Some(SourceSpan::from_offset(
            unclosed_each,
            unclosed_each.find("{#each").unwrap()
        ))
    );

    let unclosed_style = "<div data-a=\"1\">ok</div>\r\n<style data-s=\"x\">body { color: red; }";
    let style_err = compiler.compile(unclosed_style).unwrap_err();
    assert_eq!(
        style_err.span(),
        Some(SourceSpan::from_offset(
            unclosed_style,
            unclosed_style.find("<style").unwrap()
        ))
    );

    // 3. Large multi-hundred-KiB template compiles linearly with exact trailing span parity
    let mut big = String::with_capacity(280_000);
    big.push_str("---\nconst label = \"ok\";\n---\n<div>\n");
    for i in 0..4_000 {
        big.push_str(&format!(
            "<p data-i=\"{i}\" data-v={{label}} class=\"row\">item-{i}-{{label}}</p>\n"
        ));
    }
    big.push_str("{#each items as it}<span>{it}</span>{/each}\n</div>");
    assert!(big.len() > 250_000);

    let big_compiled = compiler.compile(&big).expect("compile large template");
    let mut big_loops = Vec::new();
    collect_loops(&big_compiled.ops, &mut big_loops);
    assert_eq!(big_loops.len(), 1);
    assert_eq!(
        big_loops[0],
        SourceSpan::from_offset(&big, big.find("#each items").unwrap())
    );
}

#[test]
fn raw_tag_handles_multibyte_utf8_in_style_and_script_without_panicking() {
    let compiler = TemplateCompiler::new();
    let style_body = "/* 日本語コメント café 🦀 </stylex> */\n.card::after { content: \"🚀\"; }";
    let script_body = "const msg = \"こんにちは café 🦀 < 2\"; console.log(msg);";
    let tpl = format!("<style is:inline>{style_body}</STYLE \t\n ><script>{script_body}</SCRIPT >");

    let compiled = compiler.compile(&tpl).expect("compile utf-8 raw tags");
    let html = render_to_string(&compiled, &HashMap::new(), &RenderContext::new()).expect("render");
    assert!(
        html.contains(cordis_template::escape_style(style_body).as_ref()),
        "expected exact style body in `{html}`"
    );
    assert!(
        html.contains("/* 日本語コメント café 🦀 "),
        "expected exact utf-8 comment in `{html}`"
    );
    assert!(
        html.contains(".card::after { content: \"🚀\"; }"),
        "expected exact utf-8 css rule in `{html}`"
    );
    assert!(
        html.contains(script_body),
        "expected exact script body in `{html}`"
    );

    let unclosed = "<style>/* 日本語 🦀 */ body { color: red; }";
    assert!(
        compiler.compile(unclosed).is_err(),
        "unclosed utf-8 style tag should return Err without panicking"
    );
}

#[test]
fn interpolated_srcset_sanitizes_unsafe_static_prefixes_and_cross_boundary_schemes() {
    assert!(AttrSanitizer::Url.requires_full_value());
    assert!(AttrSanitizer::Srcset.requires_full_value());
    assert!(!AttrSanitizer::Plain.requires_full_value());

    let compiler = TemplateCompiler::new();
    let schema = PropSchema::new()
        .with_prop("payload")
        .with_prop("img")
        .with_prop("tail")
        .with_prop("cls");

    let tpl = concat!(
        "<img srcset=\"javascript:{payload} 1x, https://cdn.example.com/{img} 2x\">",
        "<img srcset=\"//evil.com/{img} 1x, /local/{img} 2x\">",
        "<img srcset=\"java{tail} 1x, https://safe.example.com/{img} 2x\">",
        "<div class=\"prefix-{cls}\"></div>"
    );
    let compiled = compiler
        .compile_with_props(tpl, schema)
        .expect("compile interpolated srcset");

    // Plain interpolated attribute should still stream part-by-part (static prefix in StaticHtml)
    let has_plain_static_prefix = compiled
        .ops
        .iter()
        .any(|op| matches!(op, IrOp::StaticHtml(s) if s.contains("class=\"prefix-")));
    assert!(
        has_plain_static_prefix,
        "expected Plain interpolated attribute to stream static prefix without coalescing"
    );

    let props = HashMap::from([
        ("payload".to_owned(), TemplateValue::from("alert(1)")),
        ("img".to_owned(), TemplateValue::from("hero.png")),
        ("tail".to_owned(), TemplateValue::from("script:alert(2)")),
        ("cls".to_owned(), TemplateValue::from("active")),
    ]);
    let html = render_to_string(&compiled, &props, &RenderContext::new()).expect("render");
    assert!(
        !html.contains("javascript:"),
        "javascript: scheme must be stripped from interpolated srcset: {html}"
    );
    assert!(
        !html.contains("//evil.com/"),
        "protocol-relative URL must be stripped from interpolated srcset: {html}"
    );
    assert!(html.contains("https://cdn.example.com/hero.png 2x"));
    assert!(html.contains("/local/hero.png 2x"));
    assert!(html.contains("https://safe.example.com/hero.png 2x"));
    assert!(html.contains("class=\"prefix-active\""));
}
