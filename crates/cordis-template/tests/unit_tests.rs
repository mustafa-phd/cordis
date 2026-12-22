use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::integrity::blake3_hash;
use cordis_ssr::decode_island_props;
use cordis_template::cache::TemplateCache;
use cordis_template::css::{derive_scope_attr, scope_css};
use cordis_template::error::{LineIndex, SourceSpan};
use cordis_template::ir::{
    CanonicalTemplateValue, CompiledTemplate, ComponentLibrary, IrBuilder, IrOp, PropSchema,
    SlotSchema, TemplateCompiler, encode_canonical_prop_schema,
};
use cordis_template::parser::{RawTextPart, TemplateNode};
use cordis_template::render::{RenderContext, render_to_string, render_to_string_async};
use cordis_template::value::TemplateValue;
use cordis_template::vm::{HostRegistry, VmLimits};

#[test]
fn line_index_matches_source_span_from_offset_exactly() {
    let cases = [
        "",
        "single line",
        "line1\nline2\nline3",
        "line1\r\nline2\r\nline3\r\n",
        "\n\n\n",
        "\u{FEFF}bom\nline2\némoji🦀\nend",
    ];
    for src in cases {
        let idx = LineIndex::new(src);
        for offset in 0..=src.len() + 2 {
            if offset <= src.len() && !src.is_char_boundary(offset) {
                continue;
            }
            assert_eq!(
                idx.span_at(offset),
                SourceSpan::from_offset(src, offset),
                "mismatch for src={src:?} at offset={offset}"
            );
        }
    }
}

#[test]
fn iterative_canonical_prop_schema_encoding_matches_serde_postcard_bytes() {
    let mut inner_map = HashMap::new();
    inner_map.insert("z".to_owned(), TemplateValue::Float(3.25));
    inner_map.insert("a".to_owned(), TemplateValue::Int(-42));
    inner_map.insert(
        "m".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::Null,
            TemplateValue::Bool(true),
            TemplateValue::Bool(false),
            TemplateValue::String("hello".to_owned()),
        ]),
    );

    let mut schema = PropSchema::new();
    schema.define("required_prop");
    schema.define_with_default("nested", Some(TemplateValue::Map(inner_map)));

    let canonical_defaults: Vec<Option<CanonicalTemplateValue<'_>>> = schema
        .defaults
        .iter()
        .map(|opt| opt.as_ref().map(CanonicalTemplateValue::from_value))
        .collect();
    let expected = postcard::to_allocvec(&(&schema.names, &canonical_defaults))
        .expect("serde postcard encode");
    let actual = encode_canonical_prop_schema(&schema);
    assert_eq!(actual, expected);
}

fn compile_and_render_style_parts(
    parts: Vec<RawTextPart>,
    scope_attr: Option<&str>,
    prop_names: &[&str],
    props: &HashMap<String, TemplateValue>,
) -> (Vec<IrOp>, String) {
    let mut prop_schema = PropSchema::new();
    let mut slot_map = HashMap::new();
    slot_map.insert("props".to_owned(), 0u16);
    for &name in prop_names {
        let idx = prop_schema.define(name);
        slot_map.insert(name.to_owned(), idx + 1);
    }
    let next_slot = 1 + u16::try_from(prop_schema.len()).expect("prop count");
    let mut slot_schema = SlotSchema::default();
    let mut builder = IrBuilder {
        slot_map,
        next_slot,
        slot_schema: &mut slot_schema,
        limits: VmLimits::default(),
        in_template_depth: 0,
        foreign_depth: 0,
        depth: 0,
        scope_attr: scope_attr.map(ToOwned::to_owned),
    };
    let node = TemplateNode::RawTextElement {
        tag: "style".to_owned(),
        attrs: Vec::new(),
        parts,
        is_style: true,
        is_script_json: false,
        span: SourceSpan::default(),
    };
    let mut ops = Vec::new();
    builder
        .lower_node(&node, &mut ops)
        .expect("lower style node");

    let template = CompiledTemplate {
        hash: blake3_hash(b"unit-test-style"),
        frontmatter: None,
        props_slot: 0,
        uses_props_map: false,
        local_count: builder.next_slot,
        prop_schema,
        slot_schema,
        ops: ops.clone(),
        estimated_size: 128,
        imports: Vec::new(),
    };
    let html = render_to_string(&template, props, &RenderContext::new()).expect("render");
    (ops, html)
}

#[test]
fn placeholder_scoping_preserves_dynamic_selectors_media_and_avoids_collisions() {
    let parts = vec![
        RawTextPart::Static(".card-".to_owned()),
        RawTextPart::Expr {
            expr: "variant".to_owned(),
            span: SourceSpan::default(),
        },
        RawTextPart::Static(" { color: red; } @media (min-width: ".to_owned()),
        RawTextPart::Expr {
            expr: "bp".to_owned(),
            span: SourceSpan::default(),
        },
        RawTextPart::Static(") { .item { color: ".to_owned()),
        RawTextPart::Expr {
            expr: "accent".to_owned(),
            span: SourceSpan::default(),
        },
        RawTextPart::Static("; } } .__cordis_expr_0__ { opacity: 1; }".to_owned()),
    ];

    let mut props = HashMap::new();
    props.insert("variant".to_owned(), TemplateValue::from("primary"));
    props.insert("bp".to_owned(), TemplateValue::from("640px"));
    props.insert("accent".to_owned(), TemplateValue::from("teal"));

    let scope = "data-cordis-cid-abcdef01";
    let (ops, html) =
        compile_and_render_style_parts(parts, Some(scope), &["variant", "bp", "accent"], &props);

    assert!(matches!(
        ops.as_slice(),
        [IrOp::StyleBlock { dedup_id: None, .. }]
    ));
    assert_eq!(
        html,
        format!(
            "<style>.card-primary:where([{scope}]) {{ color: red; }} @media (min-width: 640px) {{ .item:where([{scope}]) {{ color: teal; }} }} .__cordis_expr_0__:where([{scope}]) {{ opacity: 1; }}</style>"
        )
    );
}

#[test]
fn boundary_split_style_closing_tags_are_escaped_while_valid_lt_is_preserved() {
    // 1. Static `<` followed by dynamic `/style><script>alert(1)</script>`
    let mut props = HashMap::new();
    props.insert(
        "payload".to_owned(),
        TemplateValue::from("/style><script>alert(1)</script>"),
    );
    let (_, html1) = compile_and_render_style_parts(
        vec![
            RawTextPart::Static("p { content: \"<\"; }<".to_owned()),
            RawTextPart::Expr {
                expr: "payload".to_owned(),
                span: SourceSpan::default(),
            },
        ],
        Some("data-cordis-cid-11223344"),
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
    let (_, html2) = compile_and_render_style_parts(
        vec![
            RawTextPart::Expr {
                expr: "a".to_owned(),
                span: SourceSpan::default(),
            },
            RawTextPart::Expr {
                expr: "empty".to_owned(),
                span: SourceSpan::default(),
            },
            RawTextPart::Expr {
                expr: "b".to_owned(),
                span: SourceSpan::default(),
            },
        ],
        None,
        &["a", "empty", "b"],
        &props2,
    );
    assert_eq!(html2, r"<style><\/style><script>alert(2)<\/script></style>");

    // 3. Dynamic `<` followed by static `/style>`
    let mut props3 = HashMap::new();
    props3.insert("a".to_owned(), TemplateValue::from("body{} <"));
    let (_, html3) = compile_and_render_style_parts(
        vec![
            RawTextPart::Expr {
                expr: "a".to_owned(),
                span: SourceSpan::default(),
            },
            RawTextPart::Static("/style>".to_owned()),
        ],
        None,
        &["a"],
        &props3,
    );
    assert_eq!(html3, r"<style>body{} <\/style></style>");

    // 4. Valid CSS `@media (width < 600px)` across static/dynamic boundary is preserved
    let mut props4 = HashMap::new();
    props4.insert("bp".to_owned(), TemplateValue::from(" 600px"));
    let (_, html4) = compile_and_render_style_parts(
        vec![
            RawTextPart::Static("@media (width <".to_owned()),
            RawTextPart::Expr {
                expr: "bp".to_owned(),
                span: SourceSpan::default(),
            },
            RawTextPart::Static(") { p { color: red; } }".to_owned()),
        ],
        Some("data-cordis-cid-55667788"),
        &["bp"],
        &props4,
    );
    assert_eq!(
        html4,
        "<style>@media (width < 600px) { p:where([data-cordis-cid-55667788]) { color: red; } }</style>"
    );
}

#[test]
fn uses_props_map_flag_tracks_slot_zero_access_across_frontmatter_and_ir() {
    let compiler = TemplateCompiler::new();

    let mut schema = PropSchema::new();
    schema.define("title");

    let unused = compiler
        .compile_with_props("<p>{title}</p>", schema.clone())
        .expect("compile unused");
    assert!(!unused.uses_props_map);

    let unused_roundtrip =
        CompiledTemplate::from_postcard(&unused.to_postcard().unwrap()).expect("decode unused");
    assert!(!unused_roundtrip.uses_props_map);

    let cases = [
        "---\nlet t = props.title;\n---\n<p>{t}</p>",
        "<p>{props.title}</p>",
        "<div data-x={props.title}></div>",
        "{#if props.title}<p>yes</p>{/if}",
        "{#each props.items as item}<li>{item}</li>{/each}",
        "<Child val={props.title} />",
        "<Child><span slot=\"hdr\">{props.title}</span></Child>",
    ];

    for src in cases {
        let compiled = compiler
            .compile_with_props(src, schema.clone())
            .unwrap_or_else(|e| panic!("failed to compile {src}: {e}"));
        assert!(
            compiled.uses_props_map,
            "expected uses_props_map == true for: {src}"
        );
        let decoded =
            CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).expect("decode used");
        assert!(decoded.uses_props_map);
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
    assert!(!child.uses_props_map);

    // Child with slot-0 access
    let mut map_child_schema = PropSchema::new();
    map_child_schema.define("a");
    let map_child = Arc::new(
        compiler
            .compile_with_props("<b>{a}:{props.extra}</b>", map_child_schema)
            .expect("compile map_child"),
    );
    assert!(map_child.uses_props_map);

    // Child with >64 declared props (tests Vec<bool> fallback path)
    let mut big_schema = PropSchema::new();
    for i in 0..70 {
        big_schema.define_with_default(format!("p{i}"), Some(TemplateValue::Int(i as i64)));
    }
    let big_child = Arc::new(
        compiler
            .compile_with_props("<i>{p0},{p65},{p69}</i>", big_schema)
            .expect("compile big_child"),
    );
    assert!(!big_child.uses_props_map);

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
    assert!(!page.uses_props_map);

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
    assert!(!direct_comp.uses_props_map);

    let mut schema_map = PropSchema::new();
    schema_map.define("label");
    let map_comp = Arc::new(
        compiler
            .compile_with_props("<strong>{label}:{props.extra}</strong>", schema_map)
            .expect("compile map_comp"),
    );
    assert!(map_comp.uses_props_map);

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
fn insertion_order_stays_empty_when_unbounded_and_compacts_when_bounded() {
    let mut cache = TemplateCache::new();
    for i in 0..200 {
        cache
            .reload_source("pages/unbounded.cordis", &format!("<p>{i}</p>"))
            .expect("reload unbounded");
    }
    assert_eq!(cache.artifact_count(), 1);
    assert_eq!(
        cache.insertion_order_len(),
        0,
        "insertion_order must not accumulate entries when max_artifacts is None"
    );

    // Switching to Some(cap) seeds insertion_order; repeated stale releases compact it.
    cache.set_max_artifacts(Some(4));
    assert_eq!(cache.insertion_order_len(), 1);
    // Pin an oldest entry at the front so stale entries accumulate behind it until compaction.
    cache
        .compile_and_insert("pages/anchor.cordis", "<p>anchor</p>")
        .expect("insert anchor");
    for i in 0..150 {
        cache
            .reload_source("pages/churn.cordis", &format!("<p>churn-{i}</p>"))
            .expect("reload churn");
        assert!(
            cache.insertion_order_len() <= 64,
            "insertion_order must be compacted at cap.saturating_mul(2).max(64)"
        );
    }

    // Clearing max_artifacts clears insertion_order immediately.
    cache.set_max_artifacts(None);
    assert_eq!(cache.insertion_order_len(), 0);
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
