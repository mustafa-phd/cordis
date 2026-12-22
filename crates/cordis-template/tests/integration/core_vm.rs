use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::{Context, Service};
use cordis_ssr::VOID_TAGS;
use cordis_template::{
    BytecodeCache, HostRegistry, RenderContext, TEMPLATE_SERVICE_NAME, TemplateCompiler,
    TemplateError, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService,
    TemplateValue, VmErrorKind, VmLimits, compile_frontmatter, execute_chunk, is_void_tag,
    parse_template_body, render_to_string, split_frontmatter, template_component, valid_name,
};
use futures_util::StreamExt;

// ===========================================================================
// Deliverable 1: Core Plugin (std:template) & Astro-style Zero-Regex Parser
// ===========================================================================

#[tokio::test]
async fn service_registration_callable_and_component_lifecycle_cleanup() {
    assert_eq!(TemplateService::NAME, TEMPLATE_SERVICE_NAME);
    assert_eq!(TemplateService::NAME, "std:template");

    let ctx = Context::new();
    let fiber = ctx
        .use_component(template_component())
        .expect("mount template component");
    fiber.await_active().await.expect("fiber active");
    assert!(fiber.is_ready(), "template component fiber must be ready");

    let svc = ctx
        .get_service::<TemplateService>()
        .expect("std:template service must be registered");

    svc.register_template(
        "pages/hello.cordis",
        "---\nconst greeting = \"Hello, \" + props.name;\n---\n<h1>{greeting}</h1>",
    )
    .expect("register template");

    let mut props = HashMap::new();
    props.insert("name".to_owned(), TemplateValue::from("Cordis <2026>"));
    let req = TemplateRequest {
        path: "pages/hello.cordis".to_owned(),
        props,
    };

    // Binary postcard round-trip of TemplateRequest
    let req_bytes = req.to_postcard().expect("encode request");
    let decoded_req = TemplateRequest::from_postcard(&req_bytes).expect("decode request");
    assert_eq!(decoded_req, req);

    // CallableService invocation via Scoped<TemplateService>
    let res = svc.call(decoded_req).expect("render via CallableService");
    assert_eq!(res.html, "<h1>Hello, Cordis &lt;2026&gt;</h1>");

    // Binary postcard round-trip of TemplateResponse
    let res_bytes = res.to_postcard().expect("encode response");
    let decoded_res = TemplateResponse::from_postcard(&res_bytes).expect("decode response");
    assert_eq!(decoded_res, res);

    // Intercept metadata namespace resolution
    let scoped_ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta {
        namespace: Some("pages".to_owned()),
    });
    let scoped_svc = scoped_ctx
        .get_service::<TemplateService>()
        .expect("scoped service");
    let mut ns_props = HashMap::new();
    ns_props.insert("name".to_owned(), TemplateValue::from("World"));
    let ns_res = scoped_svc
        .call(TemplateRequest {
            path: "hello.cordis".to_owned(),
            props: ns_props,
        })
        .expect("namespaced call");
    assert_eq!(ns_res.html, "<h1>Hello, World</h1>");

    // Streaming through cordis-ssr render_to_string & render_stream
    let ssr_str = svc
        .render_ssr_string(
            "pages/hello.cordis",
            &HashMap::from([("name".to_owned(), TemplateValue::from("SSR"))]),
        )
        .await
        .expect("ssr string");
    assert_eq!(ssr_str, "<h1>Hello, SSR</h1>");

    let mut ssr_stream = svc
        .render_ssr_stream(
            "pages/hello.cordis",
            &HashMap::from([("name".to_owned(), TemplateValue::from("Stream"))]),
        )
        .expect("ssr stream");
    let mut chunks = Vec::new();
    while let Some(chunk) = ssr_stream.next().await {
        chunks.push(chunk.expect("ssr stream chunk"));
    }
    assert_eq!(chunks.concat(), "<h1>Hello, Stream</h1>");

    // Component lifecycle cleanup removes std:template service
    fiber.dispose().await.expect("dispose fiber");
    assert!(
        ctx.get_service::<TemplateService>().is_none(),
        "std:template service must be removed when component fiber disposes"
    );
}

#[test]
fn astro_frontmatter_splitting_void_tags_and_delimiter_diagnostics() {
    // Valid split with UTF-8 BOM and CRLF
    let src =
        "\u{feff}---\r\nconst x = 1;\r\n---\r\n<br><img src=\"/a.png\" alt=\"hi\"><input disabled>";
    let split = split_frontmatter(src).expect("valid split");
    assert_eq!(split.frontmatter, Some("const x = 1;\r\n"));
    assert_eq!(
        split.body,
        "<br><img src=\"/a.png\" alt=\"hi\"><input disabled>"
    );

    // All 13 HTML5 void tags render with no closing tag
    assert_eq!(VOID_TAGS.len(), 13);
    let mut void_template = String::new();
    for &tag in &VOID_TAGS {
        assert!(is_void_tag(tag));
        void_template.push_str(&format!("<{tag} data-v=\"1\">"));
    }
    let compiler = TemplateCompiler::new();
    let compiled = compiler.compile(&void_template).expect("compile void tags");
    let rendered = render_to_string(&compiled, &HashMap::new(), &RenderContext::new())
        .expect("render void tags");
    for &tag in &VOID_TAGS {
        assert!(rendered.contains(&format!("<{tag} data-v=\"1\">")));
        assert!(!rendered.contains(&format!("</{tag}>")));
    }

    // Unclosed frontmatter delimiter rejected with line/col diagnostic
    let err = split_frontmatter("---\nconst a = 1;\n<p>oops</p>").unwrap_err();
    let span = err.span().expect("must have span");
    assert_eq!(span.line, 1);
    assert_eq!(span.column, 1);

    // Unclosed expression delimiter
    let err = parse_template_body("<div>\n  {unclosed\n</div>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));
    assert_eq!(err.span().unwrap().line, 2);

    // Mismatched closing tag
    let err = parse_template_body("<div><span>hi</div></span>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Unclosed quoted attribute
    let err = parse_template_body("<a href=\"/unclosed>link</a>", 0).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // Invalid tag and attribute names rejected via valid_name rules
    assert!(valid_name("data-test_1:ok"));
    assert!(!valid_name("bad name"));
    assert!(!valid_name(""));
    assert!(parse_template_body("<div bad$attr=\"1\"></div>", 0).is_err());
    assert!(parse_template_body("<1bad></1bad>", 0).is_err());
}

// ===========================================================================
// Deliverable 2: Purpose-Built Zero-Dep Bytecode VM for Unified Frontmatter
// ===========================================================================

#[test]
fn vm_language_constructs_host_calls_and_postcard_roundtrip() {
    let script = r#"
        const title = "Cordis";
        let sum = 0;
        const nums = [1, 2, 3, 4, 5];
        for n in nums {
            if n % 2 == 1 {
                sum = sum + n;
            } else {
                sum = sum + n * 10;
            }
        }
        const meta = { author: "team", count: nums.length, active: true && !false };
        const label = upper(title) + ":" + meta.author + ":" + nums[2];
    "#;

    let limits = VmLimits::default();
    let chunk = compile_frontmatter(script, &limits).expect("compile frontmatter");

    // BytecodeChunk direct postcard round-trip
    let chunk_bytes = chunk.to_postcard().expect("encode chunk");
    let decoded_chunk =
        cordis_template::BytecodeChunk::from_postcard(&chunk_bytes).expect("decode chunk");
    assert_eq!(decoded_chunk, chunk);

    let mut hosts = HostRegistry::new();
    hosts.register("upper", |args| match args.first() {
        Some(TemplateValue::String(s)) => Ok(TemplateValue::String(s.to_ascii_uppercase())),
        _ => Err("expected string".to_owned()),
    });

    let frame = execute_chunk(&decoded_chunk, Vec::new(), &hosts, &limits).expect("run vm");
    let sum_slot = decoded_chunk.slot_map["sum"];
    let label_slot = decoded_chunk.slot_map["label"];
    let meta_slot = decoded_chunk.slot_map["meta"];

    // Odd: 1 + 3 + 5 = 9; Even: 20 + 40 = 60 => 69
    assert_eq!(frame.get_slot(sum_slot), Some(&TemplateValue::Int(69)));
    assert_eq!(
        frame.get_slot(label_slot),
        Some(&TemplateValue::String("CORDIS:team:3".to_owned()))
    );

    // TemplateValue direct postcard round-trip without JSON
    let meta_val = frame.get_slot(meta_slot).unwrap().clone();
    let val_bytes = meta_val.to_postcard().expect("encode TemplateValue");
    let decoded_val = TemplateValue::from_postcard(&val_bytes).expect("decode TemplateValue");
    assert_eq!(decoded_val, meta_val);

    // Const reassignment rejected at compile time
    let const_err = compile_frontmatter("const x = 1;\nx = 2;", &limits).unwrap_err();
    assert!(matches!(
        const_err,
        TemplateError::Vm {
            kind: VmErrorKind::ConstReassignment(_),
            ..
        }
    ));

    // Unallowlisted host function rejected deterministically
    let unallowed_chunk = compile_frontmatter("const x = read_file(\"/etc/passwd\");", &limits)
        .expect("compile host call");
    let host_err = execute_chunk(&unallowed_chunk, Vec::new(), &hosts, &limits).unwrap_err();
    assert!(matches!(
        host_err,
        TemplateError::Vm {
            kind: VmErrorKind::UnknownHostFunction(ref name),
            ..
        } if name == "read_file"
    ));
}

#[test]
fn vm_security_limits_and_bytecode_cache_reuse() {
    let hosts = HostRegistry::new();

    // 1. Loop iteration cap
    let loop_script = "let acc = 0;\nfor x in [1, 2, 3, 4, 5, 6] { acc = acc + x; }";
    let tight_loop = VmLimits {
        max_loop_iterations: 3,
        ..VmLimits::default()
    };
    let chunk = compile_frontmatter(loop_script, &tight_loop).expect("compile");
    let err = execute_chunk(&chunk, Vec::new(), &hosts, &tight_loop).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::LoopLimitExceeded { limit: 3 },
            ..
        }
    ));

    // 2. Fuel exhaustion
    let tight_fuel = VmLimits {
        max_fuel: 5,
        ..VmLimits::default()
    };
    let err = execute_chunk(&chunk, Vec::new(), &hosts, &tight_fuel).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::FuelExhausted { limit: 5 },
            ..
        }
    ));

    // 3. Expression nesting depth cap
    let deep_expr = "const x = ((((((((((1))))))))));";
    let tight_depth = VmLimits {
        max_depth: 4,
        ..VmLimits::default()
    };
    let err = compile_frontmatter(deep_expr, &tight_depth).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::DepthExceeded { limit: 4 },
            ..
        }
    ));

    // 4. Allocation cap
    let big_str = "let s = \"abcdefgh\";\nfor i in [1, 2, 3, 4] { s = s + s; }";
    let tight_alloc = VmLimits {
        max_allocations: 32,
        ..VmLimits::default()
    };
    let chunk = compile_frontmatter(big_str, &tight_alloc).expect("compile");
    let err = execute_chunk(&chunk, Vec::new(), &hosts, &tight_alloc).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::AllocationLimitExceeded { limit: 32 },
            ..
        }
    ));

    // 5. BytecodeCache O(1) reuse across CRLF/LF normalized identical frontmatter
    let cache = BytecodeCache::new();
    let limits = VmLimits::default();
    let c1 = cache
        .get_or_compile("const a = 1;\nconst b = a + 2;", &limits)
        .expect("first compile");
    let c2 = cache
        .get_or_compile("const a = 1;\r\nconst b = a + 2;\r\n", &limits)
        .expect("second lookup");
    assert!(Arc::ptr_eq(&c1, &c2));
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 1);
    assert_eq!(cache.len(), 1);
}

#[test]
fn borrowed_vm_indexed_loop_passes_default_limits_and_scales_linearly() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("---\nconst items = props.items;\nconst indices = props.indices;\n---\n{#each indices as i}{items[i]},{/each}")
        .expect("compile indexed loop");

    for n in [100usize, 800usize] {
        let items: Vec<TemplateValue> = (0..n)
            .map(|i| TemplateValue::String(format!("item-{i:04}")))
            .collect();
        let indices: Vec<TemplateValue> = (0..n).map(|i| TemplateValue::Int(i as i64)).collect();
        let mut props = HashMap::new();
        props.insert("items".to_owned(), TemplateValue::List(items));
        props.insert("indices".to_owned(), TemplateValue::List(indices));

        let html = render_to_string(&tpl, &props, &RenderContext::new()).unwrap_or_else(|e| {
            panic!("indexed loop failed at N={n} under default VmLimits: {e:?}")
        });
        let expected: String = (0..n).map(|i| format!("item-{i:04},")).collect();
        assert_eq!(html, expected);
    }
}

#[test]
fn borrowed_vm_multihop_field_reads_ignore_sibling_keys() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("<span>{props.root.nested.leaf}</span>")
        .expect("compile multihop template");

    let mut nested = HashMap::with_capacity(3_201);
    for k in 0..3_200 {
        nested.insert(
            format!("sibling_{k:04}"),
            TemplateValue::String("unused-sibling-payload".to_owned()),
        );
    }
    nested.insert("leaf".to_owned(), TemplateValue::from("target-leaf"));

    let mut root = HashMap::new();
    root.insert("nested".to_owned(), TemplateValue::Map(nested));

    let mut props = HashMap::new();
    props.insert("root".to_owned(), TemplateValue::Map(root));

    // Tight allocation budget is far smaller than the 3,200 sibling keys in `nested`.
    let ctx = RenderContext::new().with_limits(VmLimits {
        max_allocations: 128,
        ..VmLimits::default()
    });
    let html = render_to_string(&tpl, &props, &ctx).expect("multihop read under tight budget");
    assert_eq!(html, "<span>target-leaf</span>");
}

#[test]
fn borrowed_vm_each_loop_avoids_cloning_large_list_and_supports_nested_and_map_loops() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("{#if props.items}{#each props.items as item}{item.id},{/each}{/if}")
        .expect("compile each loop");

    // 1,600 maps x 16 fields each => deep alloc_weight > 200,000, well above default 65,536.
    let items: Vec<TemplateValue> = (0..1_600)
        .map(|i| {
            let mut m = HashMap::with_capacity(16);
            m.insert("id".to_owned(), TemplateValue::Int(i as i64));
            for f in 1..16 {
                m.insert(
                    format!("field_{f:02}"),
                    TemplateValue::String(format!("payload-{i}-{f}")),
                );
            }
            TemplateValue::Map(m)
        })
        .collect();

    let mut props = HashMap::new();
    props.insert("items".to_owned(), TemplateValue::List(items));

    // Must succeed under default VmLimits AND under a tight allocation cap (2,000 << 200,000).
    let tight_ctx = RenderContext::new().with_limits(VmLimits {
        max_allocations: 2_000,
        ..VmLimits::default()
    });
    let html = render_to_string(&tpl, &props, &tight_ctx).expect("render 1600 16-field maps");
    let expected: String = (0..1_600).map(|i| format!("{i},")).collect();
    assert_eq!(html, expected);

    // Nested borrowed field-path loops + map iteration without cloning map values
    let nested_tpl = compiler
        .compile("{#each props.groups as g, gi}{#each g.items as it, ii}{gi}:{ii}:{it.id};{/each}{/each}{#each props.meta as k}{k}={props.meta[k]};{/each}")
        .expect("compile nested and map loop");
    let mut g0 = HashMap::new();
    g0.insert(
        "items".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::Map(HashMap::from([("id".to_owned(), TemplateValue::from("a"))])),
            TemplateValue::Map(HashMap::from([("id".to_owned(), TemplateValue::from("b"))])),
        ]),
    );
    let mut meta = HashMap::new();
    meta.insert("z".to_owned(), TemplateValue::Int(2));
    meta.insert("a".to_owned(), TemplateValue::Int(1));
    let nested_props = HashMap::from([
        (
            "groups".to_owned(),
            TemplateValue::List(vec![TemplateValue::Map(g0)]),
        ),
        ("meta".to_owned(), TemplateValue::Map(meta)),
    ]);
    let nested_html =
        render_to_string(&nested_tpl, &nested_props, &RenderContext::new()).expect("render nested");
    assert_eq!(nested_html, "0:0:a;0:1:b;a=1;z=2;");
}

#[test]
fn frontmatter_block_scoping_deterministic_map_iteration_and_body_isolation() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile(
            r#"---
let badge = "default";
let count = 1;
if props.active {
    const label = "ON";
    let count = count + 10;
    badge = label + ":" + count;
} else {
    const label = "OFF";
    let count = count + 20;
    badge = label + ":" + count;
}
let entries = "";
for k in props.meta {
    const pair = k + "=" + props.meta[k] + ";";
    entries = entries + pair;
}
---
<div data-badge="{badge}" data-count="{count}">{entries}</div>"#,
        )
        .expect("compile scoped frontmatter template");

    let mut meta = HashMap::new();
    meta.insert("z_key".to_owned(), TemplateValue::from("3"));
    meta.insert("a_key".to_owned(), TemplateValue::from("1"));
    meta.insert("m_key".to_owned(), TemplateValue::from("2"));

    let active_props = HashMap::from([
        ("active".to_owned(), TemplateValue::Bool(true)),
        ("meta".to_owned(), TemplateValue::Map(meta.clone())),
    ]);
    let active_html =
        render_to_string(&tpl, &active_props, &RenderContext::new()).expect("render active branch");
    assert_eq!(
        active_html,
        "<div data-badge=\"ON:11\" data-count=\"1\">a_key=1;m_key=2;z_key=3;</div>"
    );

    let inactive_props = HashMap::from([
        ("active".to_owned(), TemplateValue::Bool(false)),
        ("meta".to_owned(), TemplateValue::Map(meta)),
    ]);
    let inactive_html = render_to_string(&tpl, &inactive_props, &RenderContext::new())
        .expect("render inactive branch");
    assert_eq!(
        inactive_html,
        "<div data-badge=\"OFF:21\" data-count=\"1\">a_key=1;m_key=2;z_key=3;</div>"
    );

    // Template body cannot see block-local frontmatter variables
    let leak_err = compiler
        .compile(
            r#"---
if props.active {
    const hidden = "secret";
}
---
<p>{hidden}</p>"#,
        )
        .unwrap_err();
    assert!(matches!(
        leak_err,
        TemplateError::Vm {
            kind: VmErrorKind::UndefinedVariable(ref name),
            ..
        } if name == "hidden"
    ));
}
