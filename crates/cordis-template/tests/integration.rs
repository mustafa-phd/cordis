//! Comprehensive integration and security tests for `crates/cordis-template`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use cordis_core::integrity::{IntegrityError, MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, Service};
use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions, VOID_TAGS, decode_island_props};
use cordis_template::{
    BytecodeCache, CacheUpdateOutcome, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_HTML_DEPTH,
    HostRegistry, PropSchema, RenderContext, SignedTemplateBundle, TEMPLATE_SERVICE_NAME,
    TemplateCache, TemplateCompiler, TemplateConfig, TemplateError, TemplateInterceptMeta,
    TemplateRequest, TemplateResponse, TemplateService, TemplateValue, VmErrorKind, VmLimits,
    compile_frontmatter, execute_chunk, is_void_tag, parse_template_body,
    parse_template_body_with_limit, render_stream, render_to_string, render_to_string_async,
    render_via_ssr_stream, render_via_ssr_string, split_frontmatter, template_component,
    valid_name,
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
// Deliverable 4: O(1) Content-Addressed Cache, HMR Graph & ML-DSA-65 Ledger
// ===========================================================================

#[test]
fn cache_deduplication_transitive_invalidation_cycles_unchanged_skip_and_ledger() {
    let mut cache = TemplateCache::new();

    // 1. Content deduplication across two paths with identical source
    let shared_src = "<button class=\"btn\"><slot /></button>";
    let b1 = cache
        .compile_and_insert("components/Button.cordis", shared_src)
        .expect("compile Button");
    let b2 = cache
        .compile_and_insert("components/ButtonAlias.cordis", shared_src)
        .expect("dedup ButtonAlias");
    assert!(matches!(b1, CacheUpdateOutcome::Compiled { .. }));
    assert!(matches!(b2, CacheUpdateOutcome::Deduplicated { .. }));
    assert!(Arc::ptr_eq(b1.template(), b2.template()));
    assert_eq!(cache.artifact_count(), 1);
    assert_eq!(cache.compile_count(), 1);

    // O(1) lookup by hash, id, and path
    let hash = blake3_hash(shared_src.as_bytes());
    assert!(cache.get_by_hash(&hash).is_some());
    assert!(cache.get_by_id(b1.id()).is_some());
    assert!(cache.get_by_path("components/Button.cordis").is_some());

    // 2. Build dependency graph: HomePage -> Card -> Button; Sibling Footer & AboutPage unrelated
    let button_id = b1.id();
    let card_id = cache
        .compile_and_insert("components/Card.cordis", "<div><Button /></div>")
        .unwrap()
        .id();
    let home_id = cache
        .compile_and_insert("pages/Home.cordis", "<main><Card /></main>")
        .unwrap()
        .id();
    let footer_id = cache
        .compile_and_insert("components/Footer.cordis", "<footer>Footer</footer>")
        .unwrap()
        .id();
    let about_id = cache
        .compile_and_insert("pages/About.cordis", "<main><Footer /></main>")
        .unwrap()
        .id();

    cache.add_dependency(card_id, button_id);
    cache.add_dependency(home_id, card_id);
    cache.add_dependency(about_id, footer_id);

    // 3. Saving Button with unchanged content skips recompilation and invalidation
    let compiles_before = cache.compile_count();
    let (unchanged_outcome, invalidated) = cache
        .reload_source("components/Button.cordis", shared_src)
        .expect("reload unchanged");
    assert!(matches!(
        unchanged_outcome,
        CacheUpdateOutcome::Unchanged { .. }
    ));
    assert!(invalidated.is_empty());
    assert_eq!(cache.compile_count(), compiles_before);
    assert_eq!(cache.skip_count(), 1);

    // 4. Modifying leaf Button invalidates Button, Card, and HomePage, keeping Footer & AboutPage warm
    let (_, evicted) = cache
        .reload_source(
            "components/Button.cordis",
            "<button class=\"btn-v2\"><slot /></button>",
        )
        .expect("reload modified Button");
    assert!(evicted.contains(&button_id));
    assert!(evicted.contains(&card_id));
    assert!(evicted.contains(&home_id));
    assert!(!evicted.contains(&footer_id));
    assert!(!evicted.contains(&about_id));

    // Button is re-warmed after reload; Card & Home are evicted; Footer & About remain warm
    assert!(cache.get_by_id(button_id).is_some());
    assert!(cache.get_by_id(card_id).is_none());
    assert!(cache.get_by_id(home_id).is_none());
    assert!(cache.get_by_id(footer_id).is_some());
    assert!(cache.get_by_id(about_id).is_some());

    // 5. Cyclic dependencies (A -> B -> A) terminate cleanly without infinite loop
    let a_id = cache
        .compile_and_insert("cycle/A.cordis", "<p>A</p>")
        .unwrap()
        .id();
    let b_id = cache
        .compile_and_insert("cycle/B.cordis", "<p>B</p>")
        .unwrap()
        .id();
    cache.add_dependency(a_id, b_id);
    cache.add_dependency(b_id, a_id);
    let cycle_evicted = cache.invalidate(a_id);
    assert_eq!(cycle_evicted.len(), 2);
    assert!(cycle_evicted.contains(&a_id));
    assert!(cycle_evicted.contains(&b_id));

    // 6. IntegrityLedger hash chain verifies unbroken from genesis to head
    assert!(!cache.ledger().is_empty());
    cache.verify_ledger().expect("ledger chain must verify");
}

#[test]
fn ml_dsa_65_signed_postcard_bundle_verification_and_tamper_rejection() {
    let keypair = MlDsa65Keypair::from_seed(&[42u8; 32]);
    let other_keypair = MlDsa65Keypair::from_seed(&[99u8; 32]);

    let compiler = TemplateCompiler::new();
    let compiled: CompiledTemplate = compiler
        .compile("---\nconst env = \"prod\";\n---\n<div>{env}</div>")
        .expect("compile");

    let bundle =
        SignedTemplateBundle::sign("pages/prod.cordis", &compiled, &keypair).expect("sign bundle");

    // Round-trip signed bundle via binary postcard
    let bundle_bytes = bundle.to_postcard().expect("encode bundle");
    let decoded = SignedTemplateBundle::from_postcard(&bundle_bytes).expect("decode bundle");
    assert_eq!(decoded, bundle);

    // 1. Reject when production cache has no public key configured
    let mut unconfigured_cache = TemplateCache::new();
    assert!(matches!(
        unconfigured_cache.load_signed_bundle(&decoded),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 2. Accept valid signed bundle with matching ML-DSA-65 public key
    let mut cache = TemplateCache::new().with_public_key(keypair.public_key().clone());
    let (id, loaded) = cache
        .load_signed_bundle(&decoded)
        .expect("valid signed bundle accepted");
    assert_eq!(loaded.hash, compiled.hash);
    assert!(cache.get_by_id(id).is_some());
    assert!(cache.get_by_path(Path::new("pages/prod.cordis")).is_some());
    cache
        .verify_ledger()
        .expect("ledger verifies after bundle load");

    // 3. Reject tampered payload (BLAKE3 digest mismatch)
    let mut tampered_payload = decoded.clone();
    tampered_payload.payload[0] ^= 0xFF;
    assert!(matches!(
        cache.load_signed_bundle(&tampered_payload),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 4. Reject tampered payload with recomputed digest (ML-DSA-65 signature invalid)
    let mut forged_digest = tampered_payload;
    forged_digest.digest =
        SignedTemplateBundle::compute_digest(&forged_digest.path, &forged_digest.payload);
    assert!(matches!(
        cache.load_signed_bundle(&forged_digest),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 5. Reject path-substitution attack: mutating `bundle.path` alone triggers DigestMismatch
    let mut substituted_path = decoded.clone();
    substituted_path.path = "pages/admin.cordis".to_owned();
    assert!(matches!(
        cache.load_signed_bundle(&substituted_path),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 6. Reject path-substitution with recomputed digest: triggers VerificationFailed
    let mut substituted_forged = substituted_path;
    substituted_forged.digest =
        SignedTemplateBundle::compute_digest(&substituted_forged.path, &substituted_forged.payload);
    assert!(matches!(
        cache.load_signed_bundle(&substituted_forged),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 7. Existing cached target path remains intact after rejected path-substitution on both
    // TemplateCache and TemplateService
    let admin_compiled = compiler
        .compile("<main>ADMIN-ONLY</main>")
        .expect("compile admin");
    let admin_bundle = SignedTemplateBundle::sign("pages/admin.cordis", &admin_compiled, &keypair)
        .expect("sign admin");
    cache
        .load_signed_bundle(&admin_bundle)
        .expect("load valid admin bundle");
    let before_hash = cache
        .get_by_path(Path::new("pages/admin.cordis"))
        .expect("admin cached")
        .hash;
    assert!(cache.load_signed_bundle(&substituted_forged).is_err());
    assert_eq!(
        cache
            .get_by_path(Path::new("pages/admin.cordis"))
            .expect("admin still cached")
            .hash,
        before_hash
    );

    let service = TemplateService::with_config(TemplateConfig {
        public_key: Some(keypair.public_key().clone()),
        ..TemplateConfig::default()
    });
    service
        .load_signed_bundle(&admin_bundle)
        .expect("service loads admin bundle");
    assert!(matches!(
        service.load_signed_bundle(&substituted_forged),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
    let admin_html = service
        .render(Path::new("pages/admin.cordis"), &HashMap::new())
        .expect("render intact admin");
    assert_eq!(admin_html.html, "<main>ADMIN-ONLY</main>");

    // 8. Reject bundle signed by wrong keypair
    let wrong_sig_bundle =
        SignedTemplateBundle::sign("pages/prod.cordis", &compiled, &other_keypair)
            .expect("sign with other key");
    assert!(matches!(
        cache.load_signed_bundle(&wrong_sig_bundle),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn native_cordis_fs_watcher_triggers_targeted_invalidation() {
    use std::sync::{Mutex, RwLock};

    use cordis_fs::{Fs, MemoryFs, WatchEvent, WatchEventKind, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    let (leaf_id, parent_id, unrelated_id) = {
        let mut c = cache.write().unwrap();
        let leaf = c
            .compile_and_insert("/templates/Button.cordis", "<button>v1</button>")
            .unwrap()
            .id();
        let parent = c
            .compile_and_insert("/templates/Page.cordis", "<main><Button /></main>")
            .unwrap()
            .id();
        let unrelated = c
            .compile_and_insert("/templates/Other.cordis", "<p>Other</p>")
            .unwrap()
            .id();
        c.add_dependency(parent, leaf);
        (leaf, parent, unrelated)
    };

    // Verify Fs::watch integration via a real MemoryFs-backed Watcher
    let fs = Fs::new();
    let _mount = fs
        .mount("mem:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    let watcher: Arc<Watcher> = fs
        .watch(
            "mem:///templates",
            WatchOptions {
                filter: None,
                debounce_ms: Some(25),
            },
        )
        .expect("fs watch");

    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);
    let _tw = TemplateWatcher::attach(
        Arc::clone(&watcher),
        Arc::clone(&cache),
        Some(Arc::new(move |ev| {
            observed_clone.lock().unwrap().push(ev);
        })),
    );

    // Emit Modify event for Button.cordis
    let btn_url = watcher.url().join("/templates/Button.cordis").unwrap();
    watcher.emit_event(WatchEvent {
        url: btn_url,
        kind: WatchEventKind::Modify,
    });

    {
        let c = cache.read().unwrap();
        assert!(c.get_by_id(leaf_id).is_none());
        assert!(c.get_by_id(parent_id).is_none());
        assert!(c.get_by_id(unrelated_id).is_some());
        c.verify_ledger().expect("ledger valid after watch event");
    }

    let events = observed.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, WatchEventKind::Modify);
    assert!(events[0].invalidated.contains(&leaf_id));
    assert!(events[0].invalidated.contains(&parent_id));
    assert!(!events[0].invalidated.contains(&unrelated_id));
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
// Security, Performance, Streaming SSR & Partial Hydration Islands Tests
// ===========================================================================

#[test]
fn html_nesting_depth_limit_prevents_stack_overflow_and_respects_custom_limit() {
    // 1. 2048 nested <div> elements on a constrained stack thread must return Err(Parse)
    //    without overflowing the stack (256 KiB in release; 1 MiB in unoptimized debug builds
    //    where each of the 64 allowed frames is ~9 KiB while 2048 unguarded frames need ~18 MiB).
    let stack_size = if cfg!(debug_assertions) {
        1024 * 1024
    } else {
        256 * 1024
    };
    let handle = std::thread::Builder::new()
        .stack_size(stack_size)
        .spawn(|| {
            let depth = 2048;
            let deep = format!("{}{}", "<div>".repeat(depth), "</div>".repeat(depth));
            let err = TemplateCompiler::new().compile(&deep).unwrap_err();
            assert!(
                matches!(err, TemplateError::Parse { .. }),
                "expected Parse error, got {err:?}"
            );
            let parse_err = parse_template_body(&deep, 0).unwrap_err();
            assert!(matches!(parse_err, TemplateError::Parse { .. }));
        })
        .expect("spawn thread");
    handle.join().expect("thread must not overflow stack");

    // 2. Custom VmLimits::max_depth is enforced during compilation and parsing
    let shallow_limits = VmLimits {
        max_depth: 4,
        ..VmLimits::default()
    };
    let compiler = TemplateCompiler::new().with_limits(shallow_limits);
    let ok_src = "<div><div><div><div>ok</div></div></div></div>";
    let compiled = compiler.compile(ok_src).expect("depth 4 succeeds");
    assert_eq!(
        render_to_string(&compiled, &HashMap::new(), &RenderContext::new()).unwrap(),
        ok_src
    );
    let too_deep = "<div><div><div><div><div>nope</div></div></div></div></div>";
    let err = compiler.compile(too_deep).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }));

    // 3. Direct parse_template_body_with_limit respects explicit limit and default constant
    assert_eq!(DEFAULT_MAX_HTML_DEPTH, 64);
    assert!(parse_template_body_with_limit(ok_src, 0, 4).is_ok());
    assert!(parse_template_body_with_limit(too_deep, 0, 4).is_err());

    // 4. Void tags, self-closing tags, and raw-text <script>/<style> do not leak depth
    let wide_siblings = format!(
        "<div>{}{}<script>const a = '<div><div>';</script><style>.x {{ color: red; }}</style></div>",
        "<br><input type=\"text\">".repeat(100),
        "<span />".repeat(100),
    );
    let compiled_wide = TemplateCompiler::new()
        .with_limits(VmLimits {
            max_depth: 4,
            ..VmLimits::default()
        })
        .compile(&wide_siblings)
        .expect("siblings/void/self-closing/raw-text do not accumulate depth");
    assert!(
        render_to_string(&compiled_wide, &HashMap::new(), &RenderContext::new())
            .unwrap()
            .contains("<script>const a = '<div><div>';</script>")
    );
}

#[test]
fn vm_deep_allocation_accounting_blocks_exponential_list_map_and_host_amplification() {
    let limits = VmLimits {
        max_allocations: 512,
        ..VmLimits::default()
    };
    let compiler = TemplateCompiler::new().with_limits(limits);

    // 1. Nested list doubling (`a = [a, a]`) must trip AllocationLimitExceeded quickly
    let list_bomb = r#"---
let a = [1, 2, 3, 4];
for i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
    a = [a, a];
}
---
<p>{a.length}</p>"#;
    let compiled = compiler.compile(list_bomb).expect("compile list bomb");
    let ctx = RenderContext::new().with_limits(limits);
    let err = render_to_string(&compiled, &HashMap::new(), &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::AllocationLimitExceeded { limit: 512 },
                ..
            }
        ),
        "expected AllocationLimitExceeded for list doubling, got {err:?}"
    );

    // 2. Nested map doubling (`m = { a: m, b: m }`) must trip AllocationLimitExceeded
    let map_bomb = r#"---
let m = { k: "seed" };
for i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] {
    m = { a: m, b: m };
}
---
<p>{m.k}</p>"#;
    let compiled_map = compiler.compile(map_bomb).expect("compile map bomb");
    let err = render_to_string(&compiled_map, &HashMap::new(), &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::AllocationLimitExceeded { limit: 512 },
                ..
            }
        ),
        "expected AllocationLimitExceeded for map doubling, got {err:?}"
    );

    // 3. Host function returning a large nested structure must trip AllocationLimitExceeded
    let mut hosts = HostRegistry::new();
    hosts.register("big_payload", |_args| {
        let mut outer = Vec::with_capacity(64);
        for _ in 0..64 {
            outer.push(TemplateValue::List(vec![TemplateValue::Int(1); 16]));
        }
        Ok(TemplateValue::List(outer))
    });
    let host_tpl = r#"---
const x = big_payload();
---
<p>{x.length}</p>"#;
    let compiled_host = compiler.compile(host_tpl).expect("compile host tpl");
    let host_ctx = RenderContext::new()
        .with_hosts(Arc::new(hosts))
        .with_limits(limits);
    let err = render_to_string(&compiled_host, &HashMap::new(), &host_ctx).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::AllocationLimitExceeded { limit: 512 },
                ..
            }
        ),
        "expected AllocationLimitExceeded for host nested return, got {err:?}"
    );
}

#[test]
fn line_index_preserves_exact_spans_on_large_template_with_frontmatter() {
    let mut src = String::from("---\nconst title = props.title;\n---\n<main>\n");
    for i in 0..250 {
        src.push_str(&format!(
            "  <section data-idx=\"{i}\"><p>{{title}}</p></section>\n"
        ));
    }
    // Line 1: ---
    // Line 2: const title = props.title;
    // Line 3: ---
    // Line 4: <main>
    // Lines 5..=254: 250 sections
    // Line 255: broken unclosed tag inside {#if}
    src.push_str("  {#if title}<span>oops{/if}\n</main>");

    let err = TemplateCompiler::new().compile(&src).unwrap_err();
    let span = err.span().expect("parse error has span");
    assert_eq!(span.line, 255);
}

#[test]
fn service_cow_registries_share_arc_and_isolate_snapshots_across_mutations() {
    let service = TemplateService::new();
    let ctx1 = service.render_context();
    let ctx2 = service.render_context();

    // Concurrent reads share the exact same Arc without cloning the underlying tables
    assert!(Arc::ptr_eq(&ctx1.components, &ctx2.components));
    assert!(Arc::ptr_eq(&ctx1.hosts, &ctx2.hosts));

    // Mutating via register_component triggers copy-on-write, leaving earlier snapshots isolated
    service
        .register_component(
            "Badge",
            "components/Badge.cordis",
            "<b>{props.label}</b>",
            PropSchema::new(),
        )
        .expect("register badge");

    let ctx3 = service.render_context();
    assert!(!Arc::ptr_eq(&ctx1.components, &ctx3.components));
    assert!(ctx1.components.get("Badge").is_none());
    assert!(ctx3.components.get("Badge").is_some());
    // Unmodified host registry is still shared
    assert!(Arc::ptr_eq(&ctx1.hosts, &ctx3.hosts));

    // Mutating via register_host_fn triggers copy-on-write on hosts only
    service.register_host_fn("ping", |_| Ok(TemplateValue::from("pong")));
    let ctx4 = service.render_context();
    assert!(!Arc::ptr_eq(&ctx3.hosts, &ctx4.hosts));
    assert!(Arc::ptr_eq(&ctx3.components, &ctx4.components));
    assert!(ctx3.hosts.get("ping").is_none());
    assert!(ctx4.hosts.get("ping").is_some());
}

#[tokio::test]
async fn streaming_ssr_flushes_ready_html_before_pending_slots_and_honors_options() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("<main><header>Ready</header><slot name=\"feed\" /><footer>Tail</footer></main>")
        .expect("compile streaming tpl");

    // 1. Ready HTML flushes BEFORE the pending async slot resolves
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let rx = Arc::new(tokio::sync::Mutex::new(Some(rx)));
    let rx_clone = Arc::clone(&rx);
    let ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_nonce("csp-nonce-123"))
        .with_async_slot("feed", move || {
            let rx_inner = Arc::clone(&rx_clone);
            async move {
                let receiver = rx_inner.lock().await.take().expect("oneshot receiver");
                let html = receiver.await.expect("sender sends");
                Ok(html)
            }
        });

    let mut stream = render_via_ssr_stream(&tpl, &HashMap::new(), &ctx).expect("ssr stream");
    let first_chunk = stream
        .next()
        .await
        .expect("initial shell chunk")
        .expect("shell ok");
    assert!(first_chunk.contains("<header>Ready</header>"));
    assert!(first_chunk.contains("<footer>Tail</footer>"));
    assert!(!first_chunk.contains("ASYNC-FEED-READY"));

    // Resolve the deferred slot AFTER verifying the first chunk already flushed
    tx.send("<article>ASYNC-FEED-READY</article>".to_owned())
        .expect("send deferred html");

    let mut rest = String::new();
    while let Some(chunk) = stream.next().await {
        rest.push_str(&chunk.expect("deferred chunk ok"));
    }
    assert!(rest.contains("<article>ASYNC-FEED-READY</article>"));
    assert!(rest.contains("nonce=\"csp-nonce-123\""));

    // 2. ErrorMode::Fallback renders FALLBACK in both stream and string modes
    let fallback_ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("boom".to_owned()))
        });
    let mut fb_stream =
        render_via_ssr_stream(&tpl, &HashMap::new(), &fallback_ctx).expect("fallback stream");
    let mut fb_stream_out = String::new();
    while let Some(chunk) = fb_stream.next().await {
        fb_stream_out.push_str(&chunk.expect("fallback chunk ok"));
    }
    assert!(fb_stream_out.contains(FALLBACK));

    let fb_str = render_via_ssr_string(&tpl, &HashMap::new(), &fallback_ctx)
        .await
        .expect("fallback string ok");
    assert!(fb_str.contains(FALLBACK));

    // 3. ErrorMode::Strict propagates error in both stream and string modes
    let strict_ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Strict))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("strict-boom".to_owned()))
        });
    let mut strict_stream =
        render_via_ssr_stream(&tpl, &HashMap::new(), &strict_ctx).expect("strict stream");
    let mut saw_err = false;
    while let Some(chunk) = strict_stream.next().await {
        if chunk.is_err() {
            saw_err = true;
            break;
        }
    }
    assert!(saw_err, "strict stream must yield an error");

    let strict_err = render_via_ssr_string(&tpl, &HashMap::new(), &strict_ctx)
        .await
        .unwrap_err();
    assert!(matches!(strict_err, TemplateError::Render(_)));
}

#[test]
fn client_directives_emit_shared_cordis_island_with_binary_postcard_props_and_diagnostics() {
    let compiler = TemplateCompiler::new();
    let counter = compiler
        .compile("---\nconst initial = props.initial;\nconst hasClient = props[\"client:load\"];\n---\n<button data-has-client={hasClient}>Count: {initial}</button>")
        .expect("compile Counter");

    let mut lib = ComponentLibrary::new();
    lib.register("Counter", Arc::new(counter));
    let ctx = RenderContext::new().with_components(Arc::new(lib));

    let extract_props = |html: &str| -> HashMap<String, TemplateValue> {
        let marker = "data-cordis-props=\"";
        let start = html.find(marker).expect("data-cordis-props present") + marker.len();
        let end = html[start..].find('"').expect("closing quote") + start;
        decode_island_props::<HashMap<String, TemplateValue>>(&html[start..end])
            .expect("decode postcard island props")
    };

    // 1. client:load
    let load_tpl = compiler
        .compile("<Counter initial={42} label=\"Clicks\" client:load />")
        .expect("compile client:load");
    let load_html = render_to_string(&load_tpl, &HashMap::new(), &ctx).expect("render client:load");
    assert!(load_html.starts_with(
        "<cordis-island data-cordis-island=\"Counter\" data-cordis-client=\"load\" data-cordis-props=\""
    ));
    assert!(load_html.contains("<button>Count: 42</button></cordis-island>"));
    let decoded_props = extract_props(&load_html);
    assert_eq!(decoded_props.get("initial"), Some(&TemplateValue::Int(42)));
    assert_eq!(
        decoded_props.get("label"),
        Some(&TemplateValue::from("Clicks"))
    );
    assert!(!decoded_props.contains_key("client:load"));

    // 2. client:idle
    let idle_tpl = compiler
        .compile("<Counter initial={1} client:idle />")
        .expect("compile client:idle");
    let idle_html = render_to_string(&idle_tpl, &HashMap::new(), &ctx).expect("render client:idle");
    assert!(idle_html.contains("data-cordis-client=\"idle\""));
    assert!(idle_html.contains("<button>Count: 1</button></cordis-island>"));

    // 3. client:visible
    let vis_tpl = compiler
        .compile("<Counter initial={2} client:visible />")
        .expect("compile client:visible");
    let vis_html =
        render_to_string(&vis_tpl, &HashMap::new(), &ctx).expect("render client:visible");
    assert!(vis_html.contains("data-cordis-client=\"visible\""));
    assert!(vis_html.contains("<button>Count: 2</button></cordis-island>"));

    // 4. client:media
    let media_tpl = compiler
        .compile("<Counter initial={3} client:media=\"(max-width: 768px)\" />")
        .expect("compile client:media");
    let media_html =
        render_to_string(&media_tpl, &HashMap::new(), &ctx).expect("render client:media");
    assert!(media_html.contains("data-cordis-client=\"media\""));
    assert!(media_html.contains("data-cordis-media=\"(max-width: 768px)\""));
    assert!(media_html.contains("<button>Count: 3</button></cordis-island>"));

    // 5. client:only (bare and framework-hinted) skips SSR lookup/body even when unregistered
    let only_bare = compiler
        .compile("<UnregisteredChart series={props.series} client:only />")
        .expect("compile client:only bare");
    let mut props = HashMap::new();
    props.insert(
        "series".to_owned(),
        TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)]),
    );
    let only_bare_html =
        render_to_string(&only_bare, &props, &ctx).expect("render client:only bare");
    assert!(only_bare_html.contains("data-cordis-island=\"UnregisteredChart\""));
    assert!(only_bare_html.contains("data-cordis-client=\"only\""));
    assert!(!only_bare_html.contains("data-cordis-only="));
    assert!(only_bare_html.ends_with("\"></cordis-island>"));
    assert_eq!(
        extract_props(&only_bare_html).get("series"),
        Some(&TemplateValue::List(vec![
            TemplateValue::Int(10),
            TemplateValue::Int(20)
        ]))
    );

    let only_hinted = compiler
        .compile("<UnregisteredChart client:only=\"react\" />")
        .expect("compile client:only hinted");
    let only_hinted_html =
        render_to_string(&only_hinted, &HashMap::new(), &ctx).expect("render client:only hinted");
    assert!(only_hinted_html.contains("data-cordis-client=\"only\""));
    assert!(only_hinted_html.contains("data-cordis-only=\"react\""));
    assert!(only_hinted_html.ends_with("\"></cordis-island>"));

    // 6. Static component without client:* renders unchanged (no <cordis-island>)
    let static_tpl = compiler
        .compile("<Counter initial={9} />")
        .expect("compile static Counter");
    let static_html =
        render_to_string(&static_tpl, &HashMap::new(), &ctx).expect("render static Counter");
    assert_eq!(static_html, "<button>Count: 9</button>");
    assert!(!static_html.contains("cordis-island"));

    // 7. Compile-time diagnostics with SourceSpan for invalid, duplicate, and bare media directives
    let unknown_err = compiler.compile("<Counter client:bogus />").unwrap_err();
    assert!(matches!(unknown_err, TemplateError::Compile { .. }));
    assert_eq!(unknown_err.span().unwrap().line, 1);

    let dup_err = compiler
        .compile("\n<Counter client:load client:idle />")
        .unwrap_err();
    assert!(matches!(dup_err, TemplateError::Compile { .. }));
    assert_eq!(dup_err.span().unwrap().line, 2);

    let bare_media_err = compiler.compile("<Counter client:media />").unwrap_err();
    assert!(matches!(bare_media_err, TemplateError::Compile { .. }));
    assert_eq!(bare_media_err.span().unwrap().line, 1);

    let empty_media_err = compiler
        .compile("<Counter client:media=\"   \" />")
        .unwrap_err();
    assert!(matches!(empty_media_err, TemplateError::Compile { .. }));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn render_to_ssr_document_invokes_render_head_and_streams_out_of_order_suspense() {
    use std::time::Duration;

    use cordis_ssr::{PageInfo, RenderHead, h, style};
    use cordis_template::{render_to_ssr_html_with_head, render_via_ssr_document_stream};

    let compiler = TemplateCompiler::new();
    let page_tpl = compiler
        .compile(
            r#"<main><slot name="slow"><span>Loading slow...</span></slot><slot name="fast"><span>Loading fast...</span></slot></main>"#,
        )
        .expect("compile suspense page");

    let mut head = RenderHead::new();
    head.register_fn(|info| {
        vec![
            h("meta")
                .attr("name", "description")
                .attr("content", format!("Page at {}", info.path)),
        ]
    })
    .register_fn(|_| vec![style("main{display:block}")]);

    let page_info = PageInfo::new("/dashboard", "Cordis <Dashboard>");
    let render_ctx = RenderContext::new()
        .with_async_slot("slow", || async {
            tokio::time::sleep(Duration::from_millis(45)).await;
            Ok("<section>SLOW_DATA</section>".to_owned())
        })
        .with_async_slot("fast", || async {
            Ok("<section>FAST_DATA</section>".to_owned())
        });

    let mut stream = render_via_ssr_document_stream(
        &page_tpl,
        &HashMap::new(),
        &render_ctx,
        "en",
        &page_info,
        &head,
    )
    .expect("document stream");

    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("ssr chunk"));
    }

    // Shell + swap runtime + fast boundary + slow boundary = 4 chunks.
    assert_eq!(chunks.len(), 4, "chunks: {chunks:?}");
    assert!(chunks[0].starts_with("<!doctype html><html lang=\"en\"><head>"));
    assert!(chunks[0].contains("<title>Cordis &lt;Dashboard&gt;</title>"));
    assert!(chunks[0].contains("<meta name=\"description\" content=\"Page at /dashboard\">"));
    assert!(chunks[0].contains("<style>main{display:block}</style>"));
    // Template <slot> fallbacks appear immediately in the initial shell chunk.
    assert!(chunks[0].contains("<span>Loading slow...</span>"));
    assert!(chunks[0].contains("<span>Loading fast...</span>"));
    // Fast async slot swaps BEFORE slow async slot (out-of-order Suspense).
    assert!(chunks[2].contains("<section>FAST_DATA</section>"));
    assert!(chunks[3].contains("<section>SLOW_DATA</section>"));
    assert!(chunks[3].ends_with("</body></html>"));

    // Fragment-level RenderHead helper hoists head nodes into an enclosing document.
    let frag = render_to_ssr_html_with_head(
        &compiler.compile("<p>Inner</p>").unwrap(),
        &HashMap::new(),
        &RenderContext::new(),
        &page_info,
        &head,
    )
    .expect("fragment with head");
    let composed = cordis_ssr::document(
        "en",
        h("head").child(h("title").text("Shell")),
        h("body").child(frag),
    );
    let rendered = cordis_ssr::render_to_string(composed).await;
    let meta_pos = rendered
        .find("<meta name=\"description\" content=\"Page at /dashboard\">")
        .expect("hoisted meta");
    let head_close = rendered.find("</head>").expect("</head>");
    let body_pos = rendered.find("<p>Inner</p>").expect("inner body");
    assert!(meta_pos < head_close && head_close < body_pos);
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn mount_template_route_serves_html_streams_head_and_unmounts_on_dispose() {
    use cordis_core::{Component, Context, CoreError, EffectOutput};
    use cordis_server::{InjectRequest, Server, ServerConfig};
    use cordis_ssr::{PageInfo, RenderHead, h};
    use cordis_template::{
        mount_template_route, mount_template_stream_route, mount_template_stream_route_with_head,
    };

    let root = Context::new();
    let server = Server::new_in_memory(&root, ServerConfig::default()).expect("server");

    let templates = Arc::new(TemplateService::new());
    templates
        .register_template("pages/hello.astro", "<h1>Hello {props.name}!</h1>")
        .expect("register hello template");
    templates
        .register_template("pages/stream.astro", "<article>Stream {props.id}</article>")
        .expect("register stream template");
    let _tpl_disp = root
        .provide(Arc::clone(&templates))
        .expect("provide template service");

    let mut head = RenderHead::new();
    head.register_fn(|info| {
        vec![
            h("meta")
                .attr("name", "x-route")
                .attr("content", info.path.clone()),
        ]
    });
    let head = Arc::new(head);

    let head_for_plugin = Arc::clone(&head);
    let route_plugin = Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> {
        mount_template_route(&ctx, "/hello/:name", "pages/hello.astro", |req| {
            let mut props = HashMap::new();
            let name = req.params().get("name").unwrap_or("world").to_owned();
            props.insert("name".to_owned(), TemplateValue::String(name));
            props
        })
        .map_err(|e| CoreError::custom(e.to_string()))?;

        mount_template_stream_route(&ctx, "/stream/:id", "pages/stream.astro", |req| {
            let mut props = HashMap::new();
            let id = req.params().get("id").unwrap_or("0").to_owned();
            props.insert("id".to_owned(), TemplateValue::String(id));
            props
        })
        .map_err(|e| CoreError::custom(e.to_string()))?;

        mount_template_stream_route_with_head(
            &ctx,
            "/doc/:id",
            "pages/stream.astro",
            "en",
            Arc::clone(&head_for_plugin),
            |req| {
                let id = req.params().get("id").unwrap_or("0").to_owned();
                let mut props = HashMap::new();
                props.insert("id".to_owned(), TemplateValue::String(id.clone()));
                (
                    PageInfo::new(req.path().to_owned(), format!("Doc {id}")),
                    props,
                )
            },
        )
        .map_err(|e| CoreError::custom(e.to_string()))?;

        Ok(EffectOutput::None)
    })
    .with_name("template-routes-test")
    .with_inject(["std:server", TEMPLATE_SERVICE_NAME]);

    let fiber = root
        .use_component(route_plugin)
        .expect("mount route plugin");
    fiber.await_active().await.expect("route plugin active");

    // 1. Buffered mount_template_route serves escaped HTML with text/html; charset=utf-8
    let res = server
        .inject(InjectRequest::get("/hello/Cordis%3C1%3E"))
        .await;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(res.text(), "<h1>Hello Cordis&lt;1&gt;!</h1>");

    // 2. Streaming mount_template_stream_route streams compiled template HTML
    let stream_res = server.inject(InjectRequest::get("/stream/42")).await;
    assert_eq!(stream_res.status(), 200);
    assert_eq!(
        stream_res.headers().get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(stream_res.text(), "<article>Stream 42</article>");

    // 3. Document streaming route invokes RenderHead hooks
    let doc_res = server.inject(InjectRequest::get("/doc/99")).await;
    assert_eq!(doc_res.status(), 200);
    let doc_html = doc_res.text();
    assert!(doc_html.starts_with("<!doctype html><html lang=\"en\"><head>"));
    assert!(doc_html.contains("<title>Doc 99</title>"));
    assert!(doc_html.contains("<meta name=\"x-route\" content=\"/doc/99\">"));
    assert!(doc_html.contains("<article>Stream 99</article>"));

    // 4. Disposing the owning plugin fiber unmounts all template routes automatically
    fiber.dispose().await.expect("dispose route plugin");
    let after_dispose = server.inject(InjectRequest::get("/hello/Cordis")).await;
    assert_eq!(after_dispose.status(), 404);
    let after_dispose_stream = server.inject(InjectRequest::get("/stream/42")).await;
    assert_eq!(after_dispose_stream.status(), 404);
    let after_dispose_doc = server.inject(InjectRequest::get("/doc/99")).await;
    assert_eq!(after_dispose_doc.status(), 404);
}

// ===========================================================================
// Part 1 Hardening Tests: Recursive Budgets, Loop Slot Bounds & Shared Budget
// ===========================================================================

#[test]
fn vm_postcard_malformed_iter_slots_rejected_without_panic_or_mutation() {
    use cordis_template::{
        BytecodeChunk, Op, SourceSpan, VmBudget, eval_expression, eval_expression_with_budget,
    };

    let hosts = HostRegistry::new();
    let limits = VmLimits::default();

    // 1. Out-of-bounds IterInit iter_slot=99 round-tripped through postcard
    let malformed_iter_init = BytecodeChunk {
        hash: blake3_hash(b"bad-iter-init"),
        ops: vec![
            Op::LoadConst(0),
            Op::IterInit {
                iter_slot: 99,
                idx_slot: 0,
            },
        ],
        spans: vec![SourceSpan::new(1, 1, 0), SourceSpan::new(1, 5, 4)],
        constants: vec![TemplateValue::List(vec![TemplateValue::Int(1)])],
        local_count: 1,
        slot_map: HashMap::new(),
        imports: Vec::new(),
    };
    let bytes = malformed_iter_init.to_postcard().expect("encode chunk");
    let decoded = BytecodeChunk::from_postcard(&bytes).expect("decode chunk");
    let err = execute_chunk(&decoded, vec![TemplateValue::Int(7)], &hosts, &limits).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::InvalidBytecode(_),
                ..
            }
        ),
        "expected InvalidBytecode for out-of-bounds IterInit iter_slot, got {err:?}"
    );

    // 2. Out-of-bounds IterInit idx_slot=99 (while iter_slot=0 is in bounds)
    let malformed_idx_init = BytecodeChunk {
        hash: blake3_hash(b"bad-iter-idx-init"),
        ops: vec![
            Op::LoadConst(0),
            Op::IterInit {
                iter_slot: 0,
                idx_slot: 99,
            },
        ],
        spans: vec![SourceSpan::new(1, 1, 0), SourceSpan::new(1, 5, 4)],
        constants: vec![TemplateValue::List(vec![TemplateValue::Int(1)])],
        local_count: 1,
        slot_map: HashMap::new(),
        imports: Vec::new(),
    };
    let bytes = malformed_idx_init.to_postcard().expect("encode");
    let decoded = BytecodeChunk::from_postcard(&bytes).expect("decode");
    let err = execute_chunk(&decoded, vec![TemplateValue::Int(7)], &hosts, &limits).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::InvalidBytecode(_),
            ..
        }
    ));

    // 3. Out-of-bounds IterNext (iter_slot, idx_slot, and item_slot)
    for (iter_slot, idx_slot, item_slot) in [(99, 0, 0), (0, 99, 0), (0, 1, 99)] {
        let bad_next = BytecodeChunk {
            hash: blake3_hash(b"bad-iter-next"),
            ops: vec![Op::IterNext {
                iter_slot,
                idx_slot,
                item_slot,
                jump_end: 1,
            }],
            spans: vec![SourceSpan::new(2, 1, 10)],
            constants: Vec::new(),
            local_count: 2,
            slot_map: HashMap::new(),
            imports: Vec::new(),
        };
        let bytes = bad_next.to_postcard().expect("encode");
        let decoded = BytecodeChunk::from_postcard(&bytes).expect("decode");
        let err = execute_chunk(
            &decoded,
            vec![
                TemplateValue::List(vec![TemplateValue::Int(1)]),
                TemplateValue::Int(0),
            ],
            &hosts,
            &limits,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                TemplateError::Vm {
                    kind: VmErrorKind::InvalidBytecode(_),
                    ..
                }
            ),
            "expected InvalidBytecode for IterNext ({iter_slot}, {idx_slot}, {item_slot}), got {err:?}"
        );
    }

    // 4. Borrowed-mode mutation rejection via eval_expression & eval_expression_with_budget
    let locals = vec![
        TemplateValue::List(vec![TemplateValue::Int(1)]),
        TemplateValue::Int(0),
    ];
    let store_chunk = BytecodeChunk {
        hash: blake3_hash(b"borrowed-store"),
        ops: vec![Op::LoadConst(0), Op::StoreLocal(0)],
        spans: vec![SourceSpan::default(), SourceSpan::default()],
        constants: vec![TemplateValue::Int(42)],
        local_count: 1,
        slot_map: HashMap::new(),
        imports: Vec::new(),
    };
    assert!(matches!(
        eval_expression(&store_chunk, &locals, &hosts, &limits),
        Err(TemplateError::Vm {
            kind: VmErrorKind::InvalidBytecode(_),
            ..
        })
    ));
    let mut budget = VmBudget::new(limits);
    assert!(matches!(
        eval_expression_with_budget(&store_chunk, &locals, &hosts, &mut budget),
        Err(TemplateError::Vm {
            kind: VmErrorKind::InvalidBytecode(_),
            ..
        })
    ));
}

#[test]
fn render_enforces_shared_cumulative_vm_budget_across_expressions_and_components() {
    use cordis_template::{
        VmBudget, compile_expression, eval_expression_with_budget, execute_chunk_with_budget,
    };

    // 1. Multi-expression template exhausts shared fuel cumulatively even though each expression is tiny
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("---\nconst a = 1;\n---\n<p>{a + 1}{a + 2}{a + 3}{a + 4}{a + 5}{a + 6}</p>")
        .expect("compile multi-expr");

    let tight_fuel = RenderContext::new().with_limits(VmLimits {
        max_fuel: 10,
        ..VmLimits::default()
    });
    let err = render_to_string(&tpl, &HashMap::new(), &tight_fuel).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::FuelExhausted { limit: 10 },
                ..
            }
        ),
        "expected cumulative FuelExhausted across expressions, got {err:?}"
    );

    // 2. Multi-expression template exhausts shared allocation budget cumulatively
    let alloc_tpl = compiler
        .compile("---\nconst s = \"0123456789\";\n---\n<p>{s}{s}{s}{s}{s}{s}</p>")
        .expect("compile multi-alloc");
    let tight_alloc = RenderContext::new().with_limits(VmLimits {
        max_allocations: 35,
        ..VmLimits::default()
    });
    let err = render_to_string(&alloc_tpl, &HashMap::new(), &tight_alloc).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::AllocationLimitExceeded { limit: 35 },
                ..
            }
        ),
        "expected cumulative AllocationLimitExceeded across expressions, got {err:?}"
    );

    // 3. Nested component renders share the same cumulative VmBudget
    let child = Arc::new(
        compiler
            .compile("---\nconst x = 1 + 2 + 3;\n---\n<span>{x}</span>")
            .expect("compile child"),
    );
    let parent = compiler
        .compile("<div><Item /><Item /><Item /><Item /></div>")
        .expect("compile parent");
    let mut lib = ComponentLibrary::new();
    lib.register("Item", child);
    let comp_ctx = RenderContext::new()
        .with_components(Arc::new(lib))
        .with_limits(VmLimits {
            max_fuel: 15,
            ..VmLimits::default()
        });
    let err = render_to_string(&parent, &HashMap::new(), &comp_ctx).unwrap_err();
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::FuelExhausted { limit: 15 },
                ..
            }
        ),
        "expected cumulative FuelExhausted across nested components, got {err:?}"
    );

    // 4. Direct VmBudget tracking across execute_chunk_with_budget + eval_expression_with_budget
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let mut budget = VmBudget::new(limits);
    let fm = compile_frontmatter("const x = [10, 20, 30];", &limits).expect("compile fm");
    let frame = execute_chunk_with_budget(&fm, Vec::new(), &hosts, &mut budget).expect("exec fm");
    let fuel_after_fm = budget.fuel_used();
    assert!(fuel_after_fm > 0);
    let expr = compile_expression("x[1]", &fm.slot_map, Default::default(), &limits)
        .expect("compile expr");
    let val =
        eval_expression_with_budget(&expr, &frame.locals, &hosts, &mut budget).expect("eval expr");
    assert_eq!(val, TemplateValue::Int(20));
    assert!(budget.fuel_used() > fuel_after_fm);

    // 5. alloc_weight_capped stops early when exceeding cap on deeply nested lists
    let mut deep = TemplateValue::String("payload".to_owned());
    for _ in 0..500 {
        deep = TemplateValue::List(vec![deep]);
    }
    assert!(deep.alloc_weight_capped(64) > 64);
    assert!(deep.alloc_weight() > 500);
}

// ===========================================================================
// Part 2 Hardening Tests: Script Rejection, PropSchema Hashing, Bounded Cache & Live HMR
// ===========================================================================

#[test]
fn non_json_script_expressions_rejected_at_compile_time_while_json_script_escapes_safely() {
    let compiler = TemplateCompiler::new();

    // 1. Plain <script> with dynamic `set:json` or `set:text` fails at compile time with exact SourceSpan
    let unsafe_src = "---\nconst user = props.user;\n---\n<script set:json={user}></script>";
    let err = compiler.compile(unsafe_src).unwrap_err();
    match &err {
        TemplateError::Compile { message, span } => {
            assert!(
                message.contains("application/json"),
                "compile error should advise <script type=\"application/json\">, got: {message}"
            );
            assert_eq!(span.line, 4);
        }
        other => panic!("expected TemplateError::Compile, got {other:?}"),
    }

    let unsafe_text_src = "---\nconst user = props.user;\n---\n<script set:text={user}></script>";
    let err = compiler.compile(unsafe_text_src).unwrap_err();
    assert!(matches!(err, TemplateError::Compile { .. }));
    assert_eq!(err.span().unwrap().line, 4);

    // 2. Non-JSON typed <script type="text/javascript"> with dynamic `set:json` is also rejected
    let typed_js_src = "---\nconst user = props.user;\n---\n<script type=\"text/javascript\" set:json={user}></script>";
    let err = compiler.compile(typed_js_src).unwrap_err();
    assert!(matches!(err, TemplateError::Compile { .. }));
    assert_eq!(err.span().unwrap().line, 4);

    // 3. Static <script> with literal braces (JS or JSON) compiles and renders verbatim
    let static_script = "<script>const x = { a: 42 };</script>";
    let compiled_static = compiler.compile(static_script).expect("static script ok");
    assert_eq!(
        render_to_string(&compiled_static, &HashMap::new(), &RenderContext::new()).unwrap(),
        static_script
    );

    let static_json = "<script type=\"application/json\">{\"a\": 1}</script>";
    let compiled_json = compiler
        .compile(static_json)
        .expect("static JSON script ok");
    assert_eq!(
        render_to_string(&compiled_json, &HashMap::new(), &RenderContext::new()).unwrap(),
        static_json
    );

    // 4. <script type="application/json" set:json={user}></script> compiles to ScriptJsonExpr and escapes safely
    let safe_src = "---\nconst user = props.user;\n---\n<script type=\"application/json\" set:json={user}></script>";
    let compiled_safe = compiler.compile(safe_src).expect("json script compiles");
    assert!(
        compiled_safe
            .ops
            .iter()
            .any(|op| matches!(op, cordis_template::IrOp::ScriptJsonExpr(_))),
        "expected IrOp::ScriptJsonExpr in compiled ops"
    );
    let mut props = HashMap::new();
    props.insert(
        "user".to_owned(),
        TemplateValue::from("</script><img src=x>&\u{2028}\u{2029}"),
    );
    let rendered = render_to_string(&compiled_safe, &props, &RenderContext::new()).expect("render");
    assert!(rendered.contains(r"\u003c/script\u003e\u003cimg src=x\u003e\u0026\u2028\u2029"));
    assert!(!rendered.contains("</script><img"));
    assert!(!rendered.contains("set:json"));
}

#[test]
fn cache_hashes_prop_schema_canonically_and_evicts_unreferenced_artifacts() {
    let mut cache = TemplateCache::new();
    let shared_src = "<p>{title}</p>";

    // 1. Identical source with two different PropSchema definitions produces distinct hashes and artifacts
    let mut schema_a = PropSchema::new();
    schema_a.define_with_default("title", Some(TemplateValue::from("Alpha")));

    let mut schema_b = PropSchema::new();
    schema_b.define_with_default("title", Some(TemplateValue::from("Beta")));

    let mut schema_c = PropSchema::new();
    schema_c.define_with_default("title", Some(TemplateValue::from("Alpha")));
    schema_c.define("subtitle");

    let out_a = cache
        .compile_and_insert_with_props("components/CardA.cordis", shared_src, schema_a.clone())
        .expect("compile A");
    let out_b = cache
        .compile_and_insert_with_props("components/CardB.cordis", shared_src, schema_b)
        .expect("compile B");
    let out_c = cache
        .compile_and_insert_with_props("components/CardC.cordis", shared_src, schema_c)
        .expect("compile C");

    assert_ne!(out_a.hash(), out_b.hash());
    assert_ne!(out_a.hash(), out_c.hash());
    assert_ne!(out_b.hash(), out_c.hash());
    assert_eq!(cache.artifact_count(), 3);

    // Rendering each produces its own schema default
    assert_eq!(
        render_to_string(out_a.template(), &HashMap::new(), &RenderContext::new()).unwrap(),
        "<p>Alpha</p>"
    );
    assert_eq!(
        render_to_string(out_b.template(), &HashMap::new(), &RenderContext::new()).unwrap(),
        "<p>Beta</p>"
    );

    // Identical (source, PropSchema) deduplicates and bumps refcount to 2
    let out_a_dup = cache
        .compile_and_insert_with_props("components/CardADup.cordis", shared_src, schema_a)
        .expect("dedup A");
    assert!(matches!(out_a_dup, CacheUpdateOutcome::Deduplicated { .. }));
    assert_eq!(out_a_dup.hash(), out_a.hash());
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 2);
    assert_eq!(cache.artifact_count(), 3);

    // Invalidating one of the two paths keeps the shared artifact cached (refcount = 1)
    cache.invalidate_path("components/CardA.cordis");
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 1);
    assert!(cache.get_by_hash(&out_a.hash()).is_some());

    // Removing the second path drops refcount to 0 and immediately evicts the artifact
    cache.remove_path("components/CardADup.cordis");
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 0);
    assert!(cache.get_by_hash(&out_a.hash()).is_none());
    assert_eq!(cache.artifact_count(), 2);

    // 2. Repeated reloads of a single path keep artifact_count bounded and preserve PropSchema
    let mut reload_cache = TemplateCache::new();
    let mut badge_schema = PropSchema::new();
    badge_schema.define_with_default("label", Some(TemplateValue::from("DEFAULT")));
    let initial = reload_cache
        .compile_and_insert_with_props(
            "components/Badge.cordis",
            "<span>{label}</span>",
            badge_schema,
        )
        .expect("initial compile");
    let mut prev_hash = initial.hash();

    for i in 1..=25 {
        let src = format!("<span data-v=\"{i}\">{{label}}</span>");
        let (outcome, evicted) = reload_cache
            .reload_source("components/Badge.cordis", &src)
            .expect("reload with preserved PropSchema");
        assert_eq!(evicted.len(), 1);
        assert_ne!(outcome.hash(), prev_hash);
        assert!(
            reload_cache.get_by_hash(&prev_hash).is_none(),
            "superseded artifact must be evicted immediately"
        );
        assert_eq!(
            reload_cache.artifact_count(),
            1,
            "artifact_count must stay bounded at 1 across repeated reloads"
        );
        // Verify preserved PropSchema still supplies default `label`
        let html =
            render_to_string(outcome.template(), &HashMap::new(), &RenderContext::new()).unwrap();
        assert_eq!(html, format!("<span data-v=\"{i}\">DEFAULT</span>"));
        prev_hash = outcome.hash();
    }
    reload_cache.verify_ledger().expect("ledger intact");

    // 3. Optional max_artifacts capacity bound evicts oldest artifacts in O(1) amortized time
    let mut bounded = TemplateCache::new().with_max_artifacts(2);
    assert_eq!(bounded.max_artifacts(), Some(2));
    for i in 0..5 {
        bounded
            .compile_and_insert(format!("pages/p{i}.cordis"), &format!("<p>{i}</p>"))
            .expect("insert bounded");
        assert!(bounded.artifact_count() <= 2);
    }
    assert_eq!(bounded.artifact_count(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn template_watcher_refreshes_and_removes_live_component_snapshots() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use cordis_fs::{Fs, MemoryFs, WatchEvent, WatchEventKind, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!(
        "cordis_tpl_watcher_hmr_{}_{}",
        std::process::id(),
        unique
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let card_path = temp_dir.join("Card.cordis");

    let v1_src = "<section class=\"v1\"><h1>{title}</h1><em>{badge}</em></section>";
    std::fs::write(&card_path, v1_src).expect("write v1 component");

    let service = TemplateService::new();
    let mut card_schema = PropSchema::new();
    card_schema.define("title");
    card_schema.define_with_default("badge", Some(TemplateValue::from("stable")));

    let reg = service
        .register_component("Card", &card_path, v1_src, card_schema)
        .expect("register Card component");
    let v1_hash = reg.hash();

    service
        .register_template(
            "pages/home.cordis",
            "<main><Card title=\"Cordis\" /></main>",
        )
        .expect("register home page");

    let res_v1 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v1");
    assert_eq!(
        res_v1.html,
        "<main><section class=\"v1\"><h1>Cordis</h1><em>stable</em></section></main>"
    );

    let ctx_before = service.render_context();

    let fs = Fs::new();
    let _mount = fs
        .mount("mem:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    let watcher: Arc<Watcher> = fs
        .watch(
            "mem:///watch",
            WatchOptions {
                filter: None,
                debounce_ms: Some(10),
            },
        )
        .expect("watch");
    let _tw = TemplateWatcher::attach_service(Arc::clone(&watcher), &service, None);

    // 1. Modify Card.cordis on disk and emit Modify event -> live <Card /> updates with preserved PropSchema
    let v2_src = "<article class=\"v2\"><h2>{title}</h2><strong>{badge}</strong></article>";
    std::fs::write(&card_path, v2_src).expect("write v2 component");
    let card_url = watcher
        .url()
        .join(&format!("file://{}", card_path.display()))
        .expect("file url");
    watcher.emit_event(WatchEvent {
        url: card_url.clone(),
        kind: WatchEventKind::Modify,
    });

    let res_v2 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v2");
    assert_eq!(
        res_v2.html,
        "<main><article class=\"v2\"><h2>Cordis</h2><strong>stable</strong></article></main>"
    );

    // Earlier snapshot remains isolated while new render_context sees updated Arc
    let ctx_after = service.render_context();
    assert!(!Arc::ptr_eq(&ctx_before.components, &ctx_after.components));
    assert!(service.get_by_hash(&v1_hash).is_none());

    // 2. Remove Card.cordis and emit Remove event -> component is evicted from ComponentLibrary
    std::fs::remove_file(&card_path).expect("remove component file");
    watcher.emit_event(WatchEvent {
        url: card_url,
        kind: WatchEventKind::Remove,
    });

    let err = service
        .render("pages/home.cordis", &HashMap::new())
        .unwrap_err();
    assert!(
        matches!(err, TemplateError::Render(ref msg) if msg.contains("Card")),
        "expected unregistered component error after removal, got {err:?}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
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
    use cordis_template::{IrOp, is_url_attr};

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

    // Verify postcard round-trip preserves `is_url` on `IrOp::AttrExpr`
    let encoded = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&encoded).expect("decode");
    assert_eq!(decoded, compiled);
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            is_url: true,
            ..
        } if name == "href"
    )));
    assert!(decoded.ops.iter().any(|op| matches!(
        op,
        IrOp::AttrExpr {
            name,
            is_url: false,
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
    assert!(bad_html.contains("<use xlink:href=\"about:blank\">"));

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
    assert!(safe_html.contains("<use xlink:href=\"tel:+15551234\">"));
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

// ===========================================================================
// Part A & Part B Regression Tests: SSR Suspense Streaming & Cache Hardening
// ===========================================================================

#[tokio::test]
async fn ssr_suspense_streaming_service_context_out_of_order_and_template_breakout_escaping() {
    use cordis_ssr::Html;
    use cordis_template::render_to_ssr_html;

    let compiler = TemplateCompiler::new();

    // 1. Empty template maps to Html::Empty
    let empty_tpl = compiler.compile("").expect("compile empty");
    let empty_html =
        render_to_ssr_html(&empty_tpl, &HashMap::new(), &RenderContext::new()).expect("empty html");
    assert!(matches!(empty_html, Html::Empty));

    // 2. Synchronous template emits no swap runtime script
    let sync_tpl = compiler
        .compile("<article><h1>Hello {props.name}</h1></article>")
        .expect("compile sync");
    let sync_props = HashMap::from([("name".to_owned(), TemplateValue::from("Cordis"))]);
    let mut sync_stream =
        render_via_ssr_stream(&sync_tpl, &sync_props, &RenderContext::new()).expect("sync stream");
    let mut sync_chunks = Vec::new();
    while let Some(c) = sync_stream.next().await {
        sync_chunks.push(c.expect("sync chunk"));
    }
    let sync_out = sync_chunks.concat();
    assert_eq!(sync_out, "<article><h1>Hello Cordis</h1></article>");
    assert!(!sync_out.contains("<script"));

    // 3. TemplateService::render_ssr_stream_with_context:
    //    - Immediate shell flush before pending async slots resolve
    //    - Out-of-order async slot streaming (fast slot streams before slow slot)
    //    - CSP nonce propagation
    //    - `</template` breakout escaping in deferred async chunks
    let service = TemplateService::new();
    service
        .register_template(
            "pages/stream.cordis",
            "<main><header>Shell</header><slot name=\"slow\" /><slot name=\"fast\" /><footer>End</footer></main>",
        )
        .expect("register stream template");

    let (slow_tx, slow_rx) = tokio::sync::oneshot::channel::<String>();
    let (fast_tx, fast_rx) = tokio::sync::oneshot::channel::<String>();
    let slow_rx = Arc::new(tokio::sync::Mutex::new(Some(slow_rx)));
    let fast_rx = Arc::new(tokio::sync::Mutex::new(Some(fast_rx)));

    let ctx = service
        .render_context()
        .with_options(RenderOptions::default().with_nonce("req-nonce-xyz"))
        .with_async_slot("slow", move || {
            let rx = Arc::clone(&slow_rx);
            async move {
                let receiver = rx.lock().await.take().expect("slow receiver");
                Ok(receiver.await.expect("slow send"))
            }
        })
        .with_async_slot("fast", move || {
            let rx = Arc::clone(&fast_rx);
            async move {
                let receiver = rx.lock().await.take().expect("fast receiver");
                Ok(receiver.await.expect("fast send"))
            }
        });

    let mut stream = service
        .render_ssr_stream_with_context("pages/stream.cordis", &HashMap::new(), &ctx)
        .expect("service ssr stream");

    // Initial shell flushes immediately before either async slot resolves
    let shell_chunk = stream
        .next()
        .await
        .expect("shell chunk")
        .expect("shell chunk ok");
    assert!(shell_chunk.contains("<header>Shell</header>"));
    assert!(shell_chunk.contains("<footer>End</footer>"));
    assert!(!shell_chunk.contains("FAST_PAYLOAD"));
    assert!(!shell_chunk.contains("SLOW_PAYLOAD"));

    // Resolve fast slot first with a `</template` breakout payload while slow slot is still pending
    fast_tx
        .send("<div>FAST_PAYLOAD</template><script>alert(1)</script></div>".to_owned())
        .expect("send fast");

    // Read swap runtime + fast slot chunk BEFORE resolving slow slot (deterministic out-of-order)
    let mut before_slow = String::new();
    while !before_slow.contains("FAST_PAYLOAD") {
        let chunk = stream
            .next()
            .await
            .expect("fast chunk before slow resolves")
            .expect("fast chunk ok");
        before_slow.push_str(&chunk);
    }
    assert!(!before_slow.contains("SLOW_PAYLOAD"));
    assert!(before_slow.contains("nonce=\"req-nonce-xyz\""));
    assert!(
        !before_slow.contains("FAST_PAYLOAD</template><script>alert(1)</script>"),
        "`</template` breakout must be escaped in deferred async chunks: {before_slow}"
    );
    assert!(
        before_slow.contains("FAST_PAYLOAD&lt;/template>"),
        "expected escaped `&lt;/template>` in deferred chunk: {before_slow}"
    );

    // Now resolve slow slot after fast has already streamed
    slow_tx
        .send("<section>SLOW_PAYLOAD</section>".to_owned())
        .expect("send slow");

    let mut after_fast = String::new();
    while let Some(chunk) = stream.next().await {
        after_fast.push_str(&chunk.expect("slow chunk ok"));
    }
    assert!(after_fast.contains("<section>SLOW_PAYLOAD</section>"));

    // 4. ErrorMode::Fallback vs ErrorMode::Strict via render_ssr_stream_with_context
    let fb_ctx = service
        .render_context()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("slow", || async {
            Err(TemplateError::Render("slot-err".to_owned()))
        });
    let mut fb_stream = service
        .render_ssr_stream_with_context("pages/stream.cordis", &HashMap::new(), &fb_ctx)
        .expect("fallback service stream");
    let mut fb_out = String::new();
    while let Some(c) = fb_stream.next().await {
        fb_out.push_str(&c.expect("fallback chunk ok"));
    }
    assert!(fb_out.contains(FALLBACK));

    let strict_ctx = service
        .render_context()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Strict))
        .with_async_slot("slow", || async {
            Err(TemplateError::Render("strict-slot-err".to_owned()))
        });
    let mut strict_stream = service
        .render_ssr_stream_with_context("pages/stream.cordis", &HashMap::new(), &strict_ctx)
        .expect("strict service stream");
    let mut saw_strict_err = false;
    while let Some(c) = strict_stream.next().await {
        if c.is_err() {
            saw_strict_err = true;
            break;
        }
    }
    assert!(
        saw_strict_err,
        "ErrorMode::Strict must propagate deferred slot error"
    );
}

#[test]
fn automatic_lexical_import_dependencies_across_compile_reload_and_signed_bundles() {
    let mut cache = TemplateCache::new();

    // 1. Register leaf Child, Parent importing `../components/Child.cordis` + bare specifier,
    //    GrandParent importing `../Home.cordis`, and unrelated Sibling.
    let child_id = cache
        .compile_and_insert("components/Child.cordis", "<span>v1</span>")
        .expect("compile Child")
        .id();
    let home_id = cache
        .compile_and_insert(
            "pages/Home.cordis",
            "---\nimport Child from \"../components/Child.cordis\";\nimport External from \"@cordis/ui\";\n---\n<main><Child /></main>",
        )
        .expect("compile Home")
        .id();
    let layout_id = cache
        .compile_and_insert(
            "pages/nested/Layout.cordis",
            "---\nimport Home from \"../Home.cordis\";\n---\n<div><Home /></div>",
        )
        .expect("compile Layout")
        .id();
    let about_id = cache
        .compile_and_insert("pages/About.cordis", "<p>About</p>")
        .expect("compile About")
        .id();

    // Reloading Child automatically invalidates transitive importing parents while leaving About warm
    let (_, evicted) = cache
        .reload_source("components/Child.cordis", "<span>v2</span>")
        .expect("reload Child");
    assert!(evicted.contains(&child_id));
    assert!(evicted.contains(&home_id));
    assert!(evicted.contains(&layout_id));
    assert!(!evicted.contains(&about_id));
    assert!(cache.get_by_id(child_id).is_some());
    assert!(cache.get_by_id(home_id).is_none());
    assert!(cache.get_by_id(layout_id).is_none());
    assert!(cache.get_by_id(about_id).is_some());

    // 2. Reloading Home without the import removes the old dependency edge
    cache
        .reload_source("pages/Home.cordis", "<main>No imports</main>")
        .expect("reload Home without imports");
    let (_, evicted_after_unlink) = cache
        .reload_source("components/Child.cordis", "<span>v3</span>")
        .expect("reload Child again");
    assert!(evicted_after_unlink.contains(&child_id));
    assert!(!evicted_after_unlink.contains(&home_id));
    assert!(cache.get_by_id(home_id).is_some());

    // 3. load_signed_bundle also wires relative imports lexically
    let keypair = MlDsa65Keypair::from_seed(&[7u8; 32]);
    let compiler = TemplateCompiler::new();
    let signed_parent_tpl = compiler
        .compile("---\nimport Child from \"./Child.cordis\";\n---\n<section><Child /></section>")
        .expect("compile signed parent");
    let bundle = SignedTemplateBundle::sign(
        "components/SignedParent.cordis",
        &signed_parent_tpl,
        &keypair,
    )
    .expect("sign parent");
    cache.set_public_key(keypair.public_key().clone());
    let (signed_parent_id, _) = cache
        .load_signed_bundle(&bundle)
        .expect("load signed parent");
    let evicted_signed = cache.invalidate(child_id);
    assert!(evicted_signed.contains(&child_id));
    assert!(evicted_signed.contains(&signed_parent_id));
    assert!(cache.get_by_id(signed_parent_id).is_none());
    cache.verify_ledger().expect("ledger intact");
}

#[test]
fn direct_cache_reload_propagates_child_updates_and_render_context_is_cow_o1() {
    let service = TemplateService::new();

    // 1. Consecutive render_context() calls perform O(1) Arc::clone for both components and hosts
    let ctx1 = service.render_context();
    let ctx2 = service.render_context();
    assert!(Arc::ptr_eq(&ctx1.components, &ctx2.components));
    assert!(Arc::ptr_eq(&ctx1.hosts, &ctx2.hosts));

    // 2. register_host_fn copy-on-writes hosts without mutating earlier snapshots
    service.register_host_fn("shout", |args| match args.first() {
        Some(TemplateValue::String(s)) => Ok(TemplateValue::String(s.to_ascii_uppercase())),
        _ => Err("expected string".to_owned()),
    });
    let ctx3 = service.render_context();
    let ctx4 = service.render_context();
    assert!(!Arc::ptr_eq(&ctx1.hosts, &ctx3.hosts));
    assert!(Arc::ptr_eq(&ctx3.hosts, &ctx4.hosts));
    assert!(ctx1.hosts.get("shout").is_none());
    assert!(ctx3.hosts.get("shout").is_some());

    // 3. Reloading a child component directly through TemplateService::cache() updates parent renders
    //    from v1 to v2 with preserved PropSchema and without re-calling register_component.
    let mut badge_schema = PropSchema::new();
    badge_schema.define("label");
    service
        .register_component(
            "Badge",
            "components/Badge.cordis",
            "---\nconst text = shout(label);\n---\n<span class=\"v1\">{text}</span>",
            badge_schema,
        )
        .expect("register Badge");
    service
        .register_template("pages/home.cordis", "<main><Badge label=\"live\" /></main>")
        .expect("register home");

    let v1 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v1");
    assert_eq!(v1.html, "<main><span class=\"v1\">LIVE</span></main>");

    // Reload Badge 5 times directly via service.cache()
    for version in 2..=6 {
        let new_src = format!(
            "---\nconst text = shout(label);\n---\n<span class=\"v{version}\">{{text}}</span>"
        );
        service
            .cache()
            .write()
            .unwrap()
            .reload_source("components/Badge.cordis", &new_src)
            .expect("direct cache reload");
    }

    let v6 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v6");
    assert_eq!(v6.html, "<main><span class=\"v6\">LIVE</span></main>");

    // Artifact count stays equal to the 2 active unique templates (Badge + home)
    assert_eq!(service.cache().read().unwrap().artifact_count(), 2);
}

#[test]
fn bytecode_cache_enforces_o1_fifo_eviction_bound_across_frontmatter_edits() {
    use cordis_template::DEFAULT_BYTECODE_CACHE_CAPACITY;

    let default_cache = BytecodeCache::new();
    assert_eq!(default_cache.max_entries(), DEFAULT_BYTECODE_CACHE_CAPACITY);

    let bounded = BytecodeCache::with_max_entries(3);
    assert_eq!(bounded.max_entries(), 3);
    let limits = VmLimits::default();

    let mut hashes = Vec::new();
    for i in 0..5 {
        let chunk = bounded
            .get_or_compile(&format!("const v = {i};"), &limits)
            .expect("compile frontmatter");
        hashes.push(chunk.hash);
        assert!(bounded.len() <= 3);
    }
    assert_eq!(bounded.len(), 3);
    // Oldest two (0, 1) evicted in FIFO order; newest three (2, 3, 4) retained
    assert!(bounded.get(&hashes[0]).is_none());
    assert!(bounded.get(&hashes[1]).is_none());
    assert!(bounded.get(&hashes[2]).is_some());
    assert!(bounded.get(&hashes[3]).is_some());
    assert!(bounded.get(&hashes[4]).is_some());

    // Shrinking max_entries immediately evicts oldest remaining entry (2)
    bounded.set_max_entries(2);
    assert_eq!(bounded.max_entries(), 2);
    assert_eq!(bounded.len(), 2);
    assert!(bounded.get(&hashes[2]).is_none());
    assert!(bounded.get(&hashes[3]).is_some());
    assert!(bounded.get(&hashes[4]).is_some());

    // Repeated frontmatter reloads through TemplateService stay bounded by BytecodeCache limit
    let service = TemplateService::new();
    service.bytecode_cache().set_max_entries(3);
    for i in 0..10 {
        let src = format!("---\nconst step = {i};\n---\n<p>{{step}}</p>");
        service
            .cache()
            .write()
            .unwrap()
            .reload_source("pages/hot.cordis", &src)
            .expect("reload hot");
        assert!(service.bytecode_cache().len() <= 3);
    }
    assert_eq!(service.bytecode_cache().len(), 3);
}
