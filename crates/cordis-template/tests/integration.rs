//! Comprehensive integration and security tests for `crates/cordis-template`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use cordis_core::integrity::{IntegrityError, MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, Service};
use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions, VOID_TAGS};
use cordis_template::{
    BytecodeCache, CacheUpdateOutcome, CompiledTemplate, ComponentLibrary, HostRegistry,
    PropSchema, RenderContext, SignedTemplateBundle, TEMPLATE_SERVICE_NAME, TemplateCache,
    TemplateCompiler, TemplateError, TemplateInterceptMeta, TemplateRequest, TemplateResponse,
    TemplateService, TemplateValue, VmErrorKind, VmLimits, compile_frontmatter, execute_chunk,
    is_void_tag, parse_template_body, render_stream, render_to_string, render_to_string_async,
    split_frontmatter, template_component, valid_name,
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
<p title={attrVal}>{textVal}</p><style>{cssVal}</style><template>{@html tplVal}</template><script type="application/json">{state}</script>"#;

    // Note: construct state via props so \u{2028} and \u{2029} are literal Unicode chars
    let src_with_props = r#"---
const textVal = props.textVal;
const attrVal = props.attrVal;
const cssVal = props.cssVal;
const tplVal = props.tplVal;
const state = props.state;
---
<p title={attrVal}>{textVal}</p><style>{cssVal}</style><template>{@html tplVal}</template><script type="application/json">{state}</script>"#;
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
    forged_digest.digest = blake3_hash(&forged_digest.payload);
    assert!(matches!(
        cache.load_signed_bundle(&forged_digest),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 5. Reject bundle signed by wrong keypair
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

    // Dynamic expression inside scoped <style> still applies `escape_style`
    let dyn_src =
        "---\nconst accent = props.accent;\n---\n<p>Hi</p><style>p { color: {accent}; }</style>";
    let compiled_dyn = compiler.compile(dyn_src).expect("compile dynamic style");
    let scope = cordis_template::derive_scope_attr(&compiled_dyn.hash);
    let mut props = HashMap::new();
    props.insert(
        "accent".to_owned(),
        TemplateValue::from("red; }</style><script>evil()</script>"),
    );
    let html = render_to_string(&compiled_dyn, &props, &RenderContext::new()).expect("render");
    assert!(html.contains(&format!("<p {scope}>Hi</p>")));
    assert!(html.contains(&format!(
        "<style>p:where([{scope}]) {{ color: red; }}<\\/style><script>evil()<\\/script>; }}</style>"
    )));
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
