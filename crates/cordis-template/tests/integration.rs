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
