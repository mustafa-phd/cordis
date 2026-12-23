use std::collections::HashMap;
use std::sync::Arc;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions};
use cordis_template::{
    ComponentLibrary, DEFAULT_MAX_POSTCARD_BYTES, HostRegistry, RenderContext, TemplateCompiler,
    TemplateError, TemplateService, TemplateValue, VmErrorKind, VmLimits, compile_frontmatter,
    render_to_string,
};
use futures_util::StreamExt;

// ===========================================================================
// Part 1 Hardening Tests: Recursive Budgets, Loop Slot Bounds & Shared Budget
// ===========================================================================

#[test]
fn vm_rejects_malformed_expressions_and_statements_without_panic() {
    use cordis_template::{SourceSpan, compile_expression, eval_expression};

    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let env = HashMap::from([("x".to_owned(), TemplateValue::Int(7))]);

    for bad_expr in ["", "   ", "1 2", "let x = 1;", "const y = 2;", "x = 3"] {
        let err = compile_expression(bad_expr, SourceSpan::default(), &limits)
            .expect_err(&format!("expected parse error for `{bad_expr}`"));
        assert!(
            matches!(err, TemplateError::Parse { .. }),
            "expected Parse error for `{bad_expr}`, got {err:?}"
        );
    }

    let div_err = eval_expression("1 / 0", &env, &hosts, &limits).unwrap_err();
    assert!(matches!(
        div_err,
        TemplateError::Vm {
            kind: VmErrorKind::DivisionByZero,
            ..
        }
    ));
}

#[test]
fn render_enforces_shared_cumulative_vm_budget_across_expressions_and_components() {
    use cordis_template::{VmBudget, eval_expression};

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

    // 4. Direct VmBudget initialization and eval_expression indexing
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let budget = VmBudget::new(limits);
    assert_eq!(budget.limits(), limits);
    assert_eq!(budget.fuel_used(), 0);
    assert_eq!(budget.fuel_remaining(), limits.max_fuel);
    assert_eq!(budget.remaining_allocations(), limits.max_allocations);
    let env = HashMap::from([(
        "x".to_owned(),
        TemplateValue::List(vec![
            TemplateValue::Int(10),
            TemplateValue::Int(20),
            TemplateValue::Int(30),
        ]),
    )]);
    let val = eval_expression("x[1]", &env, &hosts, &limits).expect("eval expr");
    assert_eq!(val, TemplateValue::Int(20));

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
fn self_closing_script_and_style_directives_enforce_raw_text_rules_and_component_isolation() {
    let compiler = TemplateCompiler::new();

    // 1. Self-closing non-JSON <script> with `set:json`, `set:text`, or uppercase <SCRIPT> fails at compile time
    for src in [
        "---\nconst user = props.user;\n---\n<script set:json={user} />",
        "---\nconst user = props.user;\n---\n<script set:text={user} />",
        "---\nconst user = props.user;\n---\n<SCRIPT set:json={user} />",
        "---\nconst user = props.user;\n---\n<sCrIpT set:text={user} />",
    ] {
        let err = compiler
            .compile(src)
            .expect_err("self-closing non-JSON script directive must fail at compile time");
        match &err {
            TemplateError::Compile { message, span } => {
                assert!(
                    message.contains("application/json"),
                    "expected application/json guidance for {src}, got: {message}"
                );
                assert_eq!(span.line, 4);
            }
            other => panic!("expected TemplateError::Compile for {src}, got {other:?}"),
        }
    }

    // 2. Self-closing <style set:json={data} /> fails at compile time
    let bad_style = "---\nconst data = props.data;\n---\n<style set:json={data} />";
    let err = compiler
        .compile(bad_style)
        .expect_err("self-closing <style set:json> must fail at compile time");
    match &err {
        TemplateError::Compile { message, span } => {
            assert!(
                message.contains("set:json"),
                "expected set:json error, got: {message}"
            );
            assert_eq!(span.line, 4);
        }
        other => panic!("expected TemplateError::Compile, got {other:?}"),
    }

    // 3. Self-closing JSON <script> (including uppercase <SCRIPT>) renders via ScriptJsonExpr with safe escaping
    let mut props = HashMap::new();
    props.insert(
        "data".to_owned(),
        TemplateValue::from("</script><img src=x>&\u{2028}\u{2029}"),
    );
    for (src, open_tag, close_tag) in [
        (
            "---\nconst data = props.data;\n---\n<script type=\"application/json\" set:json={data} />",
            "<script type=\"application/json\">",
            "</script>",
        ),
        (
            "---\nconst data = props.data;\n---\n<SCRIPT type=\"application/json\" set:json={data} />",
            "<SCRIPT type=\"application/json\">",
            "</SCRIPT>",
        ),
    ] {
        let compiled = compiler
            .compile(src)
            .expect("self-closing JSON script compiles");
        assert!(
            compiled
                .ops
                .iter()
                .any(|op| matches!(op, cordis_template::IrOp::ScriptJsonExpr(_))),
            "expected IrOp::ScriptJsonExpr for {src}"
        );
        let rendered = render_to_string(&compiled, &props, &RenderContext::new()).expect("render");
        assert!(
            rendered.starts_with(open_tag),
            "unexpected output: {rendered}"
        );
        assert!(
            rendered.ends_with(close_tag),
            "unexpected output: {rendered}"
        );
        assert!(rendered.contains(r"\u003c/script\u003e\u003cimg src=x\u003e\u0026\u2028\u2029"));
        assert!(!rendered.contains("set:json"));
    }

    // 4. Self-closing external <script src="/app.js" /> (and case-insensitive) emits valid HTML5 paired closing tag
    let ext_script = compiler
        .compile("<script src=\"/app.js\" />")
        .expect("compile external self-closing script");
    assert_eq!(
        render_to_string(&ext_script, &HashMap::new(), &RenderContext::new()).expect("render"),
        "<script src=\"/app.js\"></script>"
    );

    let mixed_script = compiler
        .compile("<sCrIpT src=\"/app.js\" />")
        .expect("compile mixed-case external self-closing script");
    assert_eq!(
        render_to_string(&mixed_script, &HashMap::new(), &RenderContext::new()).expect("render"),
        "<sCrIpT src=\"/app.js\"></sCrIpT>"
    );

    // 5. Capitalized <Script /> remains a component element (TemplateNode::Element -> IrOp::ComponentCall)
    let script_comp = Arc::new(
        compiler
            .compile("<div class=\"script-comp\">component</div>")
            .expect("compile Script component"),
    );
    let page = compiler
        .compile("<main><Script /></main>")
        .expect("compile page with Script component");
    assert!(
        page.ops.iter().any(
            |op| matches!(op, cordis_template::IrOp::ComponentCall { name, .. } if name == "Script")
        ),
        "expected IrOp::ComponentCall for <Script />"
    );
    let mut lib = ComponentLibrary::new();
    lib.register("Script", script_comp);
    let ctx = RenderContext::new().with_components(Arc::new(lib));
    assert_eq!(
        render_to_string(&page, &HashMap::new(), &ctx).expect("render page"),
        "<main><div class=\"script-comp\">component</div></main>"
    );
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
    let mut sync_stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&sync_tpl, &sync_props, &RenderContext::new()).expect("sync html"),
        RenderOptions::default(),
    );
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

    let stream_tpl = service
        .get_by_path("pages/stream.cordis")
        .expect("registered stream template");
    let mut stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&stream_tpl, &HashMap::new(), &ctx).expect("service ssr html"),
        ctx.options.clone(),
    );

    // Initial shell (with coalesced swap runtime) flushes immediately before either async slot resolves
    let shell_chunk = stream
        .next()
        .await
        .expect("shell chunk")
        .expect("shell chunk ok");
    assert!(shell_chunk.starts_with(
        "<main><header>Shell</header><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><!--/cordis-s-0--><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><!--/cordis-s-1--><footer>End</footer></main><script nonce=\"req-nonce-xyz\">window.$cordisRC="
    ));
    assert!(shell_chunk.ends_with("</script>"));
    assert!(!shell_chunk.contains("FAST_PAYLOAD"));
    assert!(!shell_chunk.contains("SLOW_PAYLOAD"));

    // Resolve fast slot first with a `</template` breakout payload while slow slot is still pending
    fast_tx
        .send("<div>FAST_PAYLOAD</template><script>alert(1)</script></div>".to_owned())
        .expect("send fast");

    // Read single fast slot chunk BEFORE resolving slow slot (deterministic out-of-order)
    let fast_chunk = stream
        .next()
        .await
        .expect("fast chunk before slow resolves")
        .expect("fast chunk ok");
    assert_eq!(
        fast_chunk,
        "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><div>FAST_PAYLOAD&lt;/template><script>alert(1)</script></div></template><script nonce=\"req-nonce-xyz\">$cordisRC(1)</script>"
    );

    // Now resolve slow slot after fast has already streamed
    slow_tx
        .send("<section>SLOW_PAYLOAD</section>".to_owned())
        .expect("send slow");

    let slow_chunk = stream
        .next()
        .await
        .expect("slow chunk")
        .expect("slow chunk ok");
    assert_eq!(
        slow_chunk,
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><section>SLOW_PAYLOAD</section></template><script nonce=\"req-nonce-xyz\">$cordisRC(0)</script>"
    );
    assert!(stream.next().await.is_none());

    // 4. ErrorMode::Fallback vs ErrorMode::Strict via render_ssr_stream_with_context
    let fb_ctx = service
        .render_context()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("slow", || async {
            Err(TemplateError::Render("slot-err".to_owned()))
        });
    let mut fb_stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&stream_tpl, &HashMap::new(), &fb_ctx).expect("fallback ssr html"),
        fb_ctx.options.clone(),
    );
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
    let mut strict_stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&stream_tpl, &HashMap::new(), &strict_ctx).expect("strict ssr html"),
        strict_ctx.options.clone(),
    );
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

// ===========================================================================
// Part 2 Hardening Tests: Unary Depth, Postcard Depth/Validation, Iterative
// Value Traversals, SlotSchema Overflow, `"props"` Guard & u16::MAX Boundaries
// ===========================================================================

#[test]
fn vm_compile_unary_chains_are_iterative_depth_bounded_and_order_preserving() {
    use cordis_template::{compile_expression, eval_expression};

    let hosts = HostRegistry::new();
    let limits = VmLimits {
        max_depth: 16,
        ..VmLimits::default()
    };

    // 1. Mixed unary chain within max_depth preserves exact evaluation order and result
    let tpl_src = "---\nconst a = !false; const b = -(-5); const c = !!true; const d = !-0;\n---\n<p>{a}|{b}|{c}|{d}</p>";
    let tpl = TemplateCompiler::new()
        .with_limits(limits)
        .compile(tpl_src)
        .expect("small unary chains compile");
    let html = render_to_string(
        &tpl,
        &HashMap::new(),
        &RenderContext::new().with_limits(limits),
    )
    .expect("execute unary chains");
    assert_eq!(html, "<p>true|5|true|true</p>");

    assert_eq!(
        eval_expression("!-1", &HashMap::new(), &hosts, &limits).expect("eval !-1"),
        TemplateValue::Bool(false)
    );

    // 2. Massive unary chain (50,000 prefixes) must fail cleanly with DepthExceeded (no stack overflow)
    let long_bang = format!("{}true", "!".repeat(50_000));
    let err = compile_expression(&long_bang, Default::default(), &limits)
        .expect_err("long `!` chain must exceed max_depth");
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::DepthExceeded { limit: 16 },
                ..
            }
        ),
        "expected DepthExceeded(16), got {err:?}"
    );

    let long_minus = format!("{}1", "-".repeat(50_000));
    let err = compile_frontmatter(&format!("const x = {long_minus};"), &limits)
        .expect_err("long `-` chain must exceed max_depth");
    assert!(
        matches!(
            err,
            TemplateError::Vm {
                kind: VmErrorKind::DepthExceeded { limit: 16 },
                ..
            }
        ),
        "expected DepthExceeded(16), got {err:?}"
    );
}

#[test]
fn postcard_decoders_enforce_depth_limit_and_reject_trailing_bytes() {
    use cordis_core::integrity::MlDsa65Keypair;
    use cordis_template::{
        CompiledTemplate, DEFAULT_MAX_POSTCARD_DEPTH, SignedTemplateBundle, TemplateRequest,
        TemplateResponse, from_postcard_bounded, from_postcard_with_limits,
    };

    // Build a raw postcard payload for 300 nested TemplateValue::List([List([...Null])])
    // Variant index 5 = TemplateValue::List, seq len = 1; innermost variant 0 = Null.
    let mut deep_value_bytes = Vec::with_capacity(601);
    for _ in 0..300 {
        deep_value_bytes.push(5); // TemplateValue::List
        deep_value_bytes.push(1); // len = 1
    }
    deep_value_bytes.push(0); // TemplateValue::Null

    // 1. TemplateValue::from_postcard rejects deeply nested payload
    let err = TemplateValue::from_postcard(&deep_value_bytes)
        .expect_err("deep TemplateValue postcard must fail");
    assert!(
        matches!(err, TemplateError::Codec(_)),
        "expected Codec error, got {err:?}"
    );

    // 2. TemplateRequest::from_postcard rejects deeply nested value in props map
    let mut req_bytes = Vec::new();
    // path = "p" (len 1, 'p'), props map len = 1, key = "k" (len 1, 'k'), value = deep_value_bytes
    req_bytes.extend_from_slice(&[1, b'p', 1, 1, b'k']);
    req_bytes.extend_from_slice(&deep_value_bytes);
    let err = TemplateRequest::from_postcard(&req_bytes)
        .expect_err("deep TemplateRequest postcard must fail");
    assert!(matches!(err, TemplateError::Codec(_)));

    // 3. Trailing bytes rejected on all template decoders
    let mut val_bytes = TemplateValue::Int(42).to_postcard().expect("encode val");
    val_bytes.push(0xFF);
    assert!(matches!(
        TemplateValue::from_postcard(&val_bytes),
        Err(TemplateError::Codec(_))
    ));

    let mut req_ok = TemplateRequest {
        path: "index.cordis".to_owned(),
        props: HashMap::new(),
    }
    .to_postcard()
    .expect("encode req");
    req_ok.push(0x00);
    assert!(matches!(
        TemplateRequest::from_postcard(&req_ok),
        Err(TemplateError::Codec(_))
    ));

    let compiled = TemplateCompiler::new()
        .compile("<div>ok</div>")
        .expect("compile");
    let mut tpl_ok = compiled.to_postcard().expect("encode tpl");
    tpl_ok.push(0xBB);
    assert!(matches!(
        CompiledTemplate::from_postcard(&tpl_ok),
        Err(TemplateError::Codec(_))
    ));

    let keypair = MlDsa65Keypair::from_seed(&[17u8; 32]);
    let bundle =
        SignedTemplateBundle::sign("index.cordis", &compiled, &keypair).expect("sign bundle");
    let mut bundle_bytes = bundle.to_postcard().expect("encode bundle");
    assert_eq!(
        SignedTemplateBundle::from_postcard(&bundle_bytes).expect("decode valid bundle"),
        bundle
    );
    bundle_bytes.push(0xCC);
    assert!(matches!(
        SignedTemplateBundle::from_postcard(&bundle_bytes),
        Err(TemplateError::Codec(_))
    ));

    let response = TemplateResponse {
        digest: compiled.hash,
        html: "<div>ok</div>".to_owned(),
    };
    let mut resp_bytes = response.to_postcard().expect("encode response");
    assert_eq!(
        TemplateResponse::from_postcard(&resp_bytes).expect("decode valid response"),
        response
    );
    resp_bytes.push(0xDD);
    assert!(matches!(
        TemplateResponse::from_postcard(&resp_bytes),
        Err(TemplateError::Codec(_))
    ));

    // 4. Public bounded postcard helpers and TemplateValue::from_postcard_map
    assert_eq!(DEFAULT_MAX_POSTCARD_DEPTH, 128);
    let mut deep_map_bytes = vec![1, 1, b'k']; // map len = 1, key = "k"
    deep_map_bytes.extend_from_slice(&deep_value_bytes);
    assert!(matches!(
        TemplateValue::from_postcard_map(&deep_map_bytes),
        Err(TemplateError::Codec(_))
    ));
    assert!(matches!(
        from_postcard_bounded::<HashMap<String, TemplateValue>>(&deep_map_bytes),
        Err(TemplateError::Codec(_))
    ));

    // Shallow nested list within default depth passes default bound but fails explicit tight bound
    let nested_4 = TemplateValue::List(vec![TemplateValue::List(vec![TemplateValue::Int(7)])]);
    let nested_4_bytes = nested_4.to_postcard().expect("encode nested");
    assert_eq!(
        from_postcard_bounded::<TemplateValue>(&nested_4_bytes).expect("decode within default"),
        nested_4
    );
    assert!(matches!(
        from_postcard_with_limits::<TemplateValue>(&nested_4_bytes, DEFAULT_MAX_POSTCARD_BYTES, 2),
        Err(TemplateError::Codec(_))
    ));

    // Valid props map decodes cleanly and rejects trailing bytes
    let mut valid_map_bytes = vec![1, 1, b'k', 0]; // map { "k": Null }
    let decoded_map =
        TemplateValue::from_postcard_map(&valid_map_bytes).expect("decode valid props map");
    assert_eq!(decoded_map.get("k"), Some(&TemplateValue::Null));
    valid_map_bytes.push(0xEE);
    assert!(matches!(
        TemplateValue::from_postcard_map(&valid_map_bytes),
        Err(TemplateError::Codec(_))
    ));
}

#[test]
fn compiled_template_from_postcard_validates_ir_depth_and_limits() {
    use cordis_template::{CompiledTemplate, DEFAULT_MAX_HTML_DEPTH, IrOp, PropSchema};

    let base = TemplateCompiler::new()
        .compile("<p>{title}</p>")
        .expect("compile base");

    // 1. Deeply nested IrOp tree (> DEFAULT_MAX_HTML_DEPTH) rejected by CompiledTemplate::from_postcard
    let mut deep_op = IrOp::StaticHtml("leaf".to_owned());
    for _ in 0..=DEFAULT_MAX_HTML_DEPTH + 2 {
        deep_op = IrOp::SlotOutlet {
            name: None,
            fallback: vec![deep_op],
        };
    }
    let mut deep_tpl = base.clone();
    deep_tpl.ops = vec![deep_op];
    let encoded_deep = deep_tpl.to_postcard().expect("encode deep tpl");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded_deep),
        Err(TemplateError::Codec(_))
    ));

    // 2. Oversized payload rejected by from_postcard_with_limits
    let encoded_ok = base.to_postcard().expect("encode ok");
    assert!(matches!(
        CompiledTemplate::from_postcard_with_limits(&encoded_ok, 4, 128),
        Err(TemplateError::Codec(_))
    ));

    // 3. Truncated PropSchema::defaults renders safely without panicking
    let mut truncated = base;
    truncated.prop_schema = PropSchema {
        names: vec!["title".to_owned(), "subtitle".to_owned()],
        defaults: vec![Some(TemplateValue::from("Hi"))],
    };
    let rendered = render_to_string(&truncated, &HashMap::new(), &RenderContext::new())
        .expect("render with truncated defaults");
    assert_eq!(rendered, "<p>Hi</p>");
}

#[test]
fn deep_write_json_and_compute_template_hash_run_iteratively_without_stack_overflow() {
    use cordis_template::{PropSchema, compute_template_hash};

    fn drop_value_iteratively(root: TemplateValue) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node {
                TemplateValue::List(items) => stack.extend(items),
                TemplateValue::Map(entries) => {
                    for (_, v) in entries {
                        stack.push(v);
                    }
                }
                _ => {}
            }
        }
    }

    // Build a 3,000-level deep alternating List/Map tree iteratively
    const DEPTH: usize = 3_000;
    let mut val = TemplateValue::Int(7);
    for i in 0..DEPTH {
        if i % 2 == 0 {
            val = TemplateValue::List(vec![val]);
        } else {
            let mut m = HashMap::new();
            m.insert("k".to_owned(), val);
            val = TemplateValue::Map(m);
        }
    }

    // Verify iterative write_json produces exact expected JSON without stack overflow
    let mut json = String::new();
    val.write_json(&mut json);
    assert!(json.starts_with("{\"k\":[{\"k\":["));
    assert!(json.contains('7'));
    assert!(json.ends_with("]}]}"));

    // Verify iterative compute_template_hash succeeds without stack overflow and is deterministic
    let mut schema1 = PropSchema::new();
    schema1.define_with_default("deep", Some(val));
    let h1 = compute_template_hash("<p>hi</p>", &schema1);
    let h2 = compute_template_hash("<p>hi</p>", &schema1);
    assert_eq!(h1, h2);

    // Tear down deep TemplateValue iteratively so Drop doesn't recurse
    for v in schema1.defaults.drain(..).flatten() {
        drop_value_iteratively(v);
    }
}

#[test]
fn prop_schema_deduplication_defaults_and_large_schema_rendering() {
    use cordis_template::PropSchema;

    let mut schema = PropSchema::new();
    assert!(schema.is_empty());
    schema.define("a");
    schema.define_with_default("a", Some(TemplateValue::from("override")));
    assert_eq!(schema.len(), 1);
    assert!(!schema.is_empty());

    let schema = schema
        .with_prop("b")
        .with_default("c", TemplateValue::Int(99));
    assert_eq!(schema.len(), 3);

    let tpl = TemplateCompiler::new()
        .compile_with_props("<p>{a}|{b}|{c}</p>", schema)
        .expect("compile schema");
    let html = render_to_string(
        &tpl,
        &HashMap::from([("b".to_owned(), TemplateValue::from("val"))]),
        &RenderContext::new(),
    )
    .expect("render schema");
    assert_eq!(html, "<p>override|val|99</p>");
}
