use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::blake3_hash;
use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions};
use cordis_template::{
    ComponentLibrary, HostRegistry, RenderContext, TemplateCompiler, TemplateError,
    TemplateService, TemplateValue, VmErrorKind, VmLimits, compile_frontmatter, execute_chunk,
    render_to_string, render_via_ssr_stream,
};
use futures_util::StreamExt;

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

// ===========================================================================
// Part 2 Hardening Tests: Unary Depth, Postcard Depth/Validation, Iterative
// Value Traversals, SlotSchema Overflow, `"props"` Guard & u16::MAX Boundaries
// ===========================================================================

#[test]
fn vm_compile_unary_chains_are_iterative_depth_bounded_and_order_preserving() {
    use cordis_template::{Op, compile_expression, eval_expression};

    let hosts = HostRegistry::new();
    let limits = VmLimits {
        max_depth: 16,
        ..VmLimits::default()
    };

    // 1. Mixed unary chain within max_depth preserves exact reverse emission order and result
    let expr = "const a = !false; const b = -(-5); const c = !!true; const d = !-0;";
    let chunk = compile_frontmatter(expr, &limits).expect("small unary chains compile");
    let frame = execute_chunk(&chunk, vec![], &hosts, &limits).expect("execute unary chains");
    assert_eq!(
        frame.get_slot(chunk.slot_map["a"]),
        Some(&TemplateValue::Bool(true))
    );
    assert_eq!(
        frame.get_slot(chunk.slot_map["b"]),
        Some(&TemplateValue::Int(5))
    );
    assert_eq!(
        frame.get_slot(chunk.slot_map["c"]),
        Some(&TemplateValue::Bool(true))
    );
    assert_eq!(
        frame.get_slot(chunk.slot_map["d"]),
        Some(&TemplateValue::Bool(true))
    );

    // Verify exact bytecode order for mixed unary chain `!-true` -> LoadConst(true), Neg? No, `-!true` or `!(-1)`
    let mixed = compile_expression("!-1", &HashMap::new(), Default::default(), &limits)
        .expect("mixed unary compiles");
    assert_eq!(mixed.ops, vec![Op::LoadConst(0), Op::Neg, Op::Not]);
    assert_eq!(
        eval_expression(&mixed, &[], &hosts, &limits).expect("eval !-1"),
        TemplateValue::Bool(false)
    );

    // 2. Massive unary chain (50,000 prefixes) must fail cleanly with DepthExceeded (no stack overflow)
    let long_bang = format!("{}true", "!".repeat(50_000));
    let err = compile_expression(&long_bang, &HashMap::new(), Default::default(), &limits)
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
        BytecodeChunk, CompiledTemplate, DEFAULT_MAX_POSTCARD_DEPTH, SignedTemplateBundle,
        TemplateRequest, TemplateResponse, from_postcard_bounded, from_postcard_with_max_depth,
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

    // 3. BytecodeChunk::from_postcard rejects deeply nested constant
    let mut chunk_bytes = Vec::new();
    chunk_bytes.extend_from_slice(&[0u8; 32]); // hash: Blake3Hash ([u8; 32])
    chunk_bytes.push(0); // ops: len 0
    chunk_bytes.push(0); // spans: len 0
    chunk_bytes.push(1); // constants: len 1
    chunk_bytes.extend_from_slice(&deep_value_bytes);
    chunk_bytes.push(0); // local_count: 0
    chunk_bytes.push(0); // slot_map: len 0
    chunk_bytes.push(0); // imports: len 0
    let err = BytecodeChunk::from_postcard(&chunk_bytes)
        .expect_err("deep BytecodeChunk postcard must fail");
    assert!(matches!(err, TemplateError::Codec(_)));

    // 4. Trailing bytes rejected on all six template decoders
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

    let mut chunk_ok = BytecodeChunk::empty(HashMap::new())
        .to_postcard()
        .expect("encode chunk");
    chunk_ok.push(0xAA);
    assert!(matches!(
        BytecodeChunk::from_postcard(&chunk_ok),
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

    // 5. Public bounded postcard helpers and TemplateValue::from_postcard_map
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
        from_postcard_with_max_depth::<TemplateValue>(&nested_4_bytes, 2),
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
fn compiled_template_from_postcard_validates_schemas_locals_and_bind_map_is_panic_free() {
    use cordis_template::{BytecodeChunk, CompiledTemplate, IrOp, PropSchema, SlotSchema};

    let base = TemplateCompiler::new()
        .compile("<slot />")
        .expect("compile base");

    // 1. Truncated PropSchema::defaults rejected by from_postcard, and bind_map never panics
    let mut bad_defaults = base.clone();
    bad_defaults.prop_schema = PropSchema {
        names: vec!["title".to_owned(), "subtitle".to_owned()],
        index_by_name: HashMap::from([("title".to_owned(), 0), ("subtitle".to_owned(), 1)]),
        defaults: vec![Some(TemplateValue::from("Hi"))], // len 1 != 2
    };
    bad_defaults.local_count = 3;
    assert_eq!(
        bad_defaults.prop_schema.bind_map(&HashMap::new()),
        vec![TemplateValue::from("Hi"), TemplateValue::Null]
    );
    let encoded = bad_defaults.to_postcard().expect("encode bad defaults");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 2. Non-bijective PropSchema::index_by_name rejected
    let mut bad_bijection = base.clone();
    bad_bijection.prop_schema = PropSchema {
        names: vec!["a".to_owned(), "b".to_owned()],
        index_by_name: HashMap::from([("a".to_owned(), 1), ("b".to_owned(), 0)]),
        defaults: vec![None, None],
    };
    bad_bijection.local_count = 3;
    let encoded = bad_bijection.to_postcard().expect("encode bad bijection");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 3. Reserved "props" in PropSchema rejected
    let mut bad_props_name = base.clone();
    bad_props_name.prop_schema = PropSchema {
        names: vec!["props".to_owned()],
        index_by_name: HashMap::from([("props".to_owned(), 0)]),
        defaults: vec![None],
    };
    bad_props_name.local_count = 2;
    let encoded = bad_props_name.to_postcard().expect("encode reserved props");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 4. Non-bijective SlotSchema rejected
    let mut bad_slot_schema = base.clone();
    bad_slot_schema.slot_schema = SlotSchema {
        names: vec!["header".to_owned()],
        index_by_name: HashMap::from([("other".to_owned(), 0)]),
    };
    let encoded = bad_slot_schema
        .to_postcard()
        .expect("encode bad slot schema");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 5. local_count too small / props_slot out of bounds / frontmatter local_count too large
    let mut bad_local_count = base.clone();
    bad_local_count.local_count = 0;
    let encoded = bad_local_count
        .to_postcard()
        .expect("encode bad local_count");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    let mut bad_props_slot = base.clone();
    bad_props_slot.props_slot = 5;
    bad_props_slot.local_count = 2;
    let encoded = bad_props_slot.to_postcard().expect("encode bad props_slot");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    let mut bad_fm = base.clone();
    let mut fm = BytecodeChunk::empty(HashMap::new());
    fm.local_count = 10;
    bad_fm.frontmatter = Some(fm);
    bad_fm.local_count = 2;
    let encoded = bad_fm.to_postcard().expect("encode bad fm");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 6. Out-of-bounds SlotOutlet slot_index rejected
    let mut bad_outlet = base.clone();
    bad_outlet.ops = vec![IrOp::SlotOutlet {
        name: None,
        slot_index: 99,
        fallback: Vec::new(),
    }];
    let encoded = bad_outlet.to_postcard().expect("encode bad outlet");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));

    // 7. Out-of-bounds Loop item_slot rejected
    let mut bad_loop = base;
    bad_loop.ops = vec![IrOp::Loop {
        iterable: BytecodeChunk::empty(HashMap::new()),
        item_slot: 42,
        index_slot: None,
        span: Default::default(),
        body: Vec::new(),
        else_ops: Vec::new(),
    }];
    let encoded = bad_loop.to_postcard().expect("encode bad loop");
    assert!(matches!(
        CompiledTemplate::from_postcard(&encoded),
        Err(TemplateError::Codec(_))
    ));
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
    schema1
        .try_define_with_default("deep", Some(val))
        .expect("define deep prop");
    let h1 = compute_template_hash("<p>hi</p>", &schema1);
    let h2 = compute_template_hash("<p>hi</p>", &schema1);
    assert_eq!(h1, h2);

    // Tear down deep TemplateValue iteratively so Drop doesn't recurse
    for v in schema1.defaults.drain(..).flatten() {
        drop_value_iteratively(v);
    }
}

#[test]
fn slot_schema_overflow_props_collision_and_u16_max_slot_boundaries() {
    use cordis_template::{
        BytecodeChunk, PropSchema, SlotSchema, compile_expression,
        compile_frontmatter_with_prebound,
    };

    // 1. SlotSchema::register returns Err past u16::MAX instead of panicking
    let mut slots = SlotSchema::default();
    for i in 0..=usize::from(u16::MAX) {
        let name = format!("s{i}");
        assert_eq!(slots.register(&name).expect("within u16"), i as u16);
    }
    // Re-registering an existing slot succeeds in O(1)
    assert_eq!(slots.register("s0").expect("existing slot"), 0);
    // Registering one more distinct slot returns Err(TemplateError::Compile)
    assert!(matches!(
        slots.register("overflow_slot"),
        Err(TemplateError::Compile { .. })
    ));

    // 2. "props" collision rejected in PropSchema::try_define_with_default and compile_with_props
    let mut schema = PropSchema::new();
    assert!(matches!(
        schema.try_define("props"),
        Err(TemplateError::Compile { .. })
    ));
    assert!(matches!(
        schema.try_define_with_default("props", Some(TemplateValue::Int(1))),
        Err(TemplateError::Compile { .. })
    ));

    let manual_props_schema = PropSchema {
        names: vec!["props".to_owned()],
        index_by_name: HashMap::from([("props".to_owned(), 0)]),
        defaults: vec![None],
    };
    assert!(matches!(
        TemplateCompiler::new().compile_with_props("<p>{props}</p>", manual_props_schema),
        Err(TemplateError::Compile { .. })
    ));

    // 3. PropSchema with len() == u16::MAX (65,535) rejected by try_define_with_default and compile_with_props
    let mut full_names = Vec::with_capacity(usize::from(u16::MAX));
    let mut full_index = HashMap::with_capacity(usize::from(u16::MAX));
    let mut full_defaults = Vec::with_capacity(usize::from(u16::MAX));
    for i in 0..usize::from(u16::MAX) {
        let name = format!("p{i}");
        full_index.insert(name.clone(), i as u16);
        full_names.push(name);
        full_defaults.push(None);
    }
    let mut full_schema = PropSchema {
        names: full_names,
        index_by_name: full_index,
        defaults: full_defaults,
    };
    assert!(matches!(
        full_schema.try_define("extra"),
        Err(TemplateError::Compile { .. })
    ));
    assert!(matches!(
        TemplateCompiler::new().compile_with_props("<p>hi</p>", full_schema),
        Err(TemplateError::Compile { .. })
    ));

    // 4. compile_frontmatter_with_prebound rejects > 65,535 prebound locals
    let too_many_prebound: Vec<String> = (0..=usize::from(u16::MAX))
        .map(|i| format!("v{i}"))
        .collect();
    assert!(matches!(
        compile_frontmatter_with_prebound("const x = 1;", &too_many_prebound, &VmLimits::default()),
        Err(TemplateError::Compile { .. })
    ));

    // 5. compile_expression and BytecodeChunk::try_empty reject u16::MAX slot index; BytecodeChunk::empty is panic-free
    let max_slot_map = HashMap::from([("max".to_owned(), u16::MAX)]);
    assert!(matches!(
        compile_expression(
            "1 + 1",
            &max_slot_map,
            Default::default(),
            &VmLimits::default()
        ),
        Err(TemplateError::Compile { .. })
    ));
    assert!(matches!(
        BytecodeChunk::try_empty(max_slot_map.clone()),
        Err(TemplateError::Compile { .. })
    ));
    let empty_chunk = BytecodeChunk::empty(max_slot_map);
    assert_eq!(empty_chunk.local_count, u16::MAX);
}
