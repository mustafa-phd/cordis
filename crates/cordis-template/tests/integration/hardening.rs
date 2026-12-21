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
