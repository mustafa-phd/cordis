use std::collections::HashMap;
use std::sync::Arc;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions, decode_island_props};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use cordis_template::TEMPLATE_SERVICE_NAME;
use cordis_template::{
    ComponentLibrary, DEFAULT_MAX_HTML_DEPTH, HostRegistry, PropSchema, RenderContext,
    TemplateCompiler, TemplateError, TemplateService, TemplateValue, VmErrorKind, VmLimits,
    parse_template_body, parse_template_body_with_limit, render_to_ssr_html, render_to_string,
    render_to_string_async,
};
use futures_util::StreamExt;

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

    let mut stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&tpl, &HashMap::new(), &ctx).expect("ssr html"),
        ctx.options.clone(),
    );
    let first_chunk = stream
        .next()
        .await
        .expect("initial shell chunk")
        .expect("shell ok");
    assert!(first_chunk.starts_with(
        "<main><header>Ready</header><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><!--/cordis-s-0--><footer>Tail</footer></main><script nonce=\"csp-nonce-123\">window.$cordisRC="
    ));
    assert!(first_chunk.ends_with("</script>"));
    assert!(!first_chunk.contains("ASYNC-FEED-READY"));

    // Resolve the deferred slot AFTER verifying the first chunk already flushed
    tx.send("<article>ASYNC-FEED-READY</article>".to_owned())
        .expect("send deferred html");

    let deferred_chunk = stream
        .next()
        .await
        .expect("deferred chunk")
        .expect("deferred chunk ok");
    assert_eq!(
        deferred_chunk,
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><article>ASYNC-FEED-READY</article></template><script nonce=\"csp-nonce-123\">$cordisRC(0)</script>"
    );
    assert!(stream.next().await.is_none());

    // 2. ErrorMode::Fallback renders FALLBACK in both stream and string modes
    let fallback_ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("boom".to_owned()))
        });
    let mut fb_stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&tpl, &HashMap::new(), &fallback_ctx).expect("fallback html"),
        fallback_ctx.options.clone(),
    );
    let mut fb_chunks = Vec::new();
    while let Some(chunk) = fb_stream.next().await {
        fb_chunks.push(chunk.expect("fallback chunk ok"));
    }
    assert_eq!(fb_chunks.len(), 2, "fb_chunks: {fb_chunks:?}");
    assert_eq!(
        fb_chunks[1],
        format!(
            "<template id=\"cordis-c-0\" data-cordis-c=\"0\">{FALLBACK}</template><script>$cordisRC(0)</script>"
        )
    );

    let fb_str = render_to_string_async(&tpl, &HashMap::new(), &fallback_ctx)
        .await
        .expect("fallback string ok");
    assert_eq!(
        fb_str,
        format!("<main><header>Ready</header>{FALLBACK}<footer>Tail</footer></main>")
    );

    // 3. ErrorMode::Strict propagates error in both stream and string modes
    let strict_ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Strict))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("strict-boom".to_owned()))
        });
    let mut strict_stream = cordis_ssr::render_stream_with_options(
        render_to_ssr_html(&tpl, &HashMap::new(), &strict_ctx).expect("strict html"),
        strict_ctx.options.clone(),
    );
    let mut strict_stream_err = None;
    while let Some(chunk) = strict_stream.next().await {
        if let Err(err) = chunk {
            strict_stream_err = Some(err);
            break;
        }
    }
    let strict_stream_err = strict_stream_err.expect("strict stream must yield an error");
    assert!(
        strict_stream_err.to_string().contains("strict-boom"),
        "expected strict-boom error, got {strict_stream_err:?}"
    );

    let strict_err = render_to_string_async(&tpl, &HashMap::new(), &strict_ctx)
        .await
        .unwrap_err();
    assert_eq!(strict_err, TemplateError::Render("strict-boom".to_owned()));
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
    use cordis_ssr::{PageInfo, RenderHead, h, style};
    use cordis_template::render_via_ssr_document_stream_async;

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
    let (slow_tx, slow_rx) = tokio::sync::oneshot::channel::<()>();
    let slow_rx = Arc::new(tokio::sync::Mutex::new(Some(slow_rx)));
    let render_ctx = RenderContext::new()
        .with_async_slot("slow", move || {
            let rx = Arc::clone(&slow_rx);
            async move {
                let receiver = rx.lock().await.take().expect("slow receiver");
                receiver.await.expect("slow gate released");
                Ok("<section>SLOW_DATA</section>".to_owned())
            }
        })
        .with_async_slot("fast", || async {
            Ok("<section>FAST_DATA</section>".to_owned())
        });

    let mut stream = render_via_ssr_document_stream_async(
        &page_tpl,
        &HashMap::new(),
        &render_ctx,
        "en",
        &page_info,
        &head,
    )
    .await
    .expect("document stream");

    // Chunk 0: coalesced shell (doctype + head + body + slot placeholders/fallbacks + swap runtime).
    let shell_chunk = stream
        .next()
        .await
        .expect("shell chunk")
        .expect("shell chunk ok");
    assert!(shell_chunk.starts_with(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Cordis &lt;Dashboard&gt;</title><meta name=\"description\" content=\"Page at /dashboard\"><style>main{display:block}</style></head><body><main><template id=\"cordis-s-0\" data-cordis-s=\"0\"></template><span>Loading slow...</span><!--/cordis-s-0--><template id=\"cordis-s-1\" data-cordis-s=\"1\"></template><span>Loading fast...</span><!--/cordis-s-1--></main><script>window.$cordisRC="
    ));
    assert!(shell_chunk.ends_with("</script>"));
    assert!(!shell_chunk.contains("</body></html>"));
    assert!(!shell_chunk.contains("FAST_DATA"));
    assert!(!shell_chunk.contains("SLOW_DATA"));

    // Chunk 1: fast async slot streams BEFORE slow slot is released (deterministic out-of-order Suspense).
    let fast_chunk = stream
        .next()
        .await
        .expect("fast chunk")
        .expect("fast chunk ok");
    assert_eq!(
        fast_chunk,
        "<template id=\"cordis-c-1\" data-cordis-c=\"1\"><section>FAST_DATA</section></template><script>$cordisRC(1)</script>"
    );

    // Release slow slot only after verifying fast slot has already streamed.
    slow_tx.send(()).expect("release slow slot");

    // Chunk 2: slow async slot with coalesced closing </body></html> tail.
    let slow_chunk = stream
        .next()
        .await
        .expect("slow chunk")
        .expect("slow chunk ok");
    assert_eq!(
        slow_chunk,
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><section>SLOW_DATA</section></template><script>$cordisRC(0)</script></body></html>"
    );
    assert!(stream.next().await.is_none());

    // Fragment-level RenderHead composition hoists head nodes into an enclosing document.
    let inner_html = render_to_ssr_html(
        &compiler.compile("<p>Inner</p>").unwrap(),
        &HashMap::new(),
        &RenderContext::new(),
    )
    .expect("inner html");
    let frag = cordis_ssr::fragment([cordis_ssr::Html::Head(head.collect(&page_info)), inner_html]);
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
            let name = req
                .params()
                .named
                .get("name")
                .map(String::as_str)
                .unwrap_or("world")
                .to_owned();
            props.insert("name".to_owned(), TemplateValue::String(name));
            props
        })
        .map_err(|e| CoreError::custom(e.to_string()))?;

        mount_template_stream_route(&ctx, "/stream/:id", "pages/stream.astro", |req| {
            let mut props = HashMap::new();
            let id = req
                .params()
                .named
                .get("id")
                .map(String::as_str)
                .unwrap_or("0")
                .to_owned();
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
                let id = req
                    .params()
                    .named
                    .get("id")
                    .map(String::as_str)
                    .unwrap_or("0")
                    .to_owned();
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

#[tokio::test]
async fn render_ssr_document_async_executes_mixed_sync_and_async_head_hooks_with_streaming() {
    use cordis_ssr::{PageInfo, RenderHead, h, style};
    use cordis_template::render_via_ssr_document_stream_async;

    let compiler = TemplateCompiler::new();
    let page_tpl = compiler
        .compile("<main><slot name=\"widget\"><em>Loading widget...</em></slot></main>")
        .expect("compile async head template");

    let mut head = RenderHead::new();
    head.register_fn(|_| {
        vec![
            h("meta")
                .attr("name", "description")
                .attr("content", "sync-default"),
            h("link")
                .attr("rel", "stylesheet")
                .attr("href", "/shared.css"),
        ]
    })
    .register_async_fn(|info| {
        let path = info.path.clone();
        async move {
            tokio::task::yield_now().await;
            vec![
                h("meta")
                    .attr("name", "DESCRIPTION")
                    .attr("content", format!("async-override:{path}")),
                h("link")
                    .attr("rel", "stylesheet")
                    .attr("href", "/shared.css"),
                style(".async{display:grid}"),
            ]
        }
    });

    let page = PageInfo::new("/reports", "Reports");
    let render_ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_nonce("doc-nonce-42"))
        .with_async_slot("widget", || async {
            tokio::task::yield_now().await;
            Ok("<section>ASYNC_WIDGET</section>".to_owned())
        });

    let mut stream = render_via_ssr_document_stream_async(
        &page_tpl,
        &HashMap::new(),
        &render_ctx,
        "en",
        &page,
        &head,
    )
    .await
    .expect("async document stream");

    let mut chunks = Vec::new();
    while let Some(chunk) = stream.next().await {
        chunks.push(chunk.expect("chunk"));
    }
    assert_eq!(chunks.len(), 2, "chunks: {chunks:?}");
    assert!(chunks[0].starts_with("<!doctype html><html lang=\"en\"><head>"));
    assert!(chunks[0].contains("<meta name=\"DESCRIPTION\" content=\"async-override:/reports\">"));
    assert!(!chunks[0].contains("sync-default"));
    assert_eq!(chunks[0].matches("/shared.css").count(), 1);
    assert!(chunks[0].contains("<style>.async{display:grid}</style>"));
    assert!(chunks[0].contains("<script nonce=\"doc-nonce-42\">window.$cordisRC="));
    assert_eq!(
        chunks[1],
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><section>ASYNC_WIDGET</section></template><script nonce=\"doc-nonce-42\">$cordisRC(0)</script></body></html>"
    );

    // Fragment composition also awaits async head hooks.
    let frag_inner = render_to_ssr_html(
        &compiler.compile("<p>Frag</p>").unwrap(),
        &HashMap::new(),
        &RenderContext::new(),
    )
    .expect("frag inner");
    let frag = cordis_ssr::fragment([
        cordis_ssr::Html::Head(head.collect_async(&page).await),
        frag_inner,
    ]);
    let composed = cordis_ssr::document(
        "en",
        h("head").child(h("title").text("Shell")),
        h("body").child(frag),
    );
    let rendered = cordis_ssr::render_to_string(composed).await;
    assert!(rendered.contains("<meta name=\"DESCRIPTION\" content=\"async-override:/reports\">"));
    assert!(!rendered.contains("sync-default"));
    assert!(rendered.contains("<p>Frag</p>"));
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn streaming_route_builder_injects_per_request_csp_nonce_async_slots_and_async_head() {
    use std::sync::atomic::{AtomicU64, Ordering};

    use cordis_core::{Component, Context, CoreError, EffectOutput};
    use cordis_server::{InjectRequest, Server, ServerConfig};
    use cordis_ssr::{PageInfo, RenderHead, h};
    use cordis_template::{
        TemplateStreamRouteBuilder, mount_template_stream_route_with_context,
        mount_template_stream_route_with_head,
    };

    let root = Context::new();
    let server = Server::new_in_memory(&root, ServerConfig::default()).expect("server");

    let templates = Arc::new(TemplateService::new());
    templates
        .register_template(
            "pages/dashboard.astro",
            "<main><h1>{props.title}</h1><slot name=\"feed\"><span>Loading...</span></slot></main>",
        )
        .expect("register dashboard template");
    let _tpl_disp = root
        .provide(Arc::clone(&templates))
        .expect("provide template service");

    let mut head = RenderHead::new();
    head.register_async_fn(|info| {
        let path = info.path.clone();
        async move {
            tokio::task::yield_now().await;
            vec![
                h("meta")
                    .attr("name", "x-async-head")
                    .attr("content", format!("async:{path}")),
            ]
        }
    });
    let head = Arc::new(head);
    let nonce_counter = Arc::new(AtomicU64::new(1));

    let head_for_plugin = Arc::clone(&head);
    let counter_for_plugin = Arc::clone(&nonce_counter);
    let plugin = Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> {
        let counter_doc = Arc::clone(&counter_for_plugin);
        TemplateStreamRouteBuilder::new("/app/:section", "pages/dashboard.astro")
            .with_props(|req| {
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                let mut props = HashMap::new();
                props.insert("title".to_owned(), TemplateValue::String(section));
                props
            })
            .with_head("en", Arc::clone(&head_for_plugin), |req| {
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                PageInfo::new(req.path().to_owned(), format!("App - {section}"))
            })
            .with_context(move |req, render_ctx| {
                let seq = counter_doc.fetch_add(1, Ordering::Relaxed);
                let nonce = format!("req-nonce-{seq}");
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                let options = render_ctx.options.clone().with_nonce(nonce);
                render_ctx
                    .with_options(options)
                    .with_async_slot("feed", move || {
                        let section = section.clone();
                        async move {
                            tokio::task::yield_now().await;
                            Ok(format!("<section>Feed for {section}</section>"))
                        }
                    })
            })
            .mount(&ctx)
            .map_err(|e| CoreError::custom(e.to_string()))?;

        let counter_frag = Arc::clone(&counter_for_plugin);
        mount_template_stream_route_with_context(
            &ctx,
            "/frag/:section",
            "pages/dashboard.astro",
            |req| {
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                let mut props = HashMap::new();
                props.insert("title".to_owned(), TemplateValue::String(section));
                props
            },
            move |req, render_ctx| {
                let seq = counter_frag.fetch_add(1, Ordering::Relaxed);
                let nonce = format!("frag-nonce-{seq}");
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                let options = render_ctx.options.clone().with_nonce(nonce);
                render_ctx
                    .with_options(options)
                    .with_async_slot("feed", move || {
                        let section = section.clone();
                        async move { Ok(format!("<aside>Frag {section}</aside>")) }
                    })
            },
        )
        .map_err(|e| CoreError::custom(e.to_string()))?;

        // Existing mount_template_stream_route_with_head also awaits async head hooks.
        mount_template_stream_route_with_head(
            &ctx,
            "/legacy-head/:section",
            "pages/dashboard.astro",
            "en",
            Arc::clone(&head_for_plugin),
            |req| {
                let section = req
                    .params()
                    .named
                    .get("section")
                    .map(String::as_str)
                    .unwrap_or("home")
                    .to_owned();
                let mut props = HashMap::new();
                props.insert("title".to_owned(), TemplateValue::String(section.clone()));
                (
                    PageInfo::new(req.path().to_owned(), format!("Legacy {section}")),
                    props,
                )
            },
        )
        .map_err(|e| CoreError::custom(e.to_string()))?;

        Ok(EffectOutput::None)
    })
    .with_name("streaming-route-builder-test")
    .with_inject(["std:server", TEMPLATE_SERVICE_NAME]);

    let fiber = root.use_component(plugin).expect("mount plugin");
    fiber.await_active().await.expect("plugin active");

    // 1. Two consecutive requests to /app/:section get distinct CSP nonces on swap <script> tags,
    //    async <head> metadata, and streamed per-request async slot content.
    let res1 = server.inject(InjectRequest::get("/app/billing")).await;
    assert_eq!(res1.status(), 200);
    let html1 = res1.text();
    assert!(html1.starts_with("<!doctype html><html lang=\"en\"><head>"));
    assert!(html1.contains("<meta name=\"x-async-head\" content=\"async:/app/billing\">"));
    assert!(html1.contains("<script nonce=\"req-nonce-1\">"));
    assert!(html1.contains("<section>Feed for billing</section>"));

    let res2 = server.inject(InjectRequest::get("/app/metrics")).await;
    assert_eq!(res2.status(), 200);
    let html2 = res2.text();
    assert!(html2.contains("<meta name=\"x-async-head\" content=\"async:/app/metrics\">"));
    assert!(html2.contains("<script nonce=\"req-nonce-2\">"));
    assert!(!html2.contains("req-nonce-1"));
    assert!(html2.contains("<section>Feed for metrics</section>"));

    // 2. mount_template_stream_route_with_context injects per-request nonce and async slot.
    let frag_res = server.inject(InjectRequest::get("/frag/profile")).await;
    assert_eq!(frag_res.status(), 200);
    let frag_html = frag_res.text();
    assert!(frag_html.contains("<script nonce=\"frag-nonce-3\">"));
    assert!(frag_html.contains("<aside>Frag profile</aside>"));

    // 3. mount_template_stream_route_with_head now awaits async head hooks.
    let legacy_res = server.inject(InjectRequest::get("/legacy-head/docs")).await;
    assert_eq!(legacy_res.status(), 200);
    let legacy_html = legacy_res.text();
    assert!(
        legacy_html.contains("<meta name=\"x-async-head\" content=\"async:/legacy-head/docs\">")
    );

    fiber.dispose().await.expect("dispose plugin");
    assert_eq!(
        server
            .inject(InjectRequest::get("/app/billing"))
            .await
            .status(),
        404
    );
}
