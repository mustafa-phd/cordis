use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions, StreamingMode};
use cordis_template::{
    ComponentLibrary, RenderContext, TemplateCompiler, TemplateError, render_stream,
    render_to_string, render_to_string_async,
};
use futures_util::{Stream, StreamExt};

struct DropFlag {
    dropped: Arc<AtomicBool>,
}

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

async fn collect_stream(
    mut stream: cordis_template::TemplateStream,
) -> Result<String, TemplateError> {
    let mut out = String::new();
    while let Some(chunk) = stream.next().await {
        out.push_str(&chunk?);
    }
    Ok(out)
}

#[tokio::test]
async fn never_resolving_slot_times_out_under_boundary_timeout_in_stream_and_string() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile(
            "<main><slot name=\"feed\"><p>Loading failed</p></slot><footer>End</footer></main>",
        )
        .expect("compile template");

    // 1. ErrorMode::Fallback emits authored fallback HTML in exact document order in InOrder mode
    let mut fallback_in_order = RenderOptions::default().with_error_mode(ErrorMode::Fallback);
    fallback_in_order.streaming_mode = StreamingMode::InOrder;
    fallback_in_order.boundary_timeout = Some(Duration::from_millis(25));
    let ctx_fb_io = RenderContext::new()
        .with_options(fallback_in_order)
        .with_async_slot("feed", std::future::pending);

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_fb_io).expect("render_stream");
    let streamed = collect_stream(stream)
        .await
        .expect("fallback stream succeeds");
    assert_eq!(
        streamed,
        "<main><p>Loading failed</p><footer>End</footer></main>"
    );
    assert!(!streamed.contains("<template"));
    assert!(!streamed.contains("$cordisRC"));

    // 1b. Default OutOfOrder mode honors StreamingMode::OutOfOrder with <template> + $cordisRC swap
    let mut fallback_ooo = RenderOptions::default().with_error_mode(ErrorMode::Fallback);
    fallback_ooo.boundary_timeout = Some(Duration::from_millis(25));
    let ctx_fb_ooo = RenderContext::new()
        .with_options(fallback_ooo)
        .with_async_slot("feed", std::future::pending);

    let ooo_stream = render_stream(&tpl, &HashMap::new(), &ctx_fb_ooo).expect("ooo render_stream");
    let ooo_streamed = collect_stream(ooo_stream)
        .await
        .expect("ooo fallback stream succeeds");
    assert!(ooo_streamed.contains("<template id=\"cordis-s-0\""));
    assert!(ooo_streamed.contains("$cordisRC(0)"));
    assert!(ooo_streamed.contains(
        "<template id=\"cordis-c-0\" data-cordis-c=\"0\"><p>Loading failed</p></template>"
    ));

    // render_to_string_async always emits plain in-order HTML without swap scripts even with OutOfOrder options
    let buffered = render_to_string_async(&tpl, &HashMap::new(), &ctx_fb_ooo)
        .await
        .expect("fallback render_to_string_async succeeds");
    assert_eq!(buffered, streamed);

    // 2. ErrorMode::Strict returns TemplateError::Render timeout error
    let mut strict_opts = RenderOptions::default().with_error_mode(ErrorMode::Strict);
    strict_opts.boundary_timeout = Some(Duration::from_millis(25));
    let ctx_strict = RenderContext::new()
        .with_options(strict_opts)
        .with_async_slot("feed", std::future::pending);

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_strict).expect("render_stream");
    let err = collect_stream(stream)
        .await
        .expect_err("strict stream must time out");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timeout")),
        "expected Render timeout error, got {err:?}"
    );

    let err = render_to_string_async(&tpl, &HashMap::new(), &ctx_strict)
        .await
        .expect_err("strict render_to_string_async must time out");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timeout")),
        "expected Render timeout error, got {err:?}"
    );
}

#[tokio::test]
async fn never_resolving_slot_times_out_under_render_timeout_in_stream_and_string() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile(
            "<section><slot name=\"a\"><em>fb-a</em></slot><p>mid</p><slot name=\"b\"><em>fb-b</em></slot></section>",
        )
        .expect("compile multi-slot template");

    // 1. ErrorMode::Fallback drops pending futures and drains remaining ready chunks + authored fallbacks
    let dropped_a = Arc::new(AtomicBool::new(false));
    let dropped_b = Arc::new(AtomicBool::new(false));
    let dropped_a_clone = Arc::clone(&dropped_a);
    let dropped_b_clone = Arc::clone(&dropped_b);

    let mut fallback_opts = RenderOptions::default().with_error_mode(ErrorMode::Fallback);
    fallback_opts.streaming_mode = StreamingMode::InOrder;
    fallback_opts.render_timeout = Some(Duration::from_millis(30));
    let ctx_fb = RenderContext::new()
        .with_options(fallback_opts)
        .with_async_slot("a", move || {
            let guard = DropFlag {
                dropped: Arc::clone(&dropped_a_clone),
            };
            async move {
                let _guard = guard;
                std::future::pending::<Result<String, TemplateError>>().await
            }
        })
        .with_async_slot("b", move || {
            let guard = DropFlag {
                dropped: Arc::clone(&dropped_b_clone),
            };
            async move {
                let _guard = guard;
                std::future::pending::<Result<String, TemplateError>>().await
            }
        });

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_fb).expect("render_stream");
    // Wait past render_timeout before polling to verify overall_sleep deadline triggers immediately
    tokio::time::sleep(Duration::from_millis(45)).await;
    let streamed = collect_stream(stream)
        .await
        .expect("fallback stream drains after render_timeout");
    assert_eq!(
        streamed,
        "<section><em>fb-a</em><p>mid</p><em>fb-b</em></section>"
    );
    assert!(dropped_a.load(Ordering::SeqCst), "slot a future dropped");
    assert!(dropped_b.load(Ordering::SeqCst), "slot b future dropped");

    let buffered = render_to_string_async(&tpl, &HashMap::new(), &ctx_fb)
        .await
        .expect("fallback render_to_string_async succeeds");
    assert_eq!(buffered, streamed);

    // 2. ErrorMode::Strict returns TemplateError::Render on overall render_timeout
    let mut strict_opts = RenderOptions::default().with_error_mode(ErrorMode::Strict);
    strict_opts.render_timeout = Some(Duration::from_millis(25));
    let ctx_strict = RenderContext::new()
        .with_options(strict_opts)
        .with_async_slot("a", std::future::pending)
        .with_async_slot("b", std::future::pending);

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_strict).expect("render_stream");
    tokio::time::sleep(Duration::from_millis(40)).await;
    let err = collect_stream(stream)
        .await
        .expect_err("strict stream must fail on render_timeout");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timeout")),
        "expected overall render timeout error, got {err:?}"
    );

    let err = render_to_string_async(&tpl, &HashMap::new(), &ctx_strict)
        .await
        .expect_err("strict render_to_string_async must fail on render_timeout");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timeout")),
        "expected overall render timeout error, got {err:?}"
    );
}

#[tokio::test]
async fn failing_async_slot_emits_authored_fallback_or_generic_fallback() {
    let compiler = TemplateCompiler::new();
    let authored_tpl = compiler
        .compile("<div><slot name=\"feed\"><span>Custom Fallback</span></slot></div>")
        .expect("compile authored fallback template");
    let no_fallback_tpl = compiler
        .compile("<div><slot name=\"feed\" /></div>")
        .expect("compile no-fallback template");

    let ctx = RenderContext::new()
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("upstream 503".to_owned()))
        });

    let authored_out = render_to_string_async(&authored_tpl, &HashMap::new(), &ctx)
        .await
        .expect("authored fallback succeeds");
    assert_eq!(authored_out, "<div><span>Custom Fallback</span></div>");

    let generic_out = render_to_string_async(&no_fallback_tpl, &HashMap::new(), &ctx)
        .await
        .expect("generic fallback succeeds");
    assert_eq!(generic_out, format!("<div>{FALLBACK}</div>"));
}

#[test]
fn non_tokio_executor_degrades_gracefully_without_panicking() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("<div><slot name=\"item\"><p>fb</p></slot></div>")
        .expect("compile template");

    for mode in [StreamingMode::InOrder, StreamingMode::OutOfOrder] {
        let opts = RenderOptions {
            streaming_mode: mode,
            boundary_timeout: Some(Duration::from_millis(20)),
            render_timeout: Some(Duration::from_millis(50)),
            ..RenderOptions::default()
        };
        let ctx = RenderContext::new()
            .with_options(opts)
            .with_async_slot("item", || async { Ok("<b>ok</b>".to_owned()) });

        let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).expect("render_stream");
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = String::new();
        loop {
            match Pin::new(&mut stream).poll_next(&mut cx) {
                Poll::Ready(Some(Ok(chunk))) => out.push_str(&chunk),
                Poll::Ready(Some(Err(err))) => panic!("unexpected error: {err:?}"),
                Poll::Ready(None) => break,
                Poll::Pending => panic!("ready future should not return Pending"),
            }
        }
        if mode == StreamingMode::InOrder {
            assert_eq!(out, "<div><b>ok</b></div>");
        } else {
            assert!(out.contains("<template id=\"cordis-s-0\""));
            assert!(out.contains("<p>fb</p>"));
            assert!(out.contains("<b>ok</b>"));
            assert!(out.contains("$cordisRC(0)"));
        }
    }
}

#[tokio::test]
async fn repeated_and_looped_slot_outlets_emit_caller_markup_every_time() {
    let compiler = TemplateCompiler::new();
    let repeat_card = Arc::new(
        compiler
            .compile(
                "<div class=\"dup\"><span class=\"first\"><slot /></span><span class=\"second\"><slot /></span></div>",
            )
            .expect("compile RepeatCard"),
    );
    let loop_list = Arc::new(
        compiler
            .compile(
                "<ul>{#each props.items as item}<li data-item={item}><slot /></li>{/each}</ul>",
            )
            .expect("compile LoopList"),
    );

    let mut lib = ComponentLibrary::new();
    lib.register("RepeatCard", repeat_card);
    lib.register("LoopList", loop_list);
    let lib = Arc::new(lib);

    let page = compiler
        .compile(
            r#"---
const items = ["a", "b", "c"];
---
<RepeatCard><b>Hello</b></RepeatCard><LoopList items={items}><i>Badge</i></LoopList>"#,
        )
        .expect("compile page");

    let expected = "<div class=\"dup\"><span class=\"first\"><b>Hello</b></span><span class=\"second\"><b>Hello</b></span></div><ul><li data-item=\"a\"><i>Badge</i></li><li data-item=\"b\"><i>Badge</i></li><li data-item=\"c\"><i>Badge</i></li></ul>";

    // Sync render path
    let sync_ctx = RenderContext::new().with_components(Arc::clone(&lib));
    let sync_out = render_to_string(&page, &HashMap::new(), &sync_ctx).expect("sync render");
    assert_eq!(sync_out, expected);

    // Async render path (where slot segments collapse to SlotContent::Ready)
    let async_ctx = RenderContext::new()
        .with_components(Arc::clone(&lib))
        .with_async_slot("unused", || async { Ok(String::new()) });
    let async_out = render_to_string_async(&page, &HashMap::new(), &async_ctx)
        .await
        .expect("async render");
    assert_eq!(async_out, expected);
}

#[tokio::test]
async fn async_slot_fallback_deduplicates_emitted_styles_without_suppressing_later_styles() {
    let compiler = TemplateCompiler::new();
    let styled_a = Arc::new(
        compiler
            .compile("<span class=\"a\">A</span><style>.a { color: red; }</style>")
            .expect("compile StyledA"),
    );
    let styled_b = Arc::new(
        compiler
            .compile("<span class=\"b\">B</span><style>.b { color: blue; }</style>")
            .expect("compile StyledB"),
    );

    let mut lib = ComponentLibrary::new();
    lib.register("StyledA", styled_a);
    lib.register("StyledB", styled_b);
    let lib = Arc::new(lib);

    let page = compiler
        .compile(
            "<main><StyledA /><slot name=\"feed\"><StyledA /><StyledB /></slot><StyledB /></main>",
        )
        .expect("compile page");

    // 1. When async slot fails in ErrorMode::Fallback, StyledA's <style> must NOT be duplicated
    let fail_ctx = RenderContext::new()
        .with_components(Arc::clone(&lib))
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("feed", || async {
            Err(TemplateError::Render("boom".to_owned()))
        });

    let fail_out = render_to_string_async(&page, &HashMap::new(), &fail_ctx)
        .await
        .expect("fallback render");
    assert_eq!(
        fail_out.matches("color: red").count(),
        1,
        "StyledA style must appear only once, got: {fail_out}"
    );
    assert!(
        fail_out.contains("color: blue"),
        "StyledB style must appear in output, got: {fail_out}"
    );

    // 2. When async slot succeeds (fallback unused), StyledB's style must still render later in the document
    let ok_ctx = RenderContext::new()
        .with_components(Arc::clone(&lib))
        .with_options(RenderOptions::default().with_error_mode(ErrorMode::Fallback))
        .with_async_slot("feed", || async { Ok("<p>Live</p>".to_owned()) });

    let ok_out = render_to_string_async(&page, &HashMap::new(), &ok_ctx)
        .await
        .expect("success render");
    assert!(ok_out.contains("<p>Live</p>"));
    assert_eq!(
        ok_out.matches("color: red").count(),
        1,
        "StyledA style must appear once, got: {ok_out}"
    );
    assert_eq!(
        ok_out.matches("color: blue").count(),
        1,
        "StyledB style unique to unused fallback must still render later in document, got: {ok_out}"
    );
}

#[tokio::test]
async fn render_stream_honors_out_of_order_and_in_order_modes_with_concurrent_slots() {
    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile(
            "<main><slot name=\"slow\"><span>slow-loading</span></slot><slot name=\"fast\"><span>fast-loading</span></slot></main>",
        )
        .expect("compile multi-slot template");

    let make_ctx = |mode: StreamingMode| {
        RenderContext::new()
            .with_options(RenderOptions {
                streaming_mode: mode,
                ..RenderOptions::default()
            })
            .with_async_slot("slow", || async {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok("<p>SLOW</p>".to_owned())
            })
            .with_async_slot("fast", || async { Ok("<p>FAST</p>".to_owned()) })
    };

    // OutOfOrder flushes shell + placeholders first, then fast slot before slow slot.
    let mut ooo = render_stream(&tpl, &HashMap::new(), &make_ctx(StreamingMode::OutOfOrder))
        .expect("ooo stream");
    let mut ooo_chunks = Vec::new();
    while let Some(c) = ooo.next().await {
        ooo_chunks.push(c.expect("ooo chunk"));
    }
    assert_eq!(ooo_chunks.len(), 3);
    assert!(ooo_chunks[0].contains("<template id=\"cordis-s-0\""));
    assert!(ooo_chunks[0].contains("<span>slow-loading</span>"));
    assert!(ooo_chunks[0].contains("<span>fast-loading</span>"));
    assert!(ooo_chunks[0].contains("window.$cordisRC"));
    assert!(ooo_chunks[1].contains("<p>FAST</p>"));
    assert!(ooo_chunks[2].contains("<p>SLOW</p>"));

    // InOrder streams plain HTML in document order without swap scripts.
    let io = render_stream(&tpl, &HashMap::new(), &make_ctx(StreamingMode::InOrder))
        .expect("in-order stream");
    let io_html = collect_stream(io).await.expect("in-order html");
    assert_eq!(io_html, "<main><p>SLOW</p><p>FAST</p></main>");
    assert!(!io_html.contains("<template"));
    assert!(!io_html.contains("$cordisRC"));

    // render_to_string_async always emits plain HTML even when OutOfOrder is configured.
    let buf = render_to_string_async(&tpl, &HashMap::new(), &make_ctx(StreamingMode::OutOfOrder))
        .await
        .expect("buffered html");
    assert_eq!(buf, "<main><p>SLOW</p><p>FAST</p></main>");
}

#[tokio::test]
async fn async_head_hooks_honor_render_timeout_in_document_stream_and_budget_subtraction() {
    use cordis_ssr::{PageInfo, RenderHead, h};
    use cordis_template::render_via_ssr_document_stream_async;

    let compiler = TemplateCompiler::new();
    let tpl = compiler
        .compile("<main><slot name=\"feed\"><em>slot-fb</em></slot></main>")
        .expect("compile tpl");

    let mut stalled_head = RenderHead::new();
    stalled_head
        .register_async_fn(|_| async { std::future::pending::<Vec<cordis_ssr::Html>>().await })
        .register_async_fn(|_| async {
            vec![h("meta").attr("name", "x-ok").attr("content", "yes")]
        });

    let page = PageInfo::new("/budget", "Budget");

    // 1. ErrorMode::Fallback drops stalled head hook and still streams body.
    let fb_ctx = RenderContext::new()
        .with_options(RenderOptions {
            error_mode: ErrorMode::Fallback,
            boundary_timeout: Some(Duration::from_millis(25)),
            render_timeout: Some(Duration::from_secs(5)),
            ..RenderOptions::default()
        })
        .with_async_slot("feed", || async { Ok("<p>ok</p>".to_owned()) });
    let mut stream = render_via_ssr_document_stream_async(
        &tpl,
        &HashMap::new(),
        &fb_ctx,
        "en",
        &page,
        &stalled_head,
    )
    .await
    .expect("fallback document stream");
    let mut out = String::new();
    while let Some(c) = stream.next().await {
        out.push_str(&c.expect("chunk"));
    }
    assert!(out.contains("<meta name=\"x-ok\" content=\"yes\">"));
    assert!(out.contains("<p>ok</p>"));

    // 2. ErrorMode::Strict fails with TemplateError::Render timeout error.
    let strict_ctx = RenderContext::new().with_options(RenderOptions {
        error_mode: ErrorMode::Strict,
        boundary_timeout: Some(Duration::from_secs(5)),
        render_timeout: Some(Duration::from_millis(25)),
        ..RenderOptions::default()
    });
    let err = render_via_ssr_document_stream_async(
        &tpl,
        &HashMap::new(),
        &strict_ctx,
        "en",
        &page,
        &stalled_head,
    )
    .await
    .err()
    .expect("strict document stream must time out");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timeout")),
        "expected timeout error, got {err:?}"
    );

    // 3. Elapsed head time is subtracted from render_timeout before starting body stream.
    let mut slow_head = RenderHead::new();
    slow_head.register_async_fn(|_| async {
        tokio::time::sleep(Duration::from_millis(45)).await;
        vec![h("meta").attr("name", "x-slow").attr("content", "done")]
    });
    let budget_ctx = RenderContext::new()
        .with_options(RenderOptions {
            error_mode: ErrorMode::Fallback,
            streaming_mode: StreamingMode::InOrder,
            boundary_timeout: Some(Duration::from_secs(5)),
            render_timeout: Some(Duration::from_millis(65)),
            ..RenderOptions::default()
        })
        .with_async_slot("feed", || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok("<p>too-late</p>".to_owned())
        });
    let start = std::time::Instant::now();
    let mut budget_stream = render_via_ssr_document_stream_async(
        &tpl,
        &HashMap::new(),
        &budget_ctx,
        "en",
        &page,
        &slow_head,
    )
    .await
    .expect("budget document stream");
    let mut budget_html = String::new();
    while let Some(c) = budget_stream.next().await {
        budget_html.push_str(&c.expect("budget chunk"));
    }
    assert!(budget_html.contains("<meta name=\"x-slow\" content=\"done\">"));
    assert!(budget_html.contains("<em>slot-fb</em>"));
    assert!(!budget_html.contains("too-late"));
    assert!(
        start.elapsed() < Duration::from_millis(120),
        "head elapsed time should be subtracted from render_timeout"
    );
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
#[tokio::test]
async fn server_streaming_routes_honor_async_head_timeouts() {
    use cordis_core::{Component, Context as CordisContext, CoreError, EffectOutput};
    use cordis_server::{InjectRequest, Server, ServerConfig};
    use cordis_ssr::{PageInfo, RenderHead, h};
    use cordis_template::{
        TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateService, TemplateStreamRouteBuilder,
        mount_template_stream_route_with_head,
    };

    let root = CordisContext::new();
    let server = Server::new_in_memory(&root, ServerConfig::default()).expect("server");

    let templates = Arc::new(TemplateService::with_config(TemplateConfig {
        render_options: RenderOptions {
            error_mode: ErrorMode::Fallback,
            boundary_timeout: Some(Duration::from_millis(25)),
            render_timeout: Some(Duration::from_millis(50)),
            ..RenderOptions::default()
        },
        ..TemplateConfig::default()
    }));
    templates
        .register_template("pages/head.astro", "<main>ok</main>")
        .expect("register template");
    let _tpl_disp = root
        .provide(Arc::clone(&templates))
        .expect("provide template service");

    let mut head = RenderHead::new();
    head.register_async_fn(|_| async { std::future::pending::<Vec<cordis_ssr::Html>>().await })
        .register_async_fn(|_| async {
            vec![h("meta").attr("name", "x-ok").attr("content", "healthy")]
        });
    let head = Arc::new(head);

    let h1 = Arc::clone(&head);
    let h2 = Arc::clone(&head);
    let h3 = Arc::clone(&head);
    let plugin = Component::new(
        move |ctx: CordisContext| -> Result<EffectOutput, CoreError> {
            TemplateStreamRouteBuilder::new("/builder-fb", "pages/head.astro")
                .with_head("en", Arc::clone(&h1), |req| {
                    PageInfo::new(req.path().to_owned(), "FB")
                })
                .with_context(|_, rc| {
                    rc.with_options(RenderOptions {
                        error_mode: ErrorMode::Fallback,
                        boundary_timeout: Some(Duration::from_millis(25)),
                        render_timeout: Some(Duration::from_millis(50)),
                        ..RenderOptions::default()
                    })
                })
                .mount(&ctx)
                .map_err(|e| CoreError::custom(e.to_string()))?;

            TemplateStreamRouteBuilder::new("/builder-strict", "pages/head.astro")
                .with_head("en", Arc::clone(&h2), |req| {
                    PageInfo::new(req.path().to_owned(), "Strict")
                })
                .with_context(|_, rc| {
                    rc.with_options(RenderOptions {
                        error_mode: ErrorMode::Strict,
                        boundary_timeout: Some(Duration::from_millis(25)),
                        render_timeout: Some(Duration::from_millis(50)),
                        ..RenderOptions::default()
                    })
                })
                .mount(&ctx)
                .map_err(|e| CoreError::custom(e.to_string()))?;

            mount_template_stream_route_with_head(
                &ctx,
                "/helper-head",
                "pages/head.astro",
                "en",
                Arc::clone(&h3),
                |req| {
                    (
                        PageInfo::new(req.path().to_owned(), "Helper"),
                        HashMap::new(),
                    )
                },
            )
            .map_err(|e| CoreError::custom(e.to_string()))?;

            Ok(EffectOutput::None)
        },
    )
    .with_name("head-timeout-routes")
    .with_inject(["std:server", TEMPLATE_SERVICE_NAME]);

    let fiber = root.use_component(plugin).expect("mount plugin");
    fiber.await_active().await.expect("plugin active");

    // 1. Builder route in Fallback mode isolates stalled head hook and returns 200 with healthy hook.
    let fb_res = server.inject(InjectRequest::get("/builder-fb")).await;
    assert_eq!(fb_res.status(), 200);
    let fb_body = fb_res.text();
    assert!(fb_body.contains("<meta name=\"x-ok\" content=\"healthy\">"));
    assert!(fb_body.contains("<main>ok</main>"));

    // 2. Builder route in Strict mode returns 500 when async head hook times out.
    let strict_res = server.inject(InjectRequest::get("/builder-strict")).await;
    assert_eq!(strict_res.status(), 500);

    // 3. mount_template_stream_route_with_head honors TemplateService render_context options.
    let helper_res = server.inject(InjectRequest::get("/helper-head")).await;
    assert_eq!(helper_res.status(), 200);
    assert!(
        helper_res
            .text()
            .contains("<meta name=\"x-ok\" content=\"healthy\">")
    );

    fiber.dispose().await.expect("dispose plugin");
}
