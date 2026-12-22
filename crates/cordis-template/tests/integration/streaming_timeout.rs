use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use cordis_ssr::{ErrorMode, FALLBACK, RenderOptions};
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

    // 1. ErrorMode::Fallback emits authored fallback HTML in exact document order
    let fallback_opts = RenderOptions::default()
        .with_error_mode(ErrorMode::Fallback)
        .with_boundary_timeout(Some(Duration::from_millis(25)));
    let ctx_fb = RenderContext::new()
        .with_options(fallback_opts)
        .with_async_slot("feed", std::future::pending);

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_fb).expect("render_stream");
    let streamed = collect_stream(stream)
        .await
        .expect("fallback stream succeeds");
    assert_eq!(
        streamed,
        "<main><p>Loading failed</p><footer>End</footer></main>"
    );
    assert!(!streamed.contains("<template"));
    assert!(!streamed.contains("$cordisRC"));

    let buffered = render_to_string_async(&tpl, &HashMap::new(), &ctx_fb)
        .await
        .expect("fallback render_to_string_async succeeds");
    assert_eq!(buffered, streamed);

    // 2. ErrorMode::Strict returns TemplateError::Render timeout error
    let strict_opts = RenderOptions::default()
        .with_error_mode(ErrorMode::Strict)
        .with_boundary_timeout(Some(Duration::from_millis(25)));
    let ctx_strict = RenderContext::new()
        .with_options(strict_opts)
        .with_async_slot("feed", std::future::pending);

    let stream = render_stream(&tpl, &HashMap::new(), &ctx_strict).expect("render_stream");
    let err = collect_stream(stream)
        .await
        .expect_err("strict stream must time out");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timed out")),
        "expected Render timeout error, got {err:?}"
    );

    let err = render_to_string_async(&tpl, &HashMap::new(), &ctx_strict)
        .await
        .expect_err("strict render_to_string_async must time out");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("timed out")),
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

    let fallback_opts = RenderOptions::default()
        .with_error_mode(ErrorMode::Fallback)
        .with_render_timeout(Some(Duration::from_millis(30)));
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
    let strict_opts = RenderOptions::default()
        .with_error_mode(ErrorMode::Strict)
        .with_render_timeout(Some(Duration::from_millis(25)));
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
        matches!(&err, TemplateError::Render(msg) if msg.contains("overall render timeout")),
        "expected overall render timeout error, got {err:?}"
    );

    let err = render_to_string_async(&tpl, &HashMap::new(), &ctx_strict)
        .await
        .expect_err("strict render_to_string_async must fail on render_timeout");
    assert!(
        matches!(&err, TemplateError::Render(msg) if msg.contains("overall render timeout")),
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

    let opts = RenderOptions::default()
        .with_boundary_timeout(Some(Duration::from_millis(20)))
        .with_render_timeout(Some(Duration::from_millis(50)));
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
    assert_eq!(out, "<div><b>ok</b></div>");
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
