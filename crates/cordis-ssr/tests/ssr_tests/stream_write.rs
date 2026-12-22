use cordis_ssr::{fragment, h, write_static_fallback_to_string};

#[test]
fn write_static_fallback_sanitizes_attrs_and_preserves_safe_urls() {
    let tree = fragment([
        h("a")
            .attr("href", "javascript:alert(1)")
            .attr("onclick", "evil()")
            .attr("ONERROR", "evil2()")
            .flag("srcdoc")
            .attr("class", "btn")
            .text("bad link"),
        h("iframe")
            .attr("src", "vbscript:msgbox(1)")
            .attr("srcdoc", "<script>alert(1)</script>")
            .attr("SRCDOC", "<b>x</b>"),
        h("form")
            .attr("action", "data:text/html,<script>alert(1)</script>")
            .child(h("button").attr("formaction", "JAVASCRIPT:void(0)")),
        h("video")
            .attr("poster", "data:image/svg+xml,<svg/>")
            .child(h("blockquote").attr("cite", "vbscript:foo")),
        h("object")
            .attr("data", "javascript:alert(2)")
            .child(h("use").attr("xlink:href", "DATA:text/html,hi")),
        h("img").attr(
            "srcset",
            "javascript:alert(1) 1x, https://example.com/ok.png 2x, data:text/html,x 3x",
        ),
        h("a")
            .attr("href", "https://example.com/safe?a=1&b=2")
            .attr("data-href", "javascript:kept-custom-attr")
            .text("ok"),
    ]);

    let mut out = String::new();
    write_static_fallback_to_string(tree, &mut out);

    assert!(!out.contains("onclick"));
    assert!(!out.contains("ONERROR"));
    assert!(!out.contains("srcdoc"));
    assert!(!out.contains("SRCDOC"));
    assert!(!out.contains("javascript:alert"));
    assert!(!out.contains("JAVASCRIPT:"));
    assert!(!out.contains("vbscript:"));
    assert!(!out.contains("data:text/html"));
    assert!(!out.contains("DATA:text/html"));
    assert!(!out.contains("data:image/svg+xml"));

    assert!(out.contains(r#"<a href="about:blank" class="btn">bad link</a>"#));
    assert!(out.contains(r#"<iframe src="about:blank"></iframe>"#));
    assert!(out.contains(
        r#"<form action="about:blank"><button formaction="about:blank"></button></form>"#
    ));
    assert!(out.contains(
        r#"<video poster="about:blank"><blockquote cite="about:blank"></blockquote></video>"#
    ));
    assert!(
        out.contains(r#"<object data="about:blank"><use xlink:href="about:blank"></use></object>"#)
    );
    assert!(out.contains(
        r#"<img srcset="about:blank 1x, https://example.com/ok.png 2x, about:blank 3x">"#
    ));
    assert!(out.contains(
        r#"<a href="https://example.com/safe?a=1&amp;b=2" data-href="javascript:kept-custom-attr">ok</a>"#
    ));
}
