use super::render_sync;
use cordis_ssr::{FragmentBody, FragmentResponse, sanitize_html_fragment};

#[test]
fn sanitize_html_fragment_preserves_allowlisted_elements_and_safe_attributes() {
    let input = r#"<section id="hero" class="card primary" role="region" aria-label="Welcome" data-path="/home" data-index="1"><h1>Title &amp; Intro</h1><p title="hint">Hello <strong>world</strong><br><a href="https://example.com/docs?a=1&amp;b=2" rel="noopener noreferrer" target="_blank">Docs</a></p><img src="/img/logo.png" srcset="/img/logo-1x.png 1x, https://cdn.example.com/logo-2x.png 2x" alt="Logo"></section>"#;
    let out = sanitize_html_fragment(input);
    assert_eq!(out, input);
}

#[test]
fn sanitize_html_fragment_strips_executable_elements_and_raw_text_contents() {
    let payloads = [
        "<p>a</p><script>alert(1)</script><p>b</p>",
        "<p>a</p><SCRIPT type=\"text/javascript\">evil()</SCRIPT ><p>b</p>",
        "<p>a</p><style>body{background:url(javascript:alert(1))}</style><p>b</p>",
        "<p>a</p><iframe src=\"https://evil.test\" srcdoc=\"<script>x()</script>\">fallback</iframe><p>b</p>",
        "<p>a</p><object data=\"javascript:alert(1)\"><param name=\"x\" value=\"y\">obj</object><p>b</p>",
        "<p>a</p><embed src=\"https://evil.test/x.swf\"><p>b</p>",
        "<p>a</p><svg onload=\"alert(1)\"><script>alert(2)</script><svg><animate onbegin=\"alert(3)\"/></svg></svg><p>b</p>",
        "<p>a</p><math><mtext><script>alert(1)</script></mtext></math><p>b</p>",
        "<p>a</p><template><script>alert(1)</script><template>inner</template></template><p>b</p>",
        "<p>a</p><textarea><script>alert(1)</script></textarea><p>b</p>",
        "<p>a</p><base href=\"https://evil.test/\"><meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\"><link rel=\"stylesheet\" href=\"https://evil.test/a.css\"><p>b</p>",
        "<p>a</p><!-- secret comment --><!--><!---><!DOCTYPE html><![CDATA[<script>x</script>]]><?xml version=\"1.0\"?><p>b</p>",
    ];

    for payload in payloads {
        let out = sanitize_html_fragment(payload);
        assert_eq!(out, "<p>a</p><p>b</p>", "failed for payload: {payload}");
    }

    // Form controls have their tags stripped while preserving harmless inner text.
    let form_html = r#"<form action="javascript:alert(1)"><input type="text" value="x"><button onclick="alert(1)">Click</button><select><option>Opt</option></select></form>"#;
    let form_out = sanitize_html_fragment(form_html);
    assert!(!form_out.contains("<form"));
    assert!(!form_out.contains("<input"));
    assert!(!form_out.contains("<button"));
    assert!(!form_out.contains("<select"));
    assert!(!form_out.contains("onclick"));
    assert!(!form_out.contains("javascript:"));
    assert_eq!(form_out, "ClickOpt");
}

#[test]
fn sanitize_html_fragment_drops_event_handlers_srcdoc_and_unsafe_urls() {
    let input = concat!(
        r#"<a href="javascript:alert(1)" onclick="alert(2)" ONMOUSEOVER="alert(3)" srcdoc="<script>1</script>" style="color:red" class="btn">js</a>"#,
        r#"<a href="  &#106;avascript&#58;alert(1)">ent-dec</a>"#,
        r#"<a href="java&#x09;script&#x3a;alert(1)">ent-hex</a>"#,
        r#"<a href="&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099&#0000114&#0000105&#0000112&#0000116&#0000058alert(1)">no-semi</a>"#,
        r#"<img src="vbscript:msgbox(1)" srcset="javascript:alert(1) 1x, https://cdn.example.com/ok.png 2x, data:image/svg+xml,<svg/> 3x" onerror="alert(4)" alt="pic">"#,
        r#"<img/src="https://cdn.example.com/a.png"/onerror="alert(5)">"#,
    );

    let out = sanitize_html_fragment(input);
    assert!(!out.to_ascii_lowercase().contains("javascript:"));
    assert!(!out.to_ascii_lowercase().contains("vbscript:"));
    assert!(!out.to_ascii_lowercase().contains("data:image"));
    assert!(!out.to_ascii_lowercase().contains("onclick"));
    assert!(!out.to_ascii_lowercase().contains("onmouseover"));
    assert!(!out.to_ascii_lowercase().contains("onerror"));
    assert!(!out.to_ascii_lowercase().contains("srcdoc"));
    assert!(!out.contains("style="));
    assert_eq!(
        out,
        concat!(
            r#"<a href="about:blank" class="btn">js</a>"#,
            r#"<a href="about:blank">ent-dec</a>"#,
            r#"<a href="about:blank">ent-hex</a>"#,
            r#"<a href="about:blank">no-semi</a>"#,
            r#"<img src="about:blank" srcset="about:blank 1x, https://cdn.example.com/ok.png 2x, about:blank 3x" alt="pic">"#,
            r#"<img src="https://cdn.example.com/a.png">"#,
        )
    );
}

#[test]
fn sanitize_html_fragment_handles_malformed_tags_quotes_raw_text_and_template_breakouts() {
    // Unclosed tags / attributes at EOF are dropped safely.
    assert_eq!(
        sanitize_html_fragment("<p>ok</p><script>alert(1)"),
        "<p>ok</p>"
    );
    assert_eq!(
        sanitize_html_fragment("<p>ok</p><a href=\"unclosed"),
        "<p>ok</p>"
    );
    assert_eq!(sanitize_html_fragment("<p>ok</p></template"), "<p>ok</p>");
    assert_eq!(
        sanitize_html_fragment("<p>ok</p><!-- unclosed comment"),
        "<p>ok</p>"
    );

    // Raw-text termination with whitespace or slash inside closing tag.
    assert_eq!(
        sanitize_html_fragment("<script>var x = 1;</script\n><p>after</p>"),
        "<p>after</p>"
    );
    assert_eq!(
        sanitize_html_fragment("<script>var x = 1;</script/foo><p>after</p>"),
        "<p>after</p>"
    );

    // Nested <svg> containing <script> with fake </svg> inside string.
    assert_eq!(
        sanitize_html_fragment(
            r#"<p>before</p><svg><script>var s = "</svg>";</script></svg><p>after</p>"#
        ),
        "<p>before</p><p>after</p>"
    );

    // Quoted attribute containing `>` is preserved and escaped properly.
    assert_eq!(
        sanitize_html_fragment(r#"<p title="a>b">hi</p>"#),
        r#"<p title="a&gt;b">hi</p>"#
    );

    // Unquoted attribute values and stray `<` in text.
    assert_eq!(
        sanitize_html_fragment("<p class=note>1 < 2 & 3 > 2</p>"),
        r#"<p class="note">1 &lt; 2 &amp; 3 &gt; 2</p>"#
    );

    // Closing tags for void elements are dropped.
    assert_eq!(
        sanitize_html_fragment("<br></br><img src=\"/a.png\"></img>"),
        "<br><img src=\"/a.png\">"
    );

    // Both into_html and into_deferred_html sanitize FragmentBody::Markup.
    let attack = r#"<div class="ok" onclick="evil()"><iframe srcdoc="<script>1</script>">x</iframe></template><a href="javascript:alert(1)">link</a></div>"#;
    let resp1 = FragmentResponse {
        slot_id: 1,
        head: Vec::new(),
        body: FragmentBody::Markup(attack.to_owned()),
    };
    let resp2 = resp1.clone();
    let expected = r#"<div class="ok"><a href="about:blank">link</a></div>"#;
    assert_eq!(render_sync(resp1.into_html().expect("into_html")), expected);
    assert_eq!(
        render_sync(resp2.into_deferred_html().expect("into_deferred_html")),
        expected
    );
}
