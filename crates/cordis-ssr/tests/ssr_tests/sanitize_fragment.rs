use super::render_sync;
use cordis_ssr::{FragmentBody, FragmentResponse, HeadElement, sanitize_html_fragment};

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

    // into_html sanitizes FragmentBody::Markup.
    let attack = r#"<div class="ok" onclick="evil()"><iframe srcdoc="<script>1</script>">x</iframe></template><a href="javascript:alert(1)">link</a></div>"#;
    let resp1 = FragmentResponse {
        slot_id: 1,
        head: Vec::new(),
        body: FragmentBody::Markup(attack.to_owned()),
    };
    let expected = r#"<div class="ok"><a href="about:blank">link</a></div>"#;
    assert_eq!(render_sync(resp1.into_html().expect("into_html")), expected);
}

#[test]
fn sanitize_html_fragment_drops_legacy_raw_tags_plaintext_noembed_and_xmp() {
    // <plaintext> consumes all remaining input until EOF, even after a fake </plaintext> tag.
    for payload in [
        "<p>a</p><plaintext><script>alert(1)</script><p>b</p>",
        "<p>a</p><PLAINTEXT><b>raw</b></plaintext><p>b</p>",
        "<p>a</p><plaintext/><img src=x onerror=alert(1)></plaintext><p>b</p>",
        "<p>a</p><plaintext title=\"x\">trailing</plaintext><p>b</p>",
    ] {
        assert_eq!(
            sanitize_html_fragment(payload),
            "<p>a</p>",
            "plaintext must drop everything through EOF for payload: {payload}"
        );
    }

    // <noembed> and <xmp> drop raw contents until their closing tags and never self-close.
    for payload in [
        "<p>a</p><noembed><script>alert(1)</script><img src=x onerror=alert(1)></noembed><p>b</p>",
        "<p>a</p><NOEMBED><p>hidden</p></NoEmBeD ><p>b</p>",
        "<p>a</p><noembed/><script>alert(1)</script></noembed><p>b</p>",
        "<p>a</p><xmp><script>alert(1)</script><img src=x onerror=alert(1)></xmp><p>b</p>",
        "<p>a</p><XMP><p>hidden</p></Xmp/foo><p>b</p>",
        "<p>a</p><xmp/><script>alert(1)</script></xmp><p>b</p>",
    ] {
        assert_eq!(
            sanitize_html_fragment(payload),
            "<p>a</p><p>b</p>",
            "failed for legacy raw drop tag payload: {payload}"
        );
    }

    // Unclosed <noembed> and <xmp> drop through EOF.
    assert_eq!(
        sanitize_html_fragment("<p>a</p><noembed><script>alert(1)</script>"),
        "<p>a</p>"
    );
    assert_eq!(
        sanitize_html_fragment("<p>a</p><xmp><img src=x onerror=alert(1)>"),
        "<p>a</p>"
    );
}

#[test]
fn sanitize_html_fragment_blocks_svg_comment_cdata_and_quoted_attr_mxss() {
    let payloads = [
        // Commented </svg> must not terminate <svg> early.
        r#"<p>a</p><svg><!-- </svg> --><img src=x onerror=alert(1)></svg><p>b</p>"#,
        r#"<p>a</p><svg><!-- </svg> --!><p>leaked</p></svg><p>b</p>"#,
        r#"<p>a</p><svg><!-- </svg><p>leaked</p> --></svg><p>b</p>"#,
        // Commented <svg> must not increment nesting depth and swallow trailing content.
        r#"<p>a</p><svg><!-- <svg> --></svg><p>b</p>"#,
        // Abruptly closed comments inside <svg>.
        r#"<p>a</p><svg><!--></svg><p>b</p>"#,
        r#"<p>a</p><svg><!---></svg><p>b</p>"#,
        // Double- and single-quoted attributes containing </svg> must not close <svg> early.
        r#"<p>a</p><svg><a title="</svg>"><img src=x onerror=alert(1)></a></svg><p>b</p>"#,
        r#"<p>a</p><svg><desc title="</svg><img src=x onerror=alert(1)>"></desc></svg><p>b</p>"#,
        r#"<p>a</p><svg><a title='</svg>'><p>leaked</p></a></svg><p>b</p>"#,
        // Nested <svg> with quoted `/>` or `>` must not misclassify as self-closing.
        r#"<p>a</p><svg><svg title="/>"><p>leaked</p></svg></svg><p>b</p>"#,
        r#"<p>a</p><svg><svg title=">"><p>leaked</p></svg></svg><p>b</p>"#,
        // CDATA section containing </svg> inside <svg>.
        r#"<p>a</p><svg><![CDATA[</svg>]]><p>leaked</p></svg><p>b</p>"#,
        // <script> with quoted `>` inside <svg>.
        r#"<p>a</p><svg><script title=">">var s = "</svg>";</script></svg><p>b</p>"#,
    ];

    for payload in payloads {
        let out = sanitize_html_fragment(payload);
        assert_eq!(
            out, "<p>a</p><p>b</p>",
            "failed for SVG mXSS payload: {payload}"
        );
    }

    // Unclosed comment or unclosed quoted attribute inside <svg> fails closed to EOF.
    for unclosed in [
        r#"<p>a</p><svg><!-- </svg><p>leaked</p>"#,
        r#"<p>a</p><svg><a title="</svg><p>leaked</p>"#,
        r#"<p>a</p><svg><plaintext></svg><p>leaked</p>"#,
    ] {
        assert_eq!(
            sanitize_html_fragment(unclosed),
            "<p>a</p>",
            "unclosed SVG mXSS payload must fail closed: {unclosed}"
        );
    }
}

#[test]
fn sanitize_html_fragment_and_head_link_block_protocol_relative_urls() {
    let input = concat!(
        r#"<a href="//evil.com/x">rel</a>"#,
        r#"<a href="&#47;&#47;evil.com/ent">ent</a>"#,
        r#"<a href="/\evil.com/bs">bs</a>"#,
        r#"<img src="//evil.com/a.png" srcset="//evil.com/1x.png 1x, /safe.png 2x" alt="pic">"#,
    );
    let out = sanitize_html_fragment(input);
    assert!(!out.contains("evil.com"));
    assert_eq!(
        out,
        concat!(
            r#"<a href="about:blank">rel</a>"#,
            r#"<a href="about:blank">ent</a>"#,
            r#"<a href="about:blank">bs</a>"#,
            r#"<img src="about:blank" srcset="about:blank 1x, /safe.png 2x" alt="pic">"#,
        )
    );

    let link = HeadElement::Link {
        rel: "stylesheet".to_owned(),
        href: "//evil.com/style.css".to_owned(),
    };
    assert_eq!(
        render_sync(link.into_html()),
        r#"<link rel="stylesheet" href="about:blank">"#
    );
}

#[test]
fn sanitize_html_fragment_normalizes_mixed_case_tags_attrs_and_overlong_names() {
    let input = concat!(
        r#"<SECTION ID="Hero" ClAsS="card &amp; lead" ARIA-LABEL="Main &quot;Nav&quot;" DATA-VERY-LONG-CUSTOM-ATTRIBUTE-NAME="val&lt;1&gt;" ARIA-VERY-LONG-DESCRIBEDBY-ATTRIBUTE="desc" VERY-LONG-DISALLOWED-ATTRIBUTE-NAME="drop" DATA-FLAG ARIA-HIDDEN>"#,
        r#"<FIGCAPTION>Cap</FIGCAPTION>"#,
        r#"<VERY-LONG-UNKNOWN-ELEMENT-TAG-NAME>kept</VERY-LONG-UNKNOWN-ELEMENT-TAG-NAME>"#,
        r#"<BR></BR><HR></HR><WBR></WBR>"#,
        r#"<A HREF="HtTpS://example.com/p?a=1&amp;b=2" TARGET="_blank" REL="noopener">https</A>"#,
        r#"<A HREF="HTTP://example.com">http</A>"#,
        r#"<A HREF="MaIlTo:a@b.test">mail</A>"#,
        r#"<A HREF="TeL:+15551234">tel</A>"#,
        r#"<A HREF="averylongcustomscheme:payload">long-scheme</A>"#,
        r#"</SECTION>"#,
    );
    let expected = concat!(
        r#"<section id="Hero" class="card &amp; lead" aria-label="Main &quot;Nav&quot;" data-very-long-custom-attribute-name="val&lt;1&gt;" aria-very-long-describedby-attribute="desc" data-flag aria-hidden>"#,
        r#"<figcaption>Cap</figcaption>"#,
        r#"kept"#,
        r#"<br><hr><wbr>"#,
        r#"<a href="HtTpS://example.com/p?a=1&amp;b=2" target="_blank" rel="noopener">https</a>"#,
        r#"<a href="HTTP://example.com">http</a>"#,
        r#"<a href="MaIlTo:a@b.test">mail</a>"#,
        r#"<a href="TeL:+15551234">tel</a>"#,
        r#"<a href="about:blank">long-scheme</a>"#,
        r#"</section>"#,
    );
    assert_eq!(sanitize_html_fragment(input), expected);
}

#[test]
fn sanitize_html_fragment_drops_mixed_case_raw_and_nested_drop_tags() {
    let cases = [
        "<P>ok</P><ScRiPt>evil()</ScRiPt><P>end</P>",
        "<P>ok</P><IfRaMe src=\"/x\">inner</IfRaMe><P>end</P>",
        "<P>ok</P><NoFrAmEs>inner</NoFrAmEs><P>end</P>",
        "<P>ok</P><NoScRiPt>inner</NoScRiPt><P>end</P>",
        "<P>ok</P><StYlE>a{}</StYlE><P>end</P>",
        "<P>ok</P><TeXtArEa>inner</TeXtArEa><P>end</P>",
        "<P>ok</P><TiTlE>inner</TiTlE><P>end</P>",
        "<P>ok</P><ApPlEt><ApPlEt>in</ApPlEt></ApPlEt><P>end</P>",
        "<P>ok</P><MaTh><ScRiPt>x()</ScRiPt></MaTh><P>end</P>",
        "<P>ok</P><ObJeCt><ObJeCt/>inner</ObJeCt><P>end</P>",
        "<P>ok</P><SvG><SvG>inner</SvG></SvG><P>end</P>",
        "<P>ok</P><SvG/><P>end</P>",
        "<P>ok</P><TeMpLaTe><TeMpLaTe>in</TeMpLaTe></TeMpLaTe><P>end</P>",
    ];
    for input in cases {
        assert_eq!(
            sanitize_html_fragment(input),
            "<p>ok</p><p>end</p>",
            "failed for mixed-case drop payload: {input}"
        );
    }
}
