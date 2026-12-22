use std::borrow::Cow;

use cordis_ssr::{
    escape_attr, escape_script_json, escape_style, escape_template, escape_text,
    is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, sanitize_srcset_attr,
    sanitize_url_attr, write_escaped_attr, write_escaped_script_json, write_escaped_style,
    write_escaped_template, write_escaped_text,
};

#[test]
fn attr_classifiers_match_case_insensitively() {
    for url_attr in [
        "href",
        "HREF",
        "src",
        "SrC",
        "action",
        "ACTION",
        "formaction",
        "FormAction",
        "poster",
        "POSTER",
        "cite",
        "CITE",
        "data",
        "DATA",
        "xlink:href",
        "XLINK:HREF",
    ] {
        assert!(is_url_attr(url_attr), "{url_attr} must be a URL attr");
    }
    for non_url in [
        "class",
        "id",
        "srcset",
        "srcdoc",
        "data-href",
        "onclick",
        "",
    ] {
        assert!(!is_url_attr(non_url), "{non_url} must not be a URL attr");
    }

    for ev in ["onclick", "ONERROR", "OnMouseOver", "onx"] {
        assert!(is_event_handler_attr(ev), "{ev} must be an event handler");
    }
    for non_ev in ["", "o", "on", "ON", "class", "data-onclick"] {
        assert!(
            !is_event_handler_attr(non_ev),
            "{non_ev} must not be an event handler"
        );
    }

    for sd in ["srcdoc", "SRCDOC", "SrCdOc"] {
        assert!(is_srcdoc_attr(sd), "{sd} must be srcdoc");
    }
    assert!(!is_srcdoc_attr("src"));
    assert!(!is_srcdoc_attr("srcset"));

    for ss in ["srcset", "SRCSET", "SrCsEt"] {
        assert!(is_srcset_attr(ss), "{ss} must be srcset");
    }
    assert!(!is_srcset_attr("src"));
    assert!(!is_srcset_attr("srcdoc"));
}

#[test]
fn sanitize_url_attr_allows_relative_and_safe_schemes_zero_alloc() {
    for safe in [
        "",
        "/relative/path",
        "/path/with:colon",
        "./this:that",
        "?query=http://example.com",
        "#section:1",
        "page.html",
        "http://example.com",
        "HTTP://example.com/a?b=1",
        "https://example.com/path",
        "HtTpS://example.com",
        "mailto:user@example.com",
        "MAILTO:USER@EXAMPLE.COM",
        "tel:+15551234567",
        "TeL:911",
    ] {
        let res = sanitize_url_attr(safe);
        assert!(
            matches!(res, Cow::Borrowed(_)),
            "must not allocate for {safe}"
        );
        assert_eq!(res.as_ref(), safe);
    }

    // Strips leading ASCII whitespace and control characters <= 0x20
    let padded = " \t\n\r\x00\x1fhttps://example.com/ok";
    let res = sanitize_url_attr(padded);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert_eq!(res.as_ref(), "https://example.com/ok");

    let padded_rel = "  \x01/dashboard";
    let res_rel = sanitize_url_attr(padded_rel);
    assert!(matches!(res_rel, Cow::Borrowed(_)));
    assert_eq!(res_rel.as_ref(), "/dashboard");
}

#[test]
fn sanitize_url_attr_blocks_disallowed_and_obfuscated_schemes() {
    for unsafe_url in [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "JaVaScRiPt:alert(1)",
        "  \t\n\x00javascript:alert(1)",
        "java\tscript:alert(1)",
        "java\nscript:alert(1)",
        "java\rscript:alert(1)",
        "vbscript:msgbox(1)",
        "VBSCRIPT:msgbox(1)",
        "data:text/html,<script>alert(1)</script>",
        "DATA:text/html;base64,PHNjcmlwdD4=",
        "file:///etc/passwd",
        "blob:https://example.com/123",
        ":alert(1)",
    ] {
        let res = sanitize_url_attr(unsafe_url);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert_eq!(
            res.as_ref(),
            "about:blank",
            "expected about:blank for {unsafe_url:?}"
        );
    }
}

#[test]
fn sanitize_srcset_attr_allows_safe_candidates_zero_alloc_and_preserves_descriptors() {
    for safe in [
        "",
        "https://example.com/img.png",
        "https://example.com/a.jpg 1x, https://example.com/b.jpg 2x",
        "http://cdn.example.com/small.jpg 480w, https://cdn.example.com/large.jpg 1024w",
        "/images/logo.png 1x, ./images/logo@2x.png 2x, logo@3x.png 3x",
        "https://res.cloudinary.com/demo/image/upload/w_300,c_scale/a.jpg 300w, https://res.cloudinary.com/demo/image/upload/w_600,c_scale/b.jpg 600w",
        "/a.png, /b.png",
    ] {
        let res = sanitize_srcset_attr(safe);
        assert!(
            matches!(res, Cow::Borrowed(_)),
            "must not allocate for safe srcset {safe:?}"
        );
        assert_eq!(res.as_ref(), safe);
    }
}

#[test]
fn sanitize_srcset_attr_neutralizes_disallowed_schemes_across_candidates() {
    let cases = [
        ("javascript:alert(1)", "about:blank"),
        ("JAVASCRIPT:alert(1) 1x", "about:blank 1x"),
        (
            "javascript:alert(1) 1x, https://example.com/ok.png 2x",
            "about:blank 1x, https://example.com/ok.png 2x",
        ),
        (
            "https://example.com/ok.png 480w, vbscript:msgbox(1) 800w",
            "https://example.com/ok.png 480w, about:blank 800w",
        ),
        (
            "data:text/html,<script>alert(1)</script> 1x, /safe.png 2x",
            "about:blank 1x, /safe.png 2x",
        ),
        (
            "DATA:image/svg+xml;base64,PHN2Zz4= 1x, JaVaScRiPt:evil() 2x",
            "about:blank 1x, about:blank 2x",
        ),
        (
            "https://example.com/a.png, javascript:alert(1)",
            "https://example.com/a.png, about:blank",
        ),
        (
            "javascript:alert(1), https://example.com/a.png 2x",
            "about:blank, https://example.com/a.png 2x",
        ),
        (
            "  \x00javascript:alert(1) 1x, /ok.png 2x",
            "  about:blank 1x, /ok.png 2x",
        ),
    ];

    for (input, expected) in cases {
        let res = sanitize_srcset_attr(input);
        assert_eq!(
            res.as_ref(),
            expected,
            "unexpected sanitization for srcset {input:?}"
        );
    }
}

#[test]
fn write_escaped_helpers_match_cow_escapers_across_all_contexts() {
    let samples = [
        "",
        "plain text 12345",
        "café 🚀 日本語",
        "a & b < c > d \"e\" 'f'",
        "<script>alert('xss')</script>",
        "body { color: red; } </style></STYLE><script>",
        "<div></template><span></TeMpLaTe ></span></template",
        "{\"html\":\"</script>&<>\",\"sep\":\"\u{2028}\u{2029}\",\"utf8\":\"é<\u{2028}>\"}",
    ];

    for s in samples {
        let mut buf = String::from("prefix:");
        write_escaped_text(s, &mut buf);
        assert_eq!(buf, format!("prefix:{}", escape_text(s)));

        buf.clear();
        buf.push_str("prefix:");
        write_escaped_attr(s, &mut buf);
        assert_eq!(buf, format!("prefix:{}", escape_attr(s)));

        buf.clear();
        buf.push_str("prefix:");
        write_escaped_style(s, &mut buf);
        assert_eq!(buf, format!("prefix:{}", escape_style(s)));

        buf.clear();
        buf.push_str("prefix:");
        write_escaped_template(s, &mut buf);
        assert_eq!(buf, format!("prefix:{}", escape_template(s)));

        buf.clear();
        buf.push_str("prefix:");
        write_escaped_script_json(s, &mut buf);
        assert_eq!(buf, format!("prefix:{}", escape_script_json(s)));
    }
}
